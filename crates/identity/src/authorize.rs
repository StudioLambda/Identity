//! The authorization endpoint: where a client sends a browser to sign a person in.
//!
//! `GET` and `POST /oauth/authorize` take the request of a client, hold it against what
//! the client registered and what the profile allows, make sure a person is signed in, and
//! send the browser back with a code.
//!
//! The order of the checks is what keeps the endpoint from becoming an open redirect:
//!
//! 1. The client and the redirect address come first. When either is wrong, the answer is
//!    our own error page, and the browser goes nowhere.
//! 2. Every later fault goes back to the redirect address, as `error` with the `state` of
//!    the request and our `iss` (RFC 9207).
//! 3. A browser without a session, or with one that is too old for the request, goes to
//!    the login page and comes back to the same request.
//! 4. A person whom the client does not let in gets a page that says so, with a way back
//!    to the client.
//! 5. A session that a password alone opened goes to the page that gets a second factor,
//!    when the client needs one: see [`factor`].
//! 6. A client that is not trusted gets only what the person approved. When the request
//!    asks for more than that, the browser goes to the consent page and comes back.
//!
//! Only the code flow exists: `response_type=code`, with PKCE and the `S256` method for
//! every client. The endpoint never answers with CORS headers.

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;

use crate::client;
use crate::consent;
use crate::document;
use crate::event;
use crate::factor;
use crate::grant;
use crate::limiter;
use crate::login;
use crate::oauth;
use crate::page;
use crate::resource;
use crate::server;
use crate::session;
use crate::store;
use crate::user;

/// The longest `nonce` a request may carry, in bytes. It is stored with the code.
const MAX_NONCE_LENGTH: usize = 512;

/// The parameters the login page must not bring back: they ask for the login that the
/// page is about to do, and would ask for it again on the way back, forever.
const SPENT_BY_LOGIN: [&str; 2] = ["prompt", "max_age"];

/// The parameter the consent page must not bring back, for the same reason.
const SPENT_BY_CONSENT: [&str; 1] = ["prompt"];

/// Builds the address that brings the browser back to a request after a page of ours,
/// without the parameters that page has spent.
fn way_back(parameters: &oauth::Parameters, spent: &[&str]) -> String {
    let kept = parameters
        .pairs()
        .iter()
        .filter(|(key, _)| !spent.contains(&key.as_str()));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(kept)
        .finish();

    format!("{}?{query}", oauth::AUTHORIZE_PATH)
}

/// Where the answer to a request goes: the redirect address the client registered, and
/// the `state` it wants back.
struct Target {
    /// The redirect address, as the request gave it.
    redirect_uri: String,

    /// The `state` of the request, returned untouched.
    state: Option<String>,
}

/// Provides sending the browser back to the client.
impl Target {
    /// Builds the address that carries `answer` to the client, with `state` and `iss`.
    fn location(&self, issuer: &str, answer: &[(&str, &str)]) -> Option<String> {
        // The address matched a registered one, and those all parse.
        let mut location = url::Url::parse(&self.redirect_uri).ok()?;
        let state = self.state.as_deref().map(|state| ("state", state));
        let pairs = answer.iter().copied().chain(state).chain([("iss", issuer)]);

        location.query_pairs_mut().extend_pairs(pairs);

        Some(String::from(location))
    }

    /// Builds the redirect that carries `answer` to the client.
    fn back(&self, issuer: &str, answer: &[(&str, &str)]) -> axum::response::Response {
        let Some(location) = self.location(issuer, answer) else {
            return invalid();
        };

        (http::StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
    }

    /// Builds the redirect that tells the client why the request was refused.
    fn refuse(&self, issuer: &str, refusal: &Refusal) -> axum::response::Response {
        self.back(issuer, &refusal.answer())
    }
}

/// A fault that the client is told about: an OAuth error code, and words for the
/// developer who reads the address bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refusal {
    /// The `error` value, from RFC 6749 or OIDC Core.
    error: &'static str,

    /// The `error_description` value.
    description: &'static str,
}

/// Provides the refusals by their error code.
impl Refusal {
    /// A parameter is missing, repeated or malformed.
    fn invalid_request(description: &'static str) -> Self {
        Self {
            error: "invalid_request",
            description,
        }
    }

    /// A scope is missing, unknown or not registered for the client.
    fn invalid_scope(description: &'static str) -> Self {
        Self {
            error: "invalid_scope",
            description,
        }
    }

    /// The request is for no API there is, or for more than one (RFC 8707).
    fn invalid_target(description: &'static str) -> Self {
        Self {
            error: "invalid_target",
            description,
        }
    }

    /// The person said no, or may not use the client.
    fn access_denied(description: &'static str) -> Self {
        Self {
            error: "access_denied",
            description,
        }
    }

    /// Returns the parameters that carry the refusal to the client.
    fn answer(&self) -> [(&'static str, &'static str); 2] {
        [
            ("error", self.error),
            ("error_description", self.description),
        ]
    }
}

/// What the `prompt` parameter asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Prompt {
    /// `none`: answer without showing a page, or fail.
    none: bool,

    /// `login` or `select_account`: sign the person in again, whatever session there is.
    login: bool,

    /// `consent`: ask the person again, whatever they approved before.
    consent: bool,
}

/// A request that passed every check that needs no session.
struct Request {
    /// The scopes asked for, each one once. `openid` is among them unless the request is for
    /// an API.
    scopes: Vec<String>,

    /// The API the tokens are for, or `None` for Identity itself.
    api: Option<resource::Audience>,

    /// The `nonce`, which the ID token repeats.
    nonce: Option<String>,

    /// The PKCE challenge.
    code_challenge: String,

    /// What `prompt` asked for.
    prompt: Prompt,

    /// The oldest login the client accepts, in seconds, when it set `max_age`.
    max_age: Option<i64>,
}

/// Provides reading a request from its parameters.
impl Request {
    /// Holds the parameters against the profile and against what the client registered.
    fn read(parameters: &oauth::Parameters, client: &client::Client) -> Result<Self, Refusal> {
        if parameters.count("resource") > 1 {
            return Err(Refusal::invalid_target("a login is for one resource"));
        }

        if parameters.has_repeats() {
            return Err(Refusal::invalid_request("a parameter is repeated"));
        }

        check_shape(parameters, client)?;

        Ok(Self {
            scopes: read_scopes(parameters, client)?,
            api: None,
            nonce: read_nonce(parameters)?,
            code_challenge: read_challenge(parameters)?,
            prompt: read_prompt(parameters)?,
            max_age: read_max_age(parameters)?,
        })
    }

    /// Tells whether a session is good enough for this request: the request does not ask
    /// for a new login, and the login is not older than `max_age`.
    fn accepts(&self, current: &session::Session, now: i64) -> bool {
        let age = now.saturating_sub(current.created_at);

        !self.prompt.login && self.max_age.is_none_or(|max_age| age <= max_age)
    }
}

/// Checks the parameters that have one allowed value: the code flow, answered in the
/// query, with no request object.
fn check_shape(parameters: &oauth::Parameters, client: &client::Client) -> Result<(), Refusal> {
    if parameters.get("request").is_some() {
        return Err(Refusal {
            error: "request_not_supported",
            description: "request objects are not supported",
        });
    }

    if parameters.get("request_uri").is_some() {
        return Err(Refusal {
            error: "request_uri_not_supported",
            description: "request objects are not supported",
        });
    }

    match parameters.get("response_type") {
        Some("code") => {}
        Some(_) => {
            return Err(Refusal {
                error: "unsupported_response_type",
                description: "only the code flow exists: response_type must be code",
            });
        }
        None => return Err(Refusal::invalid_request("response_type is required")),
    }

    if !client.allows_grant(client::Grant::AuthorizationCode) {
        return Err(Refusal {
            error: "unauthorized_client",
            description: "the client is not registered for the authorization_code grant",
        });
    }

    if parameters
        .get("response_mode")
        .is_some_and(|mode| mode != "query")
    {
        return Err(Refusal::invalid_request("response_mode must be query"));
    }

    Ok(())
}

/// Reads `scope`: every one must be registered for the client.
fn read_scopes(
    parameters: &oauth::Parameters,
    client: &client::Client,
) -> Result<Vec<String>, Refusal> {
    let text = parameters.get("scope").unwrap_or_default();
    let mut scopes: Vec<String> = Vec::new();

    for scope in text.split(' ').filter(|scope| !scope.is_empty()) {
        if !client.allows_scope(scope) {
            return Err(Refusal::invalid_scope(
                "a scope is not registered for the client",
            ));
        }

        if !scopes.iter().any(|kept| kept == scope) {
            scopes.push(scope.to_owned());
        }
    }

    Ok(scopes)
}

/// Reads `nonce`, which is optional.
fn read_nonce(parameters: &oauth::Parameters) -> Result<Option<String>, Refusal> {
    let nonce = parameters.get("nonce");

    if nonce.is_some_and(|nonce| nonce.len() > MAX_NONCE_LENGTH) {
        return Err(Refusal::invalid_request("nonce is too long"));
    }

    Ok(nonce.map(str::to_owned))
}

/// Reads the PKCE challenge, which every client must send, with the `S256` method.
fn read_challenge(parameters: &oauth::Parameters) -> Result<String, Refusal> {
    let Some(challenge) = parameters.get("code_challenge") else {
        return Err(Refusal::invalid_request(
            "code_challenge is required: every client uses PKCE",
        ));
    };

    if parameters.get("code_challenge_method") != Some("S256") {
        return Err(Refusal::invalid_request(
            "code_challenge_method must be S256",
        ));
    }

    if !grant::is_challenge(challenge) {
        return Err(Refusal::invalid_request(
            "code_challenge is not an S256 challenge",
        ));
    }

    Ok(challenge.to_owned())
}

/// Reads `prompt`: a list of `none`, `login`, `consent` and `select_account`, where `none`
/// stands alone.
fn read_prompt(parameters: &oauth::Parameters) -> Result<Prompt, Refusal> {
    let text = parameters.get("prompt").unwrap_or_default();
    let values: Vec<&str> = text.split(' ').filter(|value| !value.is_empty()).collect();
    let known = ["none", "login", "consent", "select_account"];

    if values.iter().any(|value| !known.contains(value)) {
        return Err(Refusal::invalid_request(
            "prompt has a value that does not exist",
        ));
    }

    if values.contains(&"none") && values.len() > 1 {
        return Err(Refusal::invalid_request("prompt=none cannot be combined"));
    }

    Ok(Prompt {
        none: values.contains(&"none"),
        // There is one account per browser, so choosing one means signing in again.
        login: values.contains(&"login") || values.contains(&"select_account"),
        consent: values.contains(&"consent"),
    })
}

/// Reads `max_age`, a whole number of seconds.
fn read_max_age(parameters: &oauth::Parameters) -> Result<Option<i64>, Refusal> {
    let Some(text) = parameters.get("max_age") else {
        return Ok(None);
    };

    let seconds: u32 = text
        .parse()
        .map_err(|_| Refusal::invalid_request("max_age must be a whole number of seconds"))?;

    Ok(Some(i64::from(seconds)))
}

/// Builds our own error page, for a request whose client or redirect address is wrong.
/// The browser is not sent anywhere: an address we cannot trust gets no visitors from us.
pub(crate) fn invalid() -> axum::response::Response {
    let message =
        "The application sent a request that cannot be trusted. Go back to it and try again.";

    page::notice(
        http::StatusCode::BAD_REQUEST,
        "This sign-in request is not valid",
        message,
    )
}

/// Returns the authorization endpoint, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::authorize::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route(
        oauth::AUTHORIZE_PATH,
        routing::get(authorize).post(authorize),
    )
}

/// Finds the client of a request and the place its answer goes to, or `None` when the
/// request names no client we know or a redirect address the client did not register.
///
/// `caller` is the address of the request, which limits how many documents of clients it has us
/// read.
async fn find_target(
    state: &server::State,
    parameters: &oauth::Parameters,
    caller: &str,
) -> Result<Option<(client::Client, Target)>, page::Error> {
    let single = |name: &str| parameters.count(name) == 1;

    // The two parameters that decide where the answer goes must each be there once.
    if !single("client_id") || !single("redirect_uri") {
        return Ok(None);
    }

    let client_id = parameters.get("client_id").unwrap_or_default();
    let redirect_uri = parameters.get("redirect_uri").unwrap_or_default();

    let found = if document::is_address(client_id) {
        document::resolve(state, client_id, caller, store::now()).await?
    } else {
        client::find(state.store(), client_id).await?
    };

    let Some(client) = found else {
        return Ok(None);
    };

    if !client.allows_redirect(redirect_uri) {
        return Ok(None);
    }

    let target = Target {
        redirect_uri: redirect_uri.to_owned(),
        // A repeated `state` is reported as a fault, without a `state` in the report.
        state: parameters
            .get("state")
            .filter(|_| single("state"))
            .map(str::to_owned),
    };

    Ok(Some((client, target)))
}

/// Returns the session of the browser and its user, when the user may still sign in.
pub(crate) async fn signed_in(
    state: &server::State,
    headers: &http::HeaderMap,
    now: i64,
) -> Result<Option<session::Session>, page::Error> {
    let settings = state.settings();

    let Some(current) = session::from_headers(state.store(), settings, headers, now).await? else {
        return Ok(None);
    };

    let owner = user::find(state.store(), &current.user_id).await?;

    Ok(owner.filter(|owner| !owner.is_disabled()).map(|_| current))
}

/// A request that names a client we know and an address it registered, and that passed
/// every check that needs no session.
pub(crate) struct Pending {
    /// The client that asks.
    client: client::Client,

    /// Where the answer goes.
    target: Target,

    /// What is asked.
    request: Request,
}

/// Provides what the consent page needs from a pending request.
impl Pending {
    /// Returns the client that asks.
    pub(crate) fn client(&self) -> &client::Client {
        &self.client
    }

    /// Returns the address the answer goes to.
    pub(crate) fn redirect_uri(&self) -> &str {
        &self.target.redirect_uri
    }

    /// Returns the scopes the request asks for.
    pub(crate) fn scopes(&self) -> &[String] {
        &self.request.scopes
    }

    /// Returns the API the tokens will be for, or `None` for Identity itself.
    pub(crate) fn api(&self) -> Option<&resource::Audience> {
        self.request.api.as_ref()
    }

    /// Builds the address that tells the client that the person said no.
    pub(crate) fn denied(&self, issuer: &str) -> Option<String> {
        let refusal = Refusal::access_denied("the person did not approve the request");

        self.target.location(issuer, &refusal.answer())
    }

    /// Drops the scopes the person who is signed in may not grant.
    pub(crate) async fn limit_scopes(
        &mut self,
        state: &server::State,
        user_id: &str,
    ) -> Result<(), page::Error> {
        let asked = std::mem::take(&mut self.request.scopes);

        self.request.scopes = user::allowed_scopes(state.store(), user_id, asked).await?;

        Ok(())
    }
}

/// What the checks that need no session make of a request.
pub(crate) enum Checked {
    /// The client or the redirect address is wrong: the answer is our own error page.
    Invalid,

    /// The request breaks the profile: the answer is this redirect to the client. For a client
    /// whose document cannot be used it is a page of our own.
    Refused(axum::response::Response),

    /// The request may go on.
    Valid(Box<Pending>),
}

/// Holds the parameters of a request against the registration of its client and against
/// the profile.
pub(crate) async fn check(
    state: &server::State,
    parameters: &oauth::Parameters,
    caller: &str,
) -> Result<Checked, page::Error> {
    let found = match find_target(state, parameters, caller).await {
        Err(page::Error::Document(error)) => return Ok(Checked::Refused(error.explain()?)),
        found => found?,
    };

    let Some((client, target)) = found else {
        return Ok(Checked::Invalid);
    };

    let issuer = state.settings().issuer.as_str();
    let refused = |refusal| Ok(Checked::Refused(target.refuse(issuer, &refusal)));

    let mut request = match Request::read(parameters, &client) {
        Ok(request) => request,
        Err(refusal) => return refused(refusal),
    };

    let resource = parameters.get("resource");
    let api = resource::resolve(state.store(), issuer, resource, &request.scopes, &client).await?;

    request.api = match api {
        Ok(api) => api,
        Err(description) => return refused(Refusal::invalid_target(description)),
    };

    if request.api.is_none() && !request.scopes.iter().any(|scope| scope == "openid") {
        return refused(Refusal::invalid_scope(
            "scope must include openid, or a scope of an API",
        ));
    }

    Ok(Checked::Valid(Box::new(Pending {
        client,
        target,
        request,
    })))
}

/// Answers `GET` and `POST /oauth/authorize`.
async fn authorize(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::RawForm(encoded): extract::RawForm,
) -> Result<axum::response::Response, page::Error> {
    let parameters = oauth::Parameters::parse(&encoded);
    let issuer = state.settings().issuer.as_str();

    let mut pending = match check(&state, &parameters, &address).await? {
        Checked::Invalid => return Ok(invalid()),
        Checked::Refused(response) => return Ok(response),
        Checked::Valid(pending) => *pending,
    };

    let now = store::now();
    let current = signed_in(&state, &headers, now).await?;

    let Some(current) = current.filter(|current| pending.request.accepts(current, now)) else {
        let prompt = pending.request.prompt;

        return Ok(ask_to_sign_in(&parameters, &pending.target, issuer, prompt));
    };

    if !client::admits(state.store(), &pending.client, &current.user_id).await? {
        record_denial(&state, &pending.client, &current.user_id, address).await;

        return turn_away(&state, &parameters, &pending, &current.user_id).await;
    }

    if pending.client.requires_second_factor && !current.has_second_factor() {
        return Ok(ask_for_factor(
            &parameters,
            &pending.target,
            issuer,
            pending.request.prompt,
        ));
    }

    pending.limit_scopes(&state, &current.user_id).await?;

    let Pending {
        client,
        target,
        request,
    } = pending;

    if needs_consent(&state, &client, &current.user_id, &request).await? {
        return Ok(ask_for_consent(
            &parameters,
            &target,
            issuer,
            request.prompt,
        ));
    }

    let approval = grant::Approval {
        client_id: client.id,
        user_id: current.user_id,
        session_id: current.id,
        redirect_uri: target.redirect_uri.clone(),
        scope: request.scopes.join(" "),
        nonce: request.nonce,
        code_challenge: request.code_challenge,
        api_id: request.api.map(|api| api.id),
    };

    let code = grant::issue_code(state.store(), state.settings(), &approval, now).await?;

    Ok(target.back(issuer, &[("code", code.expose())]))
}

/// Logs that a client did not let a person in.
pub(crate) async fn record_denial(
    state: &server::State,
    client: &client::Client,
    user_id: &str,
    address: impl Into<String>,
) {
    let entry = event::Entry::new(event::Kind::AccessDenied)
        .actor(user_id)
        .subject(client.id.as_str())
        .address(address);

    event::record(state.store(), entry).await;
}

/// The page for a person who may not use the client.
#[derive(serde::Serialize)]
struct NoAccessPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The address of the person who is signed in.
    email: &'a str,

    /// The name of the client.
    client: &'a str,

    /// The address that takes the person back to the client, with the refusal.
    back: &'a str,

    /// The address of the login page, for somebody else who comes back to the request.
    switch: &'a str,
}

/// Answers a person whom the client does not let in: with a page that says so, or with the
/// refusal alone when the request may not show one.
async fn turn_away(
    state: &server::State,
    parameters: &oauth::Parameters,
    pending: &Pending,
    user_id: &str,
) -> Result<axum::response::Response, page::Error> {
    let issuer = state.settings().issuer.as_str();
    let refusal = Refusal::access_denied("the person may not use this application");

    if pending.request.prompt.none {
        return Ok(pending.target.refuse(issuer, &refusal));
    }

    let back = pending.target.location(issuer, &refusal.answer());
    let owner = user::find(state.store(), user_id).await?;

    let (Some(back), Some(owner)) = (back, owner) else {
        return Ok(invalid());
    };

    let form = NoAccessPage {
        name: &owner.name,
        email: &owner.email,
        client: &pending.client.name,
        back: &back,
        switch: &login_location(parameters),
    };

    page::show(http::StatusCode::FORBIDDEN, "no-access", &form)
}

/// Tells whether the person has to approve the request first. A trusted client never
/// asks. Any other asks when the request says so, or wants more than was approved.
async fn needs_consent(
    state: &server::State,
    client: &client::Client,
    user_id: &str,
    request: &Request,
) -> Result<bool, page::Error> {
    if client.trusted {
        return Ok(false);
    }

    if request.prompt.consent {
        return Ok(true);
    }

    let api_id = request.api.as_ref().map(|api| api.id.as_str());
    let scopes = &request.scopes;
    let covered = consent::covers(state.store(), user_id, &client.id, scopes, api_id).await?;

    Ok(!covered)
}

/// Sends the browser to the consent page, to come back to the same request. A request
/// with `prompt=none` may not show a page, so its client is told that consent is required.
fn ask_for_consent(
    parameters: &oauth::Parameters,
    target: &Target,
    issuer: &str,
    prompt: Prompt,
) -> axum::response::Response {
    if prompt.none {
        let refusal = Refusal {
            error: "consent_required",
            description: "the person has not approved what the request asks for",
        };

        return target.refuse(issuer, &refusal);
    }

    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", &way_back(parameters, &SPENT_BY_CONSENT))
        .finish();
    let location = format!("{}?{query}", consent::PATH);

    (http::StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

/// Sends the browser to the login page, to come back to the same request. A request with
/// `prompt=none` may not show a page, so its client is told that a login is required.
fn ask_to_sign_in(
    parameters: &oauth::Parameters,
    target: &Target,
    issuer: &str,
    prompt: Prompt,
) -> axum::response::Response {
    if prompt.none {
        let refusal = Refusal {
            error: "login_required",
            description: "nobody is signed in, or the login is older than max_age",
        };

        return target.refuse(issuer, &refusal);
    }

    let location = login_location(parameters);

    (http::StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

/// Sends the browser to the page that gets a second factor, to come back to the same request.
/// A request with `prompt=none` may not show a page, so its client is told that a login is
/// required.
fn ask_for_factor(
    parameters: &oauth::Parameters,
    target: &Target,
    issuer: &str,
    prompt: Prompt,
) -> axum::response::Response {
    if prompt.none {
        let refusal = Refusal {
            error: "login_required",
            description: "the application needs a login with a second factor",
        };

        return target.refuse(issuer, &refusal);
    }

    let return_to = way_back(parameters, &[]);
    let location = login::with_destination(factor::PATH, &return_to);

    (http::StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

/// Builds the address of the login page that comes back to the same request.
fn login_location(parameters: &oauth::Parameters) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("reauth", "1")
        .append_pair("return_to", &way_back(parameters, &SPENT_BY_LOGIN))
        .finish();

    format!("{}?{query}", login::PATH)
}
