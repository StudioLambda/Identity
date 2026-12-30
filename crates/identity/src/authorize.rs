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
//!
//! Only the code flow exists: `response_type=code`, with PKCE and the `S256` method for
//! every client. The endpoint never answers with CORS headers.

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;

use crate::client;
use crate::grant;
use crate::login;
use crate::oauth;
use crate::page;
use crate::server;
use crate::session;
use crate::store;
use crate::user;

/// The longest `nonce` a request may carry, in bytes. It is stored with the code.
const MAX_NONCE_LENGTH: usize = 512;

/// The parameters the login page must not bring back: they ask for the login that the
/// page is about to do, and would ask for it again on the way back, forever.
const SPENT_BY_LOGIN: [&str; 2] = ["prompt", "max_age"];

/// The parameters of a request, in the order they arrived.
struct Parameters {
    /// Every name and value, decoded.
    pairs: Vec<(String, String)>,
}

/// Provides reading the parameters by name.
impl Parameters {
    /// Decodes a query string or a form body.
    fn parse(encoded: &[u8]) -> Self {
        let pairs = url::form_urlencoded::parse(encoded).into_owned();

        Self {
            pairs: pairs.collect(),
        }
    }

    /// Returns the value of `name`, or `None` when it is absent or empty.
    fn get(&self, name: &str) -> Option<&str> {
        let found = self.pairs.iter().find(|(key, _)| key == name);

        found
            .map(|(_, value)| value.as_str())
            .filter(|value| !value.is_empty())
    }

    /// Returns the name of a parameter that arrived more than once, if any did. A request
    /// may not repeat one, because two parties could then read two different requests.
    fn repeated(&self) -> Option<&str> {
        let names = self.pairs.iter().map(|(key, _)| key.as_str());
        let count = |name: &str| self.pairs.iter().filter(|(key, _)| key == name).count();

        names.into_iter().find(|name| count(name) > 1)
    }

    /// Builds the address that brings the browser back to this request after a login.
    fn after_login(&self) -> String {
        let kept = self
            .pairs
            .iter()
            .filter(|(key, _)| !SPENT_BY_LOGIN.contains(&key.as_str()));
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(kept)
            .finish();

        format!("{}?{query}", oauth::AUTHORIZE_PATH)
    }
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
    /// Builds the redirect that carries `answer` to the client, with `state` and `iss`.
    fn back(&self, issuer: &str, answer: &[(&str, &str)]) -> axum::response::Response {
        // The address matched a registered one, and those all parse.
        let Ok(mut location) = url::Url::parse(&self.redirect_uri) else {
            return invalid();
        };

        let state = self.state.as_deref().map(|state| ("state", state));
        let pairs = answer.iter().copied().chain(state).chain([("iss", issuer)]);

        location.query_pairs_mut().extend_pairs(pairs);

        let headers = [(header::LOCATION, String::from(location))];

        (http::StatusCode::FOUND, headers).into_response()
    }

    /// Builds the redirect that tells the client why the request was refused.
    fn refuse(&self, issuer: &str, refusal: &Refusal) -> axum::response::Response {
        let answer = [
            ("error", refusal.error),
            ("error_description", refusal.description),
        ];

        self.back(issuer, &answer)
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
}

/// What the `prompt` parameter asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Prompt {
    /// `none`: answer without showing a page, or fail.
    none: bool,

    /// `login` or `select_account`: sign the person in again, whatever session there is.
    login: bool,
}

/// A request that passed every check that needs no session.
struct Request {
    /// The scopes asked for, each one once, `openid` among them.
    scopes: Vec<String>,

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
    fn read(parameters: &Parameters, client: &client::Client) -> Result<Self, Refusal> {
        if parameters.repeated().is_some() {
            return Err(Refusal::invalid_request("a parameter is repeated"));
        }

        check_shape(parameters, client)?;

        Ok(Self {
            scopes: read_scopes(parameters, client)?,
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
fn check_shape(parameters: &Parameters, client: &client::Client) -> Result<(), Refusal> {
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

/// Reads `scope`: `openid` is required, and every scope must be registered for the client.
fn read_scopes(parameters: &Parameters, client: &client::Client) -> Result<Vec<String>, Refusal> {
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

    if !scopes.iter().any(|scope| scope == "openid") {
        return Err(Refusal::invalid_scope("scope must include openid"));
    }

    Ok(scopes)
}

/// Reads `nonce`, which is optional.
fn read_nonce(parameters: &Parameters) -> Result<Option<String>, Refusal> {
    let nonce = parameters.get("nonce");

    if nonce.is_some_and(|nonce| nonce.len() > MAX_NONCE_LENGTH) {
        return Err(Refusal::invalid_request("nonce is too long"));
    }

    Ok(nonce.map(str::to_owned))
}

/// Reads the PKCE challenge, which every client must send, with the `S256` method.
fn read_challenge(parameters: &Parameters) -> Result<String, Refusal> {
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
fn read_prompt(parameters: &Parameters) -> Result<Prompt, Refusal> {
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
    })
}

/// Reads `max_age`, a whole number of seconds.
fn read_max_age(parameters: &Parameters) -> Result<Option<i64>, Refusal> {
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
fn invalid() -> axum::response::Response {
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
async fn find_target(
    state: &server::State,
    parameters: &Parameters,
) -> Result<Option<(client::Client, Target)>, page::Error> {
    let single = |name: &str| {
        parameters
            .pairs
            .iter()
            .filter(|(key, _)| key == name)
            .count()
            == 1
    };

    // The two parameters that decide where the answer goes must each be there once.
    if !single("client_id") || !single("redirect_uri") {
        return Ok(None);
    }

    let client_id = parameters.get("client_id").unwrap_or_default();
    let redirect_uri = parameters.get("redirect_uri").unwrap_or_default();

    let Some(client) = client::find(state.store(), client_id).await? else {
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
async fn signed_in(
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

/// Answers `GET` and `POST /oauth/authorize`.
async fn authorize(
    extract::State(state): extract::State<server::State>,
    headers: http::HeaderMap,
    extract::RawForm(encoded): extract::RawForm,
) -> Result<axum::response::Response, page::Error> {
    let parameters = Parameters::parse(&encoded);
    let issuer = state.settings().issuer.as_str();

    let Some((client, target)) = find_target(&state, &parameters).await? else {
        return Ok(invalid());
    };

    let request = match Request::read(&parameters, &client) {
        Ok(request) => request,
        Err(refusal) => return Ok(target.refuse(issuer, &refusal)),
    };

    let now = store::now();
    let current = signed_in(&state, &headers, now).await?;

    let Some(current) = current.filter(|current| request.accepts(current, now)) else {
        return Ok(ask_to_sign_in(&parameters, &target, issuer, request.prompt));
    };

    let approval = grant::Approval {
        client_id: client.id,
        user_id: current.user_id,
        session_id: current.id,
        redirect_uri: target.redirect_uri.clone(),
        scope: request.scopes.join(" "),
        nonce: request.nonce,
        code_challenge: request.code_challenge,
    };

    let code = grant::issue_code(state.store(), state.settings(), &approval, now).await?;

    Ok(target.back(issuer, &[("code", code.expose())]))
}

/// Sends the browser to the login page, to come back to the same request. A request with
/// `prompt=none` may not show a page, so its client is told that a login is required.
fn ask_to_sign_in(
    parameters: &Parameters,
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

    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("reauth", "1")
        .append_pair("return_to", &parameters.after_login())
        .finish();
    let location = format!("{}?{query}", login::PATH);

    (http::StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}
