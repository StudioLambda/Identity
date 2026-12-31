//! The token endpoint: where a client trades what it holds for tokens.
//!
//! `POST /oauth/token` takes a form and answers with JSON. Every request goes through
//! two steps:
//!
//! 1. [`authenticate`] finds out which client is asking. A confidential client proves
//!    itself with its secret, in the `Authorization` header (`client_secret_basic`) or in
//!    the form (`client_secret_post`). A public client only names itself.
//! 2. The `grant_type` decides what is traded. For `authorization_code` it is the code of
//!    a login, with the PKCE verifier and the redirect address of that login. For
//!    `refresh_token` it is the refresh token of an earlier answer, which is used up and
//!    replaced.
//!
//!    For `client_credentials` it is nothing but the secret: a machine gets an access
//!    token for itself, with no person, no ID token and no refresh token. For a device
//!    code it is a login that a person approves on another device: see [`crate::device`].
//!
//! A refresh token lives as long as its session: until the absolute end of the session,
//! and no longer than the idle limit of the session after its last use. A token that is
//! presented twice ends every token of its login.
//!
//! A failure is the JSON of RFC 6749, section 5.2. Nothing here is ever cached.

mod delegate;
mod device;

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;
use base64::Engine;

use crate::authorize;
use crate::client;
use crate::document;
use crate::event;
use crate::grant;
use crate::limiter;
use crate::oauth;
use crate::oauth::Failure;
use crate::resource;
use crate::server;
use crate::session;
use crate::store;
use crate::token;
use crate::user;
use crate::userinfo;

/// What a successful token request is answered with (RFC 6749, section 5.1).
#[derive(Debug, serde::Serialize)]
struct Tokens {
    /// The access token, a JWT.
    access_token: String,

    /// How the access token is presented: always `Bearer`.
    token_type: &'static str,

    /// The life of the access token, in seconds.
    expires_in: u64,

    /// The scopes the tokens carry, separated by a space.
    scope: String,

    /// The ID token, when a person signed in.
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,

    /// The refresh token, when the client may refresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,

    /// What kind of token `access_token` is, in the answer to a token exchange.
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_token_type: Option<&'static str>,
}

/// What a client presented to say who it is.
struct Credentials {
    /// The `client_id`.
    id: String,

    /// The secret, when the client sent one.
    secret: Option<String>,

    /// Whether they came in the `Authorization` header.
    basic: bool,
}

/// Returns the token endpoint, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::exchange::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(oauth::TOKEN_PATH, routing::post(token))
        .route(oauth::DEVICE_PATH, routing::post(device::authorize))
}

/// Decodes one half of `Basic` credentials, which RFC 6749 has form-encoded before the
/// base64. An id or a secret with a bare `&` or `=` is not one of ours.
fn decode_basic_part(part: &str) -> Option<String> {
    let mut pairs = url::form_urlencoded::parse(part.as_bytes());
    let (decoded, rest) = pairs.next()?;

    (rest.is_empty() && pairs.next().is_none()).then(|| decoded.into_owned())
}

/// Reads the credentials of the `Authorization: Basic` header, when there is one.
fn basic_credentials(headers: &http::HeaderMap) -> Result<Option<Credentials>, Failure> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };

    let malformed =
        || Failure::invalid_client("the Authorization header is not Basic credentials", true);
    let text = value.to_str().map_err(|_| malformed())?;
    let (scheme, encoded) = text.split_once(' ').ok_or_else(malformed)?;

    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(malformed());
    }

    let engine = base64::engine::general_purpose::STANDARD;
    let bytes = engine.decode(encoded.trim()).map_err(|_| malformed())?;
    let decoded = String::from_utf8(bytes).map_err(|_| malformed())?;
    let (id, secret) = decoded.split_once(':').ok_or_else(malformed)?;

    Ok(Some(Credentials {
        id: decode_basic_part(id).ok_or_else(malformed)?,
        secret: Some(decode_basic_part(secret).ok_or_else(malformed)?),
        basic: true,
    }))
}

/// Reads what the client presented, from the header or from the form, never from both.
fn credentials(
    headers: &http::HeaderMap,
    parameters: &oauth::Parameters,
) -> Result<Credentials, Failure> {
    let in_form = parameters.get("client_id");
    let secret_in_form = parameters.get("client_secret");

    if let Some(basic) = basic_credentials(headers)? {
        let other_client = in_form.is_some_and(|id| id != basic.id);

        if secret_in_form.is_some() || other_client {
            return Err(Failure::invalid_request(
                "the client authenticated in two ways",
            ));
        }

        return Ok(basic);
    }

    let Some(id) = in_form else {
        return Err(Failure::invalid_client(
            "the request names no client",
            false,
        ));
    };

    Ok(Credentials {
        id: id.to_owned(),
        secret: secret_in_form.map(str::to_owned),
        basic: false,
    })
}

/// Finds out which client sent a request, and checks its secret.
///
/// A confidential client must present its secret, which is compared in constant time. A
/// public client has none, and one that sends a secret anyway is refused: it is
/// misconfigured, or it is not the client it names.
///
/// # Errors
///
/// Returns `invalid_client` with status 401 when the client is unknown or does not prove
/// itself, `invalid_request` when it authenticates in two ways, and `server_error` when the
/// store fails.
pub(crate) async fn authenticate(
    state: &server::State,
    headers: &http::HeaderMap,
    parameters: &oauth::Parameters,
) -> Result<client::Client, Failure> {
    let presented = credentials(headers, parameters)?;
    let refused = |description| Failure::invalid_client(description, presented.basic);
    let found = client::find(state.store(), &presented.id).await;

    let known = found.map_err(|error| Failure::fault(&error))?;
    let accepted = known.filter(|client| document::is_accepted(state.settings(), &client.id));

    let Some(client) = accepted else {
        return Err(refused("the client is unknown or its secret is wrong"));
    };

    let proven = match (client.kind, presented.secret.as_deref()) {
        (client::Kind::Confidential, Some(secret)) => client.verify_secret(secret, store::now()),
        (client::Kind::Confidential, None) => false,
        (client::Kind::Public, None) => true,
        (client::Kind::Public, Some(_)) => {
            return Err(refused(
                "a public client has no secret and must not send one",
            ));
        }
    };

    if !proven {
        return Err(refused("the client is unknown or its secret is wrong"));
    }

    document::touch(state.store(), &client, store::now())
        .await
        .map_err(|error| Failure::fault(&error))?;

    Ok(client)
}

/// The client that proved itself at the token endpoint, and where it calls from.
struct Sender<'a> {
    /// The client.
    client: &'a client::Client,

    /// The address of the request.
    address: &'a str,
}

/// Provides what the audit log needs from the client.
impl Sender<'_> {
    /// Starts an event that the client caused.
    fn event(&self, kind: event::Kind) -> event::Entry {
        event::Entry::new(kind)
            .actor(self.client.id.as_str())
            .address(self.address)
    }
}

/// Answers `POST /oauth/token`.
async fn token(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let parameters = oauth::Parameters::parse(&body);

    match respond(&state, &headers, &parameters, &address).await {
        Ok(tokens) => axum::Json(tokens).into_response(),
        Err(failure) => failure.into_response(),
    }
}

/// Authenticates the client and hands the request to its grant.
async fn respond(
    state: &server::State,
    headers: &http::HeaderMap,
    parameters: &oauth::Parameters,
    address: &str,
) -> Result<Tokens, Failure> {
    if parameters.count("resource") > 1 {
        return Err(Failure::invalid_target("a token is for one resource"));
    }

    if parameters.has_repeats() {
        return Err(Failure::invalid_request("a parameter is repeated"));
    }

    let client = authenticate(state, headers, parameters).await?;

    let Some(grant_type) = parameters.get("grant_type") else {
        return Err(Failure::invalid_request("grant_type is required"));
    };

    let Some(grant) = client::Grant::parse(grant_type) else {
        return Err(Failure::unsupported_grant_type(
            "this grant type does not exist here",
        ));
    };

    if !client.allows_grant(grant) {
        return Err(Failure::unauthorized_client(
            "the client is not registered for this grant type",
        ));
    }

    let sender = Sender {
        client: &client,
        address,
    };

    let issued = match grant {
        client::Grant::AuthorizationCode => authorization_code(state, &sender, parameters).await,
        client::Grant::RefreshToken => refresh_token(state, &sender, parameters).await,
        client::Grant::ClientCredentials => client_credentials(state, &sender, parameters).await,
        client::Grant::DeviceCode => device::device_code(state, &sender, parameters).await,
        client::Grant::TokenExchange => delegate::token_exchange(state, &sender, parameters).await,
    };

    let tokens = issued?;

    state.metrics().count_tokens(grant);

    Ok(tokens)
}

/// Trades the code of a login for tokens.
///
/// The three parameters are looked at before the code is used, so a request that forgot
/// one does not burn it. After that the code is spent, whatever the outcome: a wrong
/// verifier or a wrong redirect address ends this login.
async fn authorization_code(
    state: &server::State,
    sender: &Sender<'_>,
    parameters: &oauth::Parameters,
) -> Result<Tokens, Failure> {
    let client = sender.client;
    let required = |name, missing| {
        parameters
            .get(name)
            .ok_or(Failure::invalid_request(missing))
    };
    let code = required("code", "code is required")?;
    let redirect_uri = required("redirect_uri", "redirect_uri is required")?;
    let verifier = required(
        "code_verifier",
        "code_verifier is required: every client uses PKCE",
    )?;
    let now = store::now();
    let redeemed = grant::redeem_code(state.store(), code, &client.id, now).await;

    let granted = match redeemed.map_err(|error| Failure::fault(&error))? {
        grant::Redemption::Redeemed(granted) => granted,
        grant::Redemption::Reused(granted) => {
            // Whoever traded the code first may not be the client. Its refresh tokens end.
            let reason = "an authorization code was presented twice";

            end_family(state, sender, &granted.id, &granted.user_id, reason).await?;

            return Err(Failure::invalid_grant("the code is not valid"));
        }
        grant::Redemption::Refused => return Err(Failure::invalid_grant("the code is not valid")),
    };

    if granted.redirect_uri != redirect_uri {
        return Err(Failure::invalid_grant(
            "redirect_uri is not the one of the login",
        ));
    }

    if !granted.verifies(verifier) {
        return Err(Failure::invalid_grant(
            "code_verifier does not match the challenge of the login",
        ));
    }

    let audience = granted.audience.as_deref();

    check_resource(state, parameters, audience)?;

    let login = Login::load(state, sender, &granted.session_id, now).await?;
    let asked = Asked {
        scope: &granted.scope,
        audience,
        nonce: granted.nonce.clone(),
    };
    let mut tokens = login.tokens(state, client, asked, now).await?;

    if client.allows_grant(client::Grant::RefreshToken) {
        let expires_at = login.refresh_expiry(state, now);
        let issued = grant::issue_refresh(state.store(), &granted.origin(), expires_at, now).await;
        let refresh = issued
            .map_err(|error| Failure::fault(&error))?
            .ok_or_else(|| Failure::invalid_grant("the code is not valid"))?;

        tokens.refresh_token = Some(refresh.expose().to_owned());
    }

    let entry = sender
        .event(event::Kind::TokensGranted)
        .subject(granted.user_id.as_str())
        .detail("grant", client::Grant::AuthorizationCode.as_str())
        .detail("scope", tokens.scope.as_str());

    event::record(state.store(), entry).await;

    Ok(tokens)
}

/// Checks that a request which names a resource names the one of its login, because a login
/// cannot move from one API to another.
fn check_resource(
    state: &server::State,
    parameters: &oauth::Parameters,
    audience: Option<&str>,
) -> Result<(), Failure> {
    let expected = audience.unwrap_or(&state.settings().issuer);

    match parameters.get("resource") {
        Some(resource) if resource != expected => Err(Failure::invalid_target(
            "resource is not the one of the login",
        )),
        _ => Ok(()),
    }
}

/// Ends every refresh token of a login after a sign of theft, and logs why.
async fn end_family(
    state: &server::State,
    sender: &Sender<'_>,
    family_id: &str,
    user_id: &str,
    reason: &'static str,
) -> Result<(), Failure> {
    let client = sender.client;
    let revoked = grant::revoke_family(state.store(), family_id).await;
    let ended = revoked.map_err(|error| Failure::fault(&error))?;

    tracing::warn!(client = client.id, family = family_id, ended, "{reason}");

    let entry = sender.event(event::Kind::RefreshReused).subject(user_id);

    event::record(state.store(), entry).await;

    Ok(())
}

/// Returns the scopes of a refresh request: the ones of the login, or the fewer ones the
/// request asks for.
fn narrowed_scope(parameters: &oauth::Parameters, granted: &str) -> Result<String, Failure> {
    let Some(asked) = parameters.get("scope") else {
        return Ok(granted.to_owned());
    };

    let has = |scope: &str| granted.split(' ').any(|held| held == scope);
    let scopes: Vec<&str> = asked.split(' ').filter(|scope| !scope.is_empty()).collect();

    if !scopes.iter().all(|scope| has(scope)) {
        return Err(Failure::invalid_scope(
            "scope asks for more than the login granted",
        ));
    }

    Ok(scopes.join(" "))
}

/// Trades a refresh token for new tokens and its own successor.
///
/// A token that was used before is a sign of theft: the thief or the client is now
/// presenting a copy. Nobody can tell which, so every token of that login ends, and the
/// person signs in again.
async fn refresh_token(
    state: &server::State,
    sender: &Sender<'_>,
    parameters: &oauth::Parameters,
) -> Result<Tokens, Failure> {
    let client = sender.client;
    let refused = || Failure::invalid_grant("the refresh token is not valid");
    let twice = "a refresh token was presented twice";
    let presented = parameters
        .get("refresh_token")
        .ok_or(Failure::invalid_request("refresh_token is required"))?;
    let now = store::now();
    let found = grant::find_refresh(state.store(), presented, &client.id).await;
    let held = found
        .map_err(|error| Failure::fault(&error))?
        .ok_or_else(refused)?;

    if held.rotated_at.is_some() {
        end_family(state, sender, &held.family_id, &held.user_id, twice).await?;

        return Err(refused());
    }

    if now >= held.expires_at {
        return Err(refused());
    }

    let audience = held.audience.as_deref();

    check_resource(state, parameters, audience)?;

    let scope = narrowed_scope(parameters, &held.scope)?;
    let login = Login::load(state, sender, &held.session_id, now).await?;
    let expires_at = login.refresh_expiry(state, now);
    let rotated = grant::rotate_refresh(state.store(), presented, expires_at, now).await;

    // Another request used the token between our read and our write.
    let Some(successor) = rotated.map_err(|error| Failure::fault(&error))? else {
        end_family(state, sender, &held.family_id, &held.user_id, twice).await?;

        return Err(refused());
    };

    let asked = Asked {
        scope: &scope,
        audience,
        nonce: None,
    };
    let mut tokens = login.tokens(state, client, asked, now).await?;

    tokens.refresh_token = Some(successor.expose().to_owned());

    Ok(tokens)
}

/// What a token request of a login asks for.
struct Asked<'a> {
    /// The scopes of the login, or the fewer ones of the request, separated by a space.
    scope: &'a str,

    /// The identifier of the API the login is for, or `None` for Identity itself.
    audience: Option<&'a str>,

    /// The `nonce` of the login, for the first ID token.
    nonce: Option<String>,
}

/// A person who is signed in: the session and its user, both still good.
struct Login {
    /// The session the tokens belong to.
    session: session::Session,

    /// The user of the session.
    user: user::User,
}

/// Provides loading a login and signing its tokens.
impl Login {
    /// Reads the session and its user, and refuses when either has ended: the session
    /// was revoked or has expired, or the user was removed or disabled. It refuses a user
    /// whom the client does not let in as well, so leaving a group counts from the next
    /// refresh on.
    async fn load(
        state: &server::State,
        sender: &Sender<'_>,
        session_id: &str,
        now: i64,
    ) -> Result<Self, Failure> {
        let ended = || Failure::invalid_grant("the login this belongs to has ended");
        let found = session::get(state.store(), state.settings(), session_id, now).await;
        let session = found
            .map_err(|error| Failure::fault(&error))?
            .ok_or_else(ended)?;
        let owner = user::find(state.store(), &session.user_id).await;
        let user = owner
            .map_err(|error| Failure::fault(&error))?
            .ok_or_else(ended)?;

        if user.is_disabled() {
            return Err(ended());
        }

        let admitted = client::admits(state.store(), sender.client, &user.id).await;

        if !admitted.map_err(|error| Failure::fault(&error))? {
            authorize::record_denial(state, sender.client, &user.id, sender.address).await;

            return Err(Failure::invalid_grant(
                "the person may not use this application",
            ));
        }

        if sender.client.requires_second_factor && !session.has_second_factor() {
            return Err(Failure::invalid_grant(
                "the application needs a login with a second factor",
            ));
        }

        Ok(Self { session, user })
    }

    /// Returns when a refresh token issued now stops working: after the idle limit of the
    /// session, and never after the session itself.
    fn refresh_expiry(&self, state: &server::State, now: i64) -> i64 {
        let idle = state.settings().session_idle_ttl.as_secs();
        let idle_end = now.saturating_add(i64::try_from(idle).unwrap_or(i64::MAX));

        idle_end.min(self.session.expires_at)
    }

    /// Signs an access token and an ID token for this login, with the algorithm the
    /// client is registered for. The scopes are held against the client and the user once
    /// more, so a scope that was taken from the client, or a person who is no administrator
    /// any more, is gone at the next refresh. The ID token says about the user what the
    /// scopes release, as `UserInfo` does. A login for an API without `openid` has none.
    async fn tokens(
        &self,
        state: &server::State,
        client: &client::Client,
        asked: Asked<'_>,
        now: i64,
    ) -> Result<Tokens, Failure> {
        let settings = state.settings();
        let keys = state.keys().snapshot();
        let registered = asked
            .scope
            .split(' ')
            .filter(|scope| client.allows_scope(scope));
        let granted = registered.map(str::to_owned).collect();
        let allowed = user::allowed_scopes(state.store(), &self.user.id, granted).await;
        let scope = allowed.map_err(|error| Failure::fault(&error))?.join(" ");
        let scope = scope.as_str();
        let released = userinfo::Claims::of(state.store(), &self.user, scope, &client.id).await;
        let about = released.map_err(|error| Failure::fault(&error))?;
        let subject = Subject {
            id: &self.user.id,
            session_id: Some(&self.session.id),
            audience: asked.audience,
            groups: about.groups.clone(),
            actor: None,
            expires_at: None,
        };
        let mut tokens = access_token(state, client, subject, scope, now)?;

        if !scope.split(' ').any(|scope| scope == "openid") {
            return Ok(tokens);
        }

        let lifetime = i64::try_from(tokens.expires_in).unwrap_or(i64::MAX);

        let id = token::IdClaims {
            iss: settings.issuer.clone(),
            sub: about.sub,
            aud: client.id.clone(),
            iat: now,
            exp: now.saturating_add(lifetime),
            auth_time: self.session.created_at,
            nonce: asked.nonce,
            amr: self.session.amr.clone(),
            sid: Some(self.session.id.clone()),
            at_hash: Some(token::access_token_hash(&tokens.access_token)),
            name: about.name,
            updated_at: about.updated_at,
            email: about.email,
            email_verified: about.email_verified,
            groups: about.groups,
            attributes: about.attributes,
        };

        let id_token = token::sign_id(&keys, client.signing_algorithm, &id)
            .map_err(|error| Failure::fault(&error))?;

        tokens.id_token = Some(id_token);

        Ok(tokens)
    }
}

/// Whom an access token is about, and which API it is for.
struct Subject<'a> {
    /// The `sub` claim: the id of a user, or of a client that acts for itself.
    id: &'a str,

    /// The session the token belongs to, when a person signed in.
    session_id: Option<&'a str>,

    /// The identifier of the API, or `None` for Identity itself: `UserInfo` and the
    /// management API.
    audience: Option<&'a str>,

    /// The names of the groups of the user, when the scopes release them.
    groups: Option<Vec<String>>,

    /// The service that acts for the user, when the token comes from an exchange.
    actor: Option<token::Actor>,

    /// When the token has to have expired, in Unix seconds, or `None` for its usual life.
    expires_at: Option<i64>,
}

/// Returns the scopes that an access token carries: for an API only its own ones, because
/// the built-in ones mean nothing there. A request has scopes of one API at most.
fn carried_scope(scope: &str, audience: Option<&str>) -> String {
    let is_carried = |scope: &&str| audience.is_none() || !oauth::is_scope(scope);
    let carried: Vec<&str> = scope
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .filter(is_carried)
        .collect();

    carried.join(" ")
}

/// Signs an access token (RFC 9068) with the algorithm the client is registered for, and
/// returns the answer that carries it and nothing else. The answer names every scope that was
/// granted, and the token only the ones of its API.
fn access_token(
    state: &server::State,
    client: &client::Client,
    subject: Subject<'_>,
    scope: &str,
    now: i64,
) -> Result<Tokens, Failure> {
    let settings = state.settings();
    let usual = i64::try_from(settings.access_token_ttl.as_secs()).unwrap_or(i64::MAX);
    let latest = now.saturating_add(usual);
    let expires_at = subject.expires_at.map_or(latest, |end| end.min(latest));

    let claims = token::AccessClaims {
        iss: settings.issuer.clone(),
        sub: subject.id.to_owned(),
        aud: subject.audience.unwrap_or(&settings.issuer).to_owned(),
        client_id: client.id.clone(),
        scope: carried_scope(scope, subject.audience),
        iat: now,
        exp: expires_at,
        jti: uuid::Uuid::now_v7().to_string(),
        sid: subject.session_id.map(str::to_owned),
        // Identity knows the groups itself, so only another API is told.
        groups: subject.groups.filter(|_| subject.audience.is_some()),
        act: subject.actor,
    };

    let keys = state.keys().snapshot();
    let signed = token::sign_access(&keys, client.signing_algorithm, &claims);

    Ok(Tokens {
        access_token: signed.map_err(|error| Failure::fault(&error))?,
        token_type: "Bearer",
        expires_in: u64::try_from(expires_at.saturating_sub(now)).unwrap_or_default(),
        scope: scope.to_owned(),
        id_token: None,
        refresh_token: None,
        issued_token_type: None,
    })
}

/// Returns the scopes that a client asks for in its own name, and the API they are for, or
/// `None` for Identity itself.
///
/// They are the ones the request names, which must all be registered for the client. A request
/// that names none asks for every registered scope, or for those of the `resource` it names.
async fn requested(
    state: &server::State,
    client: &client::Client,
    parameters: &oauth::Parameters,
) -> Result<(Vec<String>, Option<resource::Audience>), Failure> {
    let issuer = state.settings().issuer.as_str();
    let resource = parameters.get("resource");
    let asked = parameters.get("scope").unwrap_or_default();
    let mut scopes: Vec<String> = Vec::new();

    for scope in asked.split(' ').filter(|scope| !scope.is_empty()) {
        if !client.allows_scope(scope) {
            return Err(Failure::invalid_scope(
                "a scope is not registered for the client",
            ));
        }

        if !scopes.iter().any(|kept| kept == scope) {
            scopes.push(scope.to_owned());
        }
    }

    if scopes.is_empty() {
        let implied = resource::implied(state.store(), issuer, resource, &client.scopes).await;

        scopes = implied.map_err(|error| Failure::fault(&error))?;
    }

    let resolved = resource::resolve(state.store(), issuer, resource, &scopes, client).await;
    let api = resolved
        .map_err(|error| Failure::fault(&error))?
        .map_err(Failure::invalid_target)?;

    Ok((scopes, api))
}

/// Gives a machine an access token for itself.
///
/// The token is about the client: `sub` is its id, and there is no session. Its scopes are
/// the ones of [`requested`]. No group limits them: nobody but the registration decides what a machine may do.
async fn client_credentials(
    state: &server::State,
    sender: &Sender<'_>,
    parameters: &oauth::Parameters,
) -> Result<Tokens, Failure> {
    let client = sender.client;
    // Registration refuses this grant for a public client. This holds even if a row says
    // otherwise.
    if client.kind != client::Kind::Confidential {
        return Err(Failure::unauthorized_client(
            "only a confidential client may use client_credentials",
        ));
    }

    let (scopes, api) = requested(state, client, parameters).await?;
    let subject = Subject {
        id: &client.id,
        session_id: None,
        audience: api.as_ref().map(|api| api.identifier.as_str()),
        groups: None,
        actor: None,
        expires_at: None,
    };

    let tokens = access_token(state, client, subject, &scopes.join(" "), store::now())?;
    let entry = sender
        .event(event::Kind::TokensGranted)
        .subject(client.id.as_str())
        .detail("grant", client::Grant::ClientCredentials.as_str())
        .detail("scope", tokens.scope.as_str());

    event::record(state.store(), entry).await;

    Ok(tokens)
}
