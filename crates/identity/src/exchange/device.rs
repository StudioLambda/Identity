//! The device grant (RFC 8628): `POST /oauth/device` gives a device its two codes, and the token
//! endpoint tells it to wait until a person has decided. The rest is in [`crate::device`].

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;

use super::Asked;
use super::Login;
use super::Sender;
use super::Tokens;
use super::authenticate;
use super::requested;
use crate::client;
use crate::device;
use crate::event;
use crate::grant;
use crate::limiter;
use crate::oauth;
use crate::oauth::Failure;
use crate::server;
use crate::store;

/// The two codes, and how to use them (RFC 8628, section 3.2).
#[derive(serde::Serialize)]
pub(super) struct Codes {
    /// The code the device waits with.
    device_code: String,

    /// The code the device shows.
    user_code: String,

    /// The address of the page where a person types it.
    verification_uri: String,

    /// The same with the code in it, for a QR code.
    verification_uri_complete: String,

    /// How long the codes work, in seconds.
    expires_in: u64,

    /// How long the device waits between two questions, in seconds.
    interval: i64,
}

/// Answers `POST /oauth/device`.
pub(super) async fn authorize(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let parameters = oauth::Parameters::parse(&body);

    match issue(&state, &headers, &parameters, address).await {
        Ok(codes) => axum::Json(codes).into_response(),
        Err(failure) => failure.into_response(),
    }
}

/// Checks what a device asks for, as the authorization endpoint does, and stores it.
async fn issue(
    state: &server::State,
    headers: &http::HeaderMap,
    parameters: &oauth::Parameters,
    address: String,
) -> Result<Codes, Failure> {
    if parameters.count("resource") > 1 {
        return Err(Failure::invalid_target("a token is for one resource"));
    }

    if parameters.has_repeats() {
        return Err(Failure::invalid_request("a parameter is repeated"));
    }

    let client = authenticate(state, headers, parameters).await?;

    if !client.allows_grant(client::Grant::DeviceCode) {
        return Err(Failure::unauthorized_client(
            "the client is not registered for this grant type",
        ));
    }

    let (scopes, api) = requested(state, &client, parameters).await?;

    if api.is_none() && !scopes.iter().any(|scope| scope == "openid") {
        return Err(Failure::invalid_scope(
            "scope must include openid, or a scope of an API",
        ));
    }

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    let request = device::Request {
        client_id: client.id,
        scope: scopes.join(" "),
        api_id: api.map(|api| api.id),
        address,
        user_agent: user_agent.unwrap_or_default().to_owned(),
    };
    let settings = state.settings();
    let issued = device::issue(state.store(), settings, &request, store::now()).await;
    let codes = issued.map_err(|error| Failure::fault(&error))?;
    let page = format!("{}{}", settings.issuer, device::page::PATH);

    Ok(Codes {
        device_code: codes.device_code.expose().to_owned(),
        verification_uri_complete: format!("{page}?user_code={}", codes.user_code),
        verification_uri: page,
        user_code: codes.user_code,
        expires_in: settings.device_code_ttl.as_secs(),
        interval: device::INTERVAL,
    })
}

/// Tells a device to go on waiting, or gives it the tokens of the login that a person approved.
pub(super) async fn device_code(
    state: &server::State,
    sender: &Sender<'_>,
    parameters: &oauth::Parameters,
) -> Result<Tokens, Failure> {
    let client = sender.client;
    let refused = || Failure::invalid_grant("the device code is not valid");
    let presented = parameters
        .get("device_code")
        .ok_or(Failure::invalid_request("device_code is required"))?;
    let now = store::now();
    let found = device::find(state.store(), presented, &client.id).await;
    let code = found
        .map_err(|error| Failure::fault(&error))?
        .filter(|code| code.used_at.is_none())
        .ok_or_else(refused)?;

    if code.refused_at.is_some() {
        return Err(Failure::access_denied());
    }

    if now >= code.expires_at {
        return Err(Failure::expired_token());
    }

    let (Some(user_id), Some(session_id)) = (&code.user_id, &code.session_id) else {
        return Err(if state.polls().is_early(&code.id, now) {
            Failure::slow_down()
        } else {
            Failure::authorization_pending()
        });
    };

    state.polls().forget(&code.id);

    let redeemed = device::redeem(state.store(), &code, now).await;

    if !redeemed.map_err(|error| Failure::fault(&error))? {
        return Err(refused());
    }

    let login = Login::load(state, sender, session_id, now).await?;
    let asked = Asked {
        scope: &code.scope,
        audience: code.api.as_ref().map(|api| api.identifier.as_str()),
        nonce: None,
    };
    let mut tokens = login.tokens(state, client, asked, now).await?;
    let (remember, parameters) = grant::remember_client(session_id, &client.id);

    // The client hears when this session ends, as it does with an authorization code.
    let remembered = state.store().client().execute(remember, parameters).await;

    remembered.map_err(|error| Failure::fault(&error))?;

    if client.allows_grant(client::Grant::RefreshToken) {
        let origin = grant::Origin {
            family_id: code.id.clone(),
            client_id: client.id.clone(),
            user_id: user_id.clone(),
            session_id: session_id.clone(),
            scope: code.scope.clone(),
            api_id: code.api.as_ref().map(|api| api.id.clone()),
        };
        let expires_at = login.refresh_expiry(state, now);
        let issued = grant::issue_refresh(state.store(), &origin, expires_at, now).await;
        let refresh = issued
            .map_err(|error| Failure::fault(&error))?
            .ok_or_else(refused)?;

        tokens.refresh_token = Some(refresh.expose().to_owned());
    }

    let entry = sender
        .event(event::Kind::TokensGranted)
        .subject(user_id.as_str())
        .detail("grant", client::Grant::DeviceCode.as_str())
        .detail("scope", tokens.scope.as_str());

    event::record(state.store(), entry).await;

    Ok(tokens)
}
