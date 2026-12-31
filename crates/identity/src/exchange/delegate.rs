//! Token exchange (RFC 8693): a service trades the token it was called with for one to call
//! the next service with, for the same person.
//!
//! An access token is for one API, so a service cannot pass on the one it got. Only the client
//! that an API names can trade its tokens, and only for another API. The new token never lives
//! longer than the one it came from, and `act` names every service it went through.

use super::Login;
use super::Sender;
use super::Subject;
use super::Tokens;
use crate::client;
use crate::event;
use crate::introspect;
use crate::oauth;
use crate::oauth::Failure;
use crate::resource;
use crate::server;
use crate::store;
use crate::token;
use crate::user;
use crate::userinfo;

/// The only type of token that is traded, and that comes back.
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// How many services a token can go through. Nobody needs as many, and it keeps two services
/// that call each other from growing a token without end.
const LONGEST_CHAIN: usize = 8;

/// Refuses what this grant does not do, instead of ignoring it.
fn check_parameters(parameters: &oauth::Parameters) -> Result<&str, Failure> {
    let is_access = |name| parameters.get(name) == Some(ACCESS_TOKEN);

    if parameters.get("actor_token").is_some() || parameters.get("actor_token_type").is_some() {
        return Err(Failure::invalid_request(
            "actor_token is not supported: the client that asks is the actor",
        ));
    }

    if parameters.get("audience").is_some() {
        return Err(Failure::invalid_request(
            "audience is not supported: name the API with resource",
        ));
    }

    if parameters.get("requested_token_type").is_some() && !is_access("requested_token_type") {
        return Err(Failure::invalid_request(
            "requested_token_type can only be an access token",
        ));
    }

    if !is_access("subject_token_type") {
        return Err(Failure::invalid_request(
            "subject_token_type has to be an access token",
        ));
    }

    let token = parameters.get("subject_token");

    token.ok_or_else(|| Failure::invalid_request("subject_token is required"))
}

/// Verifies the token that a service was called with, and returns its claims with the session
/// of its person.
///
/// It has to be one that introspection calls active, for an API that the client speaks for.
async fn verified(
    state: &server::State,
    client: &client::Client,
    presented: &str,
    now: i64,
) -> Result<(token::AccessClaims, String), Failure> {
    let refused = || Failure::invalid_request("subject_token is not valid");
    let claims = introspect::good_access(state, presented, now)
        .await?
        .ok_or_else(refused)?;
    let speaks = resource::is_spoken_for(state.store(), &claims.aud, &client.id).await;

    // The same answer as for a bad token, so that nobody learns whose token they found.
    if !speaks.map_err(|error| Failure::fault(&error))? {
        return Err(refused());
    }

    let Some(session_id) = claims.sid.clone() else {
        return Err(Failure::invalid_request(
            "subject_token is about no person: use client_credentials",
        ));
    };

    let services = std::iter::successors(claims.act.as_ref(), |actor| actor.act.as_deref());

    if services.count() >= LONGEST_CHAIN {
        return Err(Failure::invalid_request(
            "subject_token went through too many services",
        ));
    }

    Ok((claims, session_id))
}

/// Trades an access token for one for another API.
///
/// The scopes are the ones that the client is registered for, that belong to the API it
/// names, and that the person may hold.
pub(super) async fn token_exchange(
    state: &server::State,
    sender: &Sender<'_>,
    parameters: &oauth::Parameters,
) -> Result<Tokens, Failure> {
    let client = sender.client;

    // Registration holds a client to both. This holds even if a row says otherwise.
    if client.kind != client::Kind::Confidential || !client.trusted {
        return Err(Failure::unauthorized_client(
            "only a trusted client with a secret may exchange a token",
        ));
    }

    let presented = check_parameters(parameters)?;
    let now = store::now();
    let (claims, session_id) = verified(state, client, presented, now).await?;

    if parameters.get("resource").is_none() && parameters.get("scope").is_none() {
        return Err(Failure::invalid_request(
            "resource or scope has to say which API the new token is for",
        ));
    }

    let (scopes, api) = super::requested(state, client, parameters).await?;
    let api = api.ok_or_else(|| {
        Failure::invalid_target("a token can only be exchanged for one of a registered API")
    })?;
    let login = Login::load(state, sender, &session_id, now).await?;
    let allowed = user::allowed_scopes(state.store(), &login.user.id, scopes).await;
    let scope = allowed.map_err(|error| Failure::fault(&error))?.join(" ");
    let released = userinfo::Claims::of(state.store(), &login.user, &scope, &client.id).await;
    let subject = Subject {
        id: &login.user.id,
        session_id: Some(&login.session.id),
        audience: Some(&api.identifier),
        groups: released.map_err(|error| Failure::fault(&error))?.groups,
        actor: Some(token::Actor {
            sub: client.id.clone(),
            act: claims.act.map(Box::new),
        }),
        expires_at: Some(claims.exp),
    };
    let mut tokens = super::access_token(state, client, subject, &scope, now)?;

    tokens.issued_token_type = Some(ACCESS_TOKEN);

    let entry = sender
        .event(event::Kind::TokensGranted)
        .subject(login.user.id.as_str())
        .detail("grant", client::Grant::TokenExchange.as_str())
        .detail("scope", tokens.scope.as_str())
        .detail("from", claims.aud)
        .detail("for", api.identifier);

    event::record(state.store(), entry).await;

    Ok(tokens)
}
