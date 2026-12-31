//! The management API under `/api/v1`, and the contract that describes it.
//!
//! The contract is made from the handlers. The documentation of a handler and of the fields it
//! reads and answers is what the contract says, so write it for the people who call the API,
//! and what only concerns the code as a `//` comment. [`contract`] adds what they share.
//!
//! This file holds what every handler shares, and each child holds the routes of one
//! resource:
//!
//! - [`Administrator`] and [`Person`] are the two ways to be allowed in. A handler takes
//!   one as an argument, so a route cannot forget to ask. Both read an access token from
//!   the `Authorization` header and never look at a cookie, so no other site can make a
//!   browser call the API.
//! - [`Body`] and [`Paging`] read the input, and [`List`] and [`Time`] write the output.
//! - [`Problem`] is every error.

use axum::extract;
use axum::http;
use utoipa::openapi::KnownFormat;
use utoipa::openapi::ObjectBuilder;
use utoipa::openapi::RefOr;
use utoipa::openapi::Schema;
use utoipa::openapi::SchemaFormat;
use utoipa::openapi::Type;
use utoipa_axum::router::OpenApiRouter;

use crate::client;
use crate::config;
use crate::event;
use crate::limiter;
use crate::oauth;
use crate::server;
use crate::session;
use crate::store;
use crate::token;
use crate::user;
use crate::userinfo;

pub(crate) use problem::Problem;

pub(crate) mod account;
mod apis;
mod attributes;
mod brand;
mod clients;
mod consents;
pub mod contract;
mod events;
mod factors;
mod groups;
mod instance;
mod keys;
pub(crate) mod problem;
mod providers;
mod sign_up;
mod users;
mod webhooks;

/// The path every route of the management API starts with.
pub const PREFIX: &str = "/api/v1";

/// How many entries a page has when the request does not say.
const DEFAULT_LIMIT: u32 = 50;

/// How many entries a page has at most.
const MAX_LIMIT: u32 = 200;

/// Returns the routes of the management API, with the contract when the settings ask for it.
///
/// # Examples
///
/// ```
/// use identity::api;
/// use identity::config;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()?;
/// let routes = api::routes(&settings);
/// # let _ = routes;
/// # Ok::<(), config::Error>(())
/// ```
pub fn routes(settings: &config::Settings) -> axum::Router<server::State> {
    let mut routes = resources();

    if settings.openapi {
        routes = routes.merge(contract::routes());
    }

    axum::Router::new().nest(PREFIX, routes.into())
}

/// Returns the routes of every resource, with what the contract says about them.
fn resources() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .merge(account::routes())
        .merge(brand::routes())
        .merge(clients::routes())
        .merge(consents::routes())
        .merge(events::routes())
        .merge(factors::routes())
        .merge(groups::routes())
        .merge(instance::routes())
        .merge(apis::routes())
        .merge(attributes::routes())
        .merge(providers::routes())
        .merge(sign_up::routes())
        .merge(keys::routes())
        .merge(users::routes())
        .merge(webhooks::routes())
}

/// Checks the access token of a request: signed here, for this deployment, not expired,
/// and with `scope`.
fn authorize(
    parts: &http::request::Parts,
    state: &server::State,
    scope: &'static str,
) -> Result<token::AccessClaims, Problem> {
    let presented = userinfo::bearer(&parts.headers).ok_or_else(Problem::unauthenticated)?;
    let issuer = state.settings().issuer.as_str();
    let expected = token::Expected {
        issuer,
        audience: Some(issuer),
        now: store::now(),
    };
    let keys = state.keys().snapshot();
    let verified = token::verify_access(&keys, &expected, presented);
    let access = verified.map_err(|_| Problem::invalid_token())?;

    if !access.has_scope(scope) {
        return Err(Problem::insufficient_scope(scope));
    }

    Ok(access)
}

/// Returns the user and the session a token is about, when its login is still good.
async fn person_of(
    state: &server::State,
    access: &token::AccessClaims,
    session_id: &str,
) -> Result<userinfo::SignedIn, Problem> {
    let found = userinfo::person(state, session_id, &access.sub, store::now()).await;

    found
        .map_err(|error| Problem::fault(&error))?
        .ok_or_else(Problem::invalid_token)
}

/// Proof that the caller may manage the deployment: the token has `identity:manage`, and
/// whoever holds it may still use it.
///
/// A token lives for minutes, and this scope can do everything, so what gave it out is
/// looked at again: a user must still be signed in and an administrator, and a client
/// must still exist and have the scope. A user needs a login with a second factor too, unless
/// [`crate::config::ADMIN_SECOND_FACTOR`] turned that off.
pub(crate) struct Administrator {
    /// The id of the user or the client.
    id: String,

    /// The address of the request.
    address: String,
}

/// Provides what the audit log needs from the caller.
impl Administrator {
    /// Starts an event that this caller caused.
    pub(crate) fn event(&self, kind: event::Kind) -> event::Entry {
        event::Entry::new(kind)
            .actor(self.id.as_str())
            .address(self.address.as_str())
    }
}

/// Checks that the user of a token is an administrator, whose login has the second factor
/// that this deployment asks for.
async fn check_administrator(
    state: &server::State,
    access: &token::AccessClaims,
    session_id: &str,
) -> Result<(), Problem> {
    let signed_in = person_of(state, access, session_id).await?;

    if !user::is_member(state.store(), user::ADMINS, &signed_in.user.id).await? {
        return Err(Problem::insufficient_scope(oauth::MANAGE_SCOPE));
    }

    if lacks_second_factor(state, &signed_in.session) {
        return Err(Problem::second_factor_required());
    }

    Ok(())
}

/// Checks that a client that acts for itself may still manage the deployment.
async fn check_client(state: &server::State, client_id: &str) -> Result<(), Problem> {
    let found = client::find(state.store(), client_id).await?;
    let is_allowed = found.is_some_and(|client| {
        client.allows_grant(client::Grant::ClientCredentials)
            && client.allows_scope(oauth::MANAGE_SCOPE)
    });

    is_allowed
        .then_some(())
        .ok_or_else(|| Problem::insufficient_scope(oauth::MANAGE_SCOPE))
}

/// Tells whether a session is too weak for an administrator of this deployment.
fn lacks_second_factor(state: &server::State, session: &session::Session) -> bool {
    state.settings().admin_second_factor && !session.has_second_factor()
}

/// Reads the proof from the `Authorization` header.
impl extract::FromRequestParts<server::State> for Administrator {
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &server::State,
    ) -> Result<Self, Problem> {
        let access = authorize(parts, state, oauth::MANAGE_SCOPE)?;

        match access.sid.as_deref() {
            Some(session_id) => check_administrator(state, &access, session_id).await?,
            None => check_client(state, &access.client_id).await?,
        }

        Ok(Self {
            id: access.sub,
            address: limiter::Address::of(parts).0,
        })
    }
}

/// The signed-in user a request acts for: the token has `identity:account`.
///
/// The routes that take it never name a user, so they cannot reach anyone else.
pub(crate) struct Person {
    /// The user, as stored now.
    pub(crate) user: user::User,

    /// The session the token was issued in.
    pub(crate) session: session::Session,

    /// The address of the request.
    address: String,
}

/// Provides what the audit log needs from the caller.
impl Person {
    /// Starts an event about the account that its user caused.
    pub(crate) fn event(&self, kind: event::Kind) -> event::Entry {
        event::Entry::new(kind)
            .actor(self.user.id.as_str())
            .subject(self.user.id.as_str())
            .address(self.address.as_str())
    }

    /// Tells whether the user is an administrator who cannot manage in this session, because
    /// it has no second factor.
    pub(crate) async fn needs_second_factor(&self, state: &server::State) -> user::Result<bool> {
        if !lacks_second_factor(state, &self.session) {
            return Ok(false);
        }

        user::is_member(state.store(), user::ADMINS, &self.user.id).await
    }
}

/// Reads the user from the `Authorization` header.
impl extract::FromRequestParts<server::State> for Person {
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &server::State,
    ) -> Result<Self, Problem> {
        let access = authorize(parts, state, oauth::ACCOUNT_SCOPE)?;

        // A client that acts for itself has no account.
        let Some(session_id) = access.sid.as_deref() else {
            return Err(Problem::insufficient_scope(oauth::ACCOUNT_SCOPE));
        };

        let signed_in = person_of(state, &access, session_id).await?;

        Ok(Self {
            user: signed_in.user,
            session: signed_in.session,
            address: limiter::Address::of(parts).0,
        })
    }
}

/// The JSON body of a request.
pub(crate) struct Body<T>(pub(crate) T);

/// Reads the body, and says what is wrong with one that does not fit.
impl<T: serde::de::DeserializeOwned> extract::FromRequest<server::State> for Body<T> {
    type Rejection = Problem;

    async fn from_request(
        request: extract::Request,
        state: &server::State,
    ) -> Result<Self, Problem> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(body)) => Ok(Self(body)),
            Err(rejection) if rejection.status() == http::StatusCode::PAYLOAD_TOO_LARGE => {
                Err(Problem::new(problem::Kind::TooLarge))
            }
            Err(rejection) => Err(Problem::malformed(rejection.body_text())),
        }
    }
}

/// Reads a body that can be left out. A request with any content has to be right.
impl<T: serde::de::DeserializeOwned> extract::OptionalFromRequest<server::State> for Body<T> {
    type Rejection = Problem;

    async fn from_request(
        request: extract::Request,
        state: &server::State,
    ) -> Result<Option<Self>, Problem> {
        if axum::body::HttpBody::is_end_stream(request.body()) {
            return Ok(None);
        }

        <Self as extract::FromRequest<server::State>>::from_request(request, state)
            .await
            .map(Some)
    }
}

/// The query parameters of a list.
#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct PagingQuery {
    /// Where to go on. The `next` of the page before this one.
    after: Option<String>,

    /// How many entries a page has at most.
    #[param(minimum = 1, maximum = 200, default = 50)]
    limit: Option<u32>,
}

/// Which part of a list a request asks for.
///
/// A list is read by the key of its last entry and not by a count, so a page costs the
/// same wherever it is, and an entry that is added or removed meanwhile moves no other.
pub(crate) struct Paging {
    /// The key to go on after, or `None` at the start.
    after: Option<String>,

    /// How many entries the page has at most.
    limit: u32,
}

/// Reads `after` and `limit` from the query.
impl extract::FromRequestParts<server::State> for Paging {
    type Rejection = Problem;

    fn from_request_parts(
        parts: &mut http::request::Parts,
        _: &server::State,
    ) -> impl Future<Output = Result<Self, Problem>> {
        std::future::ready(Self::read(&parts.uri))
    }
}

/// Provides reading a page and answering with it.
impl Paging {
    /// Reads `after` and `limit` from the query of an address.
    fn read(uri: &http::Uri) -> Result<Self, Problem> {
        let read = extract::Query::<PagingQuery>::try_from_uri(uri);
        let query = read
            .map_err(|rejection| Problem::malformed(rejection.body_text()))?
            .0;
        let limit = query.limit.unwrap_or(DEFAULT_LIMIT);

        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(Problem::malformed(format!("limit is 1 to {MAX_LIMIT}")));
        }

        Ok(Self {
            after: query.after,
            limit,
        })
    }

    /// Returns what to read from the store: one entry more than the page has, which tells
    /// whether there is another page.
    pub(crate) fn page(&self) -> store::Page {
        store::Page {
            after: self.after.clone(),
            limit: self.limit + 1,
        }
    }

    /// Makes the answer from the entries that were read, where `key` is what the list is
    /// ordered by.
    pub(crate) fn list<T>(&self, mut data: Vec<T>, key: impl Fn(&T) -> &str) -> List<T> {
        let length = usize::try_from(self.limit).unwrap_or(usize::MAX);
        let has_more = data.len() > length;

        data.truncate(length);

        let last = data.last().filter(|_| has_more);
        let next = last.map(|entry| key(entry).to_owned());

        List { data, next }
    }
}

/// A page of a list.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct List<T> {
    /// The entries of the page.
    data: Vec<T>,

    /// What to send as `after` for the next page, or `null` at the end.
    #[schema(required, examples("019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3d"))]
    next: Option<String>,
}

/// Provides lists that have one page.
impl<T> List<T> {
    /// Makes the answer of a list that is always short.
    pub(crate) fn whole(data: Vec<T>) -> Self {
        Self { data, next: None }
    }
}

/// A time in Unix seconds, written as RFC 3339.
#[derive(Clone, Copy)]
pub(crate) struct Time(pub(crate) i64);

/// Provides reading a time.
impl Time {
    /// Returns the Unix seconds of an RFC 3339 time, or `None` when `text` is none.
    pub(crate) fn parse(text: &str) -> Option<i64> {
        let rfc3339 = &time::format_description::well_known::Rfc3339;
        let read = time::OffsetDateTime::parse(text, rfc3339);

        read.ok().map(time::OffsetDateTime::unix_timestamp)
    }
}

/// Writes the time as text, such as `2026-12-30T10:00:00Z`.
impl serde::Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let rfc3339 = &time::format_description::well_known::Rfc3339;
        let moment =
            time::OffsetDateTime::from_unix_timestamp(self.0).map_err(serde::ser::Error::custom)?;
        let text = moment.format(rfc3339).map_err(serde::ser::Error::custom)?;

        serializer.serialize_str(&text)
    }
}

/// Describes the text a time is written as.
impl utoipa::PartialSchema for Time {
    fn schema() -> RefOr<Schema> {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::DateTime)))
            .description(Some("A time in UTC, as RFC 3339, to the second."))
            .examples(["2026-12-30T10:00:00Z"])
            .into()
    }
}

/// Names the schema of a time.
impl utoipa::ToSchema for Time {}

/// Returns the names of the fields a change has, for the audit log.
pub(crate) fn fields(candidates: &[(&str, bool)]) -> Vec<String> {
    let present = candidates.iter().filter(|(_, is_present)| *is_present);

    present.map(|(name, _)| (*name).to_owned()).collect()
}

/// Reads a field that may be left out and may not be `null`, for `PATCH`: a field that is
/// absent stays as it is, and `null` is a value of another type.
///
/// Use it as `#[serde(default, deserialize_with = "super::present")]`.
pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
