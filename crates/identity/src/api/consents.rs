//! `/account/consents` and `/users/{user_id}/consents`: what people let apps do.

use axum::extract;
use axum::http;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::List;
use super::Paging;
use super::Person;
use super::Problem;
use super::Time;
use super::contract::Scope;
use super::users;
use crate::consent;
use crate::event;
use crate::server;

/// Returns the routes of the consents.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(own))
        .routes(routes!(revoke_own))
        .routes(routes!(of_user))
        .routes(routes!(revoke_of_user))
}

/// What a user approved for a client on the consent page. A client that is trusted never asks,
/// so it has none.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Consent,
    example = json!({
        "client_id": "wiki",
        "client_name": "Wiki",
        "scopes": [{"name": "email", "description": "See your email address"}],
        "granted_at": "2026-12-30T10:00:00Z"
    }),
)]
struct View {
    /// The id of the client.
    client_id: String,

    /// The name of the client.
    client_name: String,

    /// What was approved.
    scopes: Vec<ScopeView>,

    /// When the user last approved something for it.
    granted_at: Time,
}

/// A scope that a user approved.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = ConsentScope,
    example = json!({"name": "email", "description": "See your email address"}),
)]
struct ScopeView {
    /// The name of the scope.
    #[schema(value_type = Scope)]
    name: String,

    /// What it lets the client do, in the words of the consent page.
    description: String,
}

/// Describes an approval.
impl From<consent::Consent> for View {
    fn from(consent: consent::Consent) -> Self {
        let scopes = consent.scopes.into_iter().map(|scope| ScopeView {
            name: scope.name,
            description: scope.description,
        });

        Self {
            client_id: consent.client_id,
            client_name: consent.client_name,
            scopes: scopes.collect(),
            granted_at: Time(consent.granted_at),
        }
    }
}

/// Returns a page of what a user approved.
async fn page_of(
    state: &server::State,
    paging: &Paging,
    user_id: &str,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = consent::list(state.store(), user_id, &paging.page()).await?;
    let views = found.into_iter().map(View::from).collect();

    Ok(axum::Json(paging.list(views, |view| &view.client_id)))
}

/// Takes back an approval, and records who did it.
async fn take_back(
    state: &server::State,
    user_id: &str,
    client_id: String,
    entry: event::Entry,
) -> Result<http::StatusCode, Problem> {
    if !consent::revoke(state.store(), user_id, &client_id).await? {
        return Err(Problem::not_found());
    }

    event::record(state.store(), entry.detail("client_id", client_id)).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// List what you let apps do
///
/// In the order of the ids of the clients.
#[utoipa::path(
    get,
    path = "/account/consents",
    operation_id = "listAccountConsents",
    params(super::PagingQuery),
    responses((status = 200, description = "A page of consents.", body = List<View>)),
)]
async fn own(
    person: Person,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    page_of(&state, &paging, &person.user.id).await
}

/// Take back what you let an app do
///
/// Its refresh tokens for you end too, and it asks again at the next login. An access token it
/// has works for a few more minutes.
#[utoipa::path(
    delete,
    path = "/account/consents/{client_id}",
    operation_id = "revokeAccountConsent",
    responses((status = 204, description = "The app has to ask again.")),
)]
async fn revoke_own(
    person: Person,
    extract::State(state): extract::State<server::State>,
    extract::Path(client_id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    let entry = person.event(event::Kind::ConsentRevoked);

    take_back(&state, &person.user.id, client_id, entry).await
}

/// List what a user lets apps do
///
/// In the order of the ids of the clients.
#[utoipa::path(
    get,
    path = "/users/{user_id}/consents",
    operation_id = "listUserConsents",
    params(super::PagingQuery),
    responses((status = 200, description = "A page of consents.", body = List<View>)),
)]
async fn of_user(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<List<View>>, Problem> {
    users::existing(&state, &id).await?;

    page_of(&state, &paging, &id).await
}

/// The ids in the address of a consent.
#[derive(serde::Deserialize)]
struct ConsentPath {
    /// The id of the user.
    user_id: String,

    /// The id of the client.
    client_id: String,
}

/// Take back what a user lets an app do
///
/// Its refresh tokens for the user end too, and it asks again at the next login.
#[utoipa::path(
    delete,
    path = "/users/{user_id}/consents/{client_id}",
    operation_id = "revokeUserConsent",
    responses((status = 204, description = "The app has to ask again.")),
)]
async fn revoke_of_user(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<ConsentPath>,
) -> Result<http::StatusCode, Problem> {
    let entry = admin
        .event(event::Kind::ConsentRevoked)
        .subject(path.user_id.as_str());

    take_back(&state, &path.user_id, path.client_id, entry).await
}
