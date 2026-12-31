//! `/apis`: the APIs that accept the access tokens of the deployment, and their scopes.

use axum::extract;
use axum::http;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::Body;
use super::List;
use super::Paging;
use super::Problem;
use super::Time;
use super::contract::Conflict;
use super::contract::Id;
use super::contract::Uri;
use crate::change;
use crate::client;
use crate::event;
use crate::resource;
use crate::server;
use crate::store;

/// Returns the routes of the APIs.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(show, update, remove))
}

/// A scope that an API defines.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = ApiScope,
    example = json!({
        "name": "orders:read",
        "description": "See your orders",
        "groups": null
    }),
)]
struct ScopeView {
    /// Unique in the deployment.
    name: String,

    /// What it lets an app do, in words for the person who is asked.
    description: String,

    /// The groups whose members may hold it, or `null` when everyone may. An empty list lets
    /// nobody hold it, which is also what is left when its last group is deleted.
    #[schema(value_type = Option<Vec<Id>>, required)]
    groups: Option<Vec<String>>,
}

/// Describes a scope.
impl From<resource::Scope> for ScopeView {
    fn from(scope: resource::Scope) -> Self {
        Self {
            name: scope.name,
            description: scope.description,
            groups: scope.groups,
        }
    }
}

/// An API that accepts the access tokens of the deployment.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Api,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c50",
        "identifier": "https://orders.example.com",
        "name": "Orders",
        "scopes": [
            { "name": "orders:read", "description": "See your orders", "groups": null }
        ],
        "client_id": null,
        "allows_unregistered": false,
        "created_at": "2026-12-30T10:00:00Z",
        "updated_at": "2026-12-30T10:00:00Z"
    }),
)]
struct View {
    /// The id of the API.
    #[schema(value_type = Id)]
    id: String,

    /// The `aud` of its tokens, and the `resource` of a request for one. It never changes.
    #[schema(value_type = Uri)]
    identifier: String,

    /// What the consent page shows.
    name: String,

    /// The scopes it defines, in the order of their names.
    scopes: Vec<ScopeView>,

    /// The client that the API calls other APIs with, or `null` when it calls none. It alone
    /// can trade a token for this API for one for another API, for the same person.
    #[schema(required)]
    client_id: Option<String>,

    /// Whether clients that nobody registered may ask people for its scopes. It only matters
    /// with the setting `IDENTITY_CLIENT_METADATA_HOSTS`.
    allows_unregistered: bool,

    /// When it was registered.
    created_at: Time,

    /// When it changed last.
    updated_at: Time,
}

/// Describes an API.
impl From<resource::Api> for View {
    fn from(api: resource::Api) -> Self {
        Self {
            id: api.id,
            identifier: api.identifier,
            name: api.name,
            scopes: api.scopes.into_iter().map(ScopeView::from).collect(),
            client_id: api.client_id,
            allows_unregistered: api.allows_unregistered,
            created_at: Time(api.created_at),
            updated_at: Time(api.updated_at),
        }
    }
}

/// A scope to define.
#[derive(Clone, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = ApiScopeInput,
    example = json!({ "name": "orders:read", "description": "See your orders" }),
)]
struct ScopeBody {
    /// Unique in the deployment: no space, quote or backslash. The names of `OpenID Connect`
    /// and those that start with `identity:` are taken.
    #[schema(min_length = 1, max_length = 64)]
    name: String,

    /// What it lets an app do, in words for the person who is asked.
    #[schema(min_length = 1, max_length = 256)]
    description: String,

    /// The groups whose members may hold it. Everyone may when it is `null` or left out, and
    /// nobody when it is empty.
    #[schema(value_type = Option<Vec<Id>>)]
    #[serde(default)]
    groups: Option<Vec<String>>,
}

/// Reads a scope.
impl From<ScopeBody> for resource::Scope {
    fn from(body: ScopeBody) -> Self {
        Self {
            name: body.name,
            description: body.description,
            groups: body.groups,
        }
    }
}

/// Turns an error of the rules into a problem that names the field at fault among `scopes`.
fn explain(error: &resource::Error, scopes: &[resource::Scope]) -> Problem {
    let words = error.to_string();

    match error {
        resource::Error::InvalidIdentifier(_) => Problem::invalid("identifier", words),
        resource::Error::UnknownClient => Problem::invalid("client_id", words),
        resource::Error::InvalidName => Problem::invalid("name", words),
        resource::Error::IdentifierTaken => Problem::conflict(words),
        resource::Error::InvalidScope { index, field, .. } => {
            Problem::invalid(format!("scopes/{index}/{field}"), words)
        }
        resource::Error::Group(client::Error::UnknownGroup(id)) => {
            Problem::invalid(group_field(scopes, id), words)
        }
        _ => Problem::fault(error),
    }
}

/// Names the first entry that holds a group.
fn group_field(scopes: &[resource::Scope], id: &str) -> String {
    let place = scopes.iter().enumerate().find_map(|(index, scope)| {
        let groups = scope.groups.as_deref().unwrap_or_default();
        let group = groups.iter().position(|group| group == id)?;

        Some(format!("scopes/{index}/groups/{group}"))
    });

    place.unwrap_or_else(|| "scopes".to_owned())
}

/// List the APIs
///
/// In the order they were registered.
#[utoipa::path(
    get,
    path = "/apis",
    operation_id = "listApis",
    params(super::PagingQuery),
    responses((status = 200, description = "A page of APIs.", body = List<View>)),
)]
async fn list(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = resource::list(state.store(), &paging.page()).await?;
    let views = found.into_iter().map(View::from).collect();

    Ok(axum::Json(paging.list(views, |view| &view.id)))
}

/// The body that registers an API.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = ApiCreate,
    example = json!({
        "identifier": "https://orders.example.com",
        "name": "Orders",
        "scopes": [{ "name": "orders:read", "description": "See your orders" }]
    }),
)]
struct Create {
    /// An absolute address with no fragment. It is compared character by character and never
    /// changes. Nothing is ever fetched from it.
    #[schema(value_type = Uri)]
    identifier: String,

    /// What the consent page shows.
    #[schema(min_length = 1, max_length = 64)]
    name: String,

    /// The scopes it defines.
    #[serde(default)]
    scopes: Vec<ScopeBody>,

    /// The client that the API calls other APIs with, or `null` when it calls none.
    #[serde(default)]
    client_id: Option<String>,

    /// Whether clients that nobody registered may ask people for its scopes. It only matters
    /// with the setting `IDENTITY_CLIENT_METADATA_HOSTS`.
    #[schema(default = false)]
    #[serde(default)]
    allows_unregistered: bool,
}

/// Register an API
#[utoipa::path(
    post,
    path = "/apis",
    operation_id = "createApi",
    request_body = Create,
    responses(
        (status = 201, description = "The API that was registered.", body = View),
        (status = 409, response = Conflict),
    ),
)]
async fn create(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<View>), Problem> {
    let draft = resource::Draft {
        identifier: body.identifier,
        name: body.name,
        scopes: body.scopes.into_iter().map(resource::Scope::from).collect(),
        client_id: body.client_id,
        allows_unregistered: body.allows_unregistered,
    };
    let issuer = &state.settings().issuer;
    let created = resource::create(state.store(), issuer, &draft, store::now())
        .await
        .map_err(|error| explain(&error, &draft.scopes))?;

    let entry = admin
        .event(event::Kind::ApiCreated)
        .subject(created.id.as_str())
        .detail("identifier", created.identifier.as_str());

    event::record(state.store(), entry).await;

    Ok((http::StatusCode::CREATED, axum::Json(created.into())))
}

/// Read an API
#[utoipa::path(
    get,
    path = "/apis/{api_id}",
    operation_id = "getApi",
    responses((status = 200, description = "The API.", body = View)),
)]
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let found = resource::find(state.store(), &id).await?;

    Ok(axum::Json(found.ok_or_else(Problem::not_found)?.into()))
}

/// The body that changes an API. A field that is left out stays as it is.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = ApiUpdate,
    example = json!({
        "scopes": [
            { "name": "orders:read", "description": "See your orders" },
            { "name": "orders:refund", "description": "Give money back", "groups": [] }
        ]
    }),
)]
struct Update {
    /// What the consent page shows.
    #[schema(value_type = String, min_length = 1, max_length = 64)]
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,

    /// Every scope it defines from now on. One that is left out is deleted, and with it every
    /// client loses it.
    #[schema(value_type = Vec<ScopeBody>)]
    #[serde(default, deserialize_with = "super::present")]
    scopes: Option<Vec<ScopeBody>>,

    /// The client that the API calls other APIs with from now on, or `null` for none.
    #[schema(value_type = Option<String>)]
    #[serde(default)]
    client_id: change::Field<String>,

    /// Whether clients that nobody registered may ask people for its scopes from now on. With
    /// `false`, the logins that they have for it end.
    #[schema(value_type = bool)]
    #[serde(default, deserialize_with = "super::present")]
    allows_unregistered: Option<bool>,
}

/// Change an API
///
/// The identifier never changes. The list of scopes replaces the one before it. Tokens that
/// were issued already keep their scopes until they expire, within minutes.
#[utoipa::path(
    patch,
    path = "/apis/{api_id}",
    operation_id = "updateApi",
    request_body = Update,
    responses((status = 200, description = "The API as it is now.", body = View)),
)]
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let fields = super::fields(&[
        ("name", body.name.is_some()),
        ("scopes", body.scopes.is_some()),
        ("client_id", body.client_id.is_change()),
        ("allows_unregistered", body.allows_unregistered.is_some()),
    ]);
    let scopes = body.scopes.map(|scopes| {
        let scopes = scopes.into_iter().map(resource::Scope::from);

        scopes.collect::<Vec<_>>()
    });
    let changes = resource::Changes {
        name: body.name,
        scopes,
        client_id: body.client_id,
        allows_unregistered: body.allows_unregistered,
    };
    let given = changes.scopes.as_deref().unwrap_or_default();
    let api = resource::update(state.store(), &id, &changes, store::now())
        .await
        .map_err(|error| explain(&error, given))?
        .ok_or_else(Problem::not_found)?;

    let entry = admin
        .event(event::Kind::ApiUpdated)
        .subject(id)
        .detail("fields", fields);

    event::record(state.store(), entry).await;

    Ok(axum::Json(api.into()))
}

/// Delete an API
///
/// Every client loses its scopes, and every login for it ends. It cannot be undone.
#[utoipa::path(
    delete,
    path = "/apis/{api_id}",
    operation_id = "deleteApi",
    responses((status = 204, description = "The API is gone.")),
)]
async fn remove(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    if !resource::delete(state.store(), &id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin.event(event::Kind::ApiDeleted).subject(id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}
