//! `/groups`: groups of users, and who is in them.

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
use super::clients;
use super::contract::Conflict;
use super::contract::Id;
use super::users;
use crate::client;
use crate::event;
use crate::server;
use crate::store;
use crate::user;

/// Returns the routes of the groups.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(show, update, remove))
        .routes(routes!(members))
        .routes(routes!(limited_clients))
        .routes(routes!(add_member, remove_member))
}

/// A group.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Group,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c40",
        "name": "editors",
        "created_at": "2026-12-30T10:00:00Z"
    }),
)]
pub(super) struct View {
    /// The id of the group.
    #[schema(value_type = Id)]
    id: String,

    /// What the `groups` claim carries.
    name: String,

    /// When the group was created.
    created_at: Time,
}

/// Describes a group.
impl From<user::Group> for View {
    fn from(group: user::Group) -> Self {
        Self {
            id: group.id,
            name: group.name,
            created_at: Time(group.created_at),
        }
    }
}

/// Makes the answer of a list of groups.
pub(super) fn page(paging: &Paging, found: Vec<user::Group>) -> List<View> {
    let views = found.into_iter().map(View::from).collect();

    paging.list(views, |view| &view.id)
}

/// Returns a group that has to exist.
async fn existing(state: &server::State, id: &str) -> Result<user::Group, Problem> {
    let found = user::group(state.store(), id).await?;

    found.ok_or_else(Problem::not_found)
}

/// List the groups
///
/// In the order they were created.
#[utoipa::path(
    get,
    path = "/groups",
    operation_id = "listGroups",
    params(super::PagingQuery),
    responses((status = 200, description = "A page of groups.", body = List<View>)),
)]
async fn list(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = user::groups(state.store(), &paging.page()).await?;

    Ok(axum::Json(page(&paging, found)))
}

/// The body that creates a group.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = GroupCreate, example = json!({"name": "editors"}))]
struct Create {
    /// The name of the group.
    #[schema(min_length = 1)]
    name: String,
}

/// Create a group
#[utoipa::path(
    post,
    path = "/groups",
    operation_id = "createGroup",
    request_body = Create,
    responses(
        (status = 201, description = "The group that was created.", body = View),
        (status = 409, response = Conflict),
    ),
)]
async fn create(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<View>), Problem> {
    let created = user::create_group(state.store(), &body.name, store::now()).await?;

    let entry = admin
        .event(event::Kind::GroupCreated)
        .subject(created.id.as_str())
        .detail("name", created.name.as_str());

    event::record(state.store(), entry).await;

    Ok((http::StatusCode::CREATED, axum::Json(created.into())))
}

/// Read a group
#[utoipa::path(
    get,
    path = "/groups/{group_id}",
    operation_id = "getGroup",
    responses((status = 200, description = "The group.", body = View)),
)]
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let group = existing(&state, &id).await?;

    Ok(axum::Json(group.into()))
}

/// The body that changes a group.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = GroupUpdate, example = json!({"name": "writers"}))]
struct Update {
    /// The new name.
    #[schema(value_type = String, min_length = 1)]
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,
}

/// Rename a group
///
/// The next tokens of its members carry the new name. The group `admins` cannot be renamed.
#[utoipa::path(
    patch,
    path = "/groups/{group_id}",
    operation_id = "updateGroup",
    request_body = Update,
    responses(
        (status = 200, description = "The group as it is now.", body = View),
        (status = 409, response = Conflict),
    ),
)]
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let group = existing(&state, &id).await?;

    let Some(name) = body.name else {
        return Ok(axum::Json(group.into()));
    };

    let renamed = user::rename_group(state.store(), &group, &name).await?;

    let entry = admin
        .event(event::Kind::GroupUpdated)
        .subject(id)
        .detail("name", renamed.name.as_str());

    event::record(state.store(), entry).await;

    Ok(axum::Json(renamed.into()))
}

/// Delete a group
///
/// Its members stay. A client that is limited to it stays closed to everyone else. The group `admins` cannot be deleted.
#[utoipa::path(
    delete,
    path = "/groups/{group_id}",
    operation_id = "deleteGroup",
    responses(
        (status = 204, description = "The group is gone."),
        (status = 409, response = Conflict),
    ),
)]
async fn remove(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    let group = existing(&state, &id).await?;

    user::delete_group(state.store(), &group).await?;

    let entry = admin
        .event(event::Kind::GroupDeleted)
        .subject(id)
        .detail("name", group.name);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// List the members of a group
///
/// In the order the users were created.
#[utoipa::path(
    get,
    path = "/groups/{group_id}/members",
    operation_id = "listGroupMembers",
    params(super::PagingQuery),
    responses((status = 200, description = "A page of users.", body = List<users::View>)),
)]
async fn members(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<List<users::View>>, Problem> {
    let group = existing(&state, &id).await?;
    let found = user::members(state.store(), &group.id, &paging.page()).await?;
    let views = found.into_iter().map(users::View::from).collect();

    Ok(axum::Json(paging.list(views, |view| &view.id)))
}

/// List the clients that are limited to a group
///
/// In the order of their ids. A client that lets everyone in is not among them.
#[utoipa::path(
    get,
    path = "/groups/{group_id}/clients",
    operation_id = "listGroupClients",
    params(super::PagingQuery),
    responses((status = 200, description = "A page of clients.", body = List<clients::View>)),
)]
async fn limited_clients(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<List<clients::View>>, Problem> {
    let group = existing(&state, &id).await?;
    let found = client::list_of_group(state.store(), &group.id, &paging.page()).await?;
    let views = found.into_iter().map(clients::View::from).collect();

    Ok(axum::Json(paging.list(views, |view| &view.id)))
}

/// The ids in the address of a membership.
#[derive(serde::Deserialize)]
struct MemberPath {
    /// The id of the group.
    group_id: String,

    /// The id of the user.
    user_id: String,
}

/// Add a user to a group
///
/// Adding a member again changes nothing.
#[utoipa::path(
    put,
    path = "/groups/{group_id}/members/{user_id}",
    operation_id = "addGroupMember",
    responses((status = 204, description = "The user is a member.")),
)]
async fn add_member(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<MemberPath>,
) -> Result<http::StatusCode, Problem> {
    let group = existing(&state, &path.group_id).await?;
    let user = users::existing(&state, &path.user_id).await?;

    user::add_member(state.store(), &group.name, &user.id, store::now()).await?;

    let entry = admin
        .event(event::Kind::MemberAdded)
        .subject(path.group_id)
        .detail("user_id", user.id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// Remove a user from a group
///
/// The last member of `admins` who can sign in cannot be removed.
#[utoipa::path(
    delete,
    path = "/groups/{group_id}/members/{user_id}",
    operation_id = "removeGroupMember",
    responses(
        (status = 204, description = "The user is not a member any more."),
        (status = 409, response = Conflict),
    ),
)]
async fn remove_member(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<MemberPath>,
) -> Result<http::StatusCode, Problem> {
    let group = existing(&state, &path.group_id).await?;

    if !user::remove_member(state.store(), &group.name, &path.user_id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin
        .event(event::Kind::MemberRemoved)
        .subject(path.group_id)
        .detail("user_id", path.user_id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}
