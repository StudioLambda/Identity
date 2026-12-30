//! `/groups`: groups of users, and who is in them.

use axum::extract;
use axum::http;
use axum::routing;

use super::Administrator;
use super::Body;
use super::List;
use super::Paging;
use super::Problem;
use super::Time;
use super::users;
use crate::server;
use crate::store;
use crate::user;

/// Returns the routes of the groups.
pub(super) fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route("/groups", routing::get(list).post(create))
        .route(
            "/groups/{id}",
            routing::get(show).patch(update).delete(remove),
        )
        .route("/groups/{id}/members", routing::get(members))
        .route(
            "/groups/{id}/members/{user_id}",
            routing::put(add_member).delete(remove_member),
        )
}

/// A group.
#[derive(serde::Serialize)]
pub(super) struct View {
    /// The id of the group.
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

/// Answers `GET /groups`.
async fn list(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = user::groups(state.store(), &paging.page()).await?;

    Ok(axum::Json(page(&paging, found)))
}

/// The body that creates a group.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    /// The name of the group.
    name: String,
}

/// Answers `POST /groups`.
async fn create(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<View>), Problem> {
    let created = user::create_group(state.store(), &body.name, store::now()).await?;

    Ok((http::StatusCode::CREATED, axum::Json(created.into())))
}

/// Answers `GET /groups/{id}`.
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let group = existing(&state, &id).await?;

    Ok(axum::Json(group.into()))
}

/// The body that changes a group.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    /// The new name.
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,
}

/// Answers `PATCH /groups/{id}`.
async fn update(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let group = existing(&state, &id).await?;

    let Some(name) = body.name else {
        return Ok(axum::Json(group.into()));
    };

    let renamed = user::rename_group(state.store(), &group, &name).await?;

    Ok(axum::Json(renamed.into()))
}

/// Answers `DELETE /groups/{id}`.
async fn remove(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    let group = existing(&state, &id).await?;

    user::delete_group(state.store(), &group).await?;

    Ok(http::StatusCode::NO_CONTENT)
}

/// Answers `GET /groups/{id}/members`.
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

/// The ids in the address of a membership.
#[derive(serde::Deserialize)]
struct MemberPath {
    /// The id of the group.
    id: String,

    /// The id of the user.
    user_id: String,
}

/// Answers `PUT /groups/{id}/members/{user_id}`.
async fn add_member(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<MemberPath>,
) -> Result<http::StatusCode, Problem> {
    let group = existing(&state, &path.id).await?;
    let user = users::existing(&state, &path.user_id).await?;

    user::add_member(state.store(), &group.name, &user.id, store::now()).await?;

    Ok(http::StatusCode::NO_CONTENT)
}

/// Answers `DELETE /groups/{id}/members/{user_id}`.
async fn remove_member(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<MemberPath>,
) -> Result<http::StatusCode, Problem> {
    let group = existing(&state, &path.id).await?;

    if !user::remove_member(state.store(), &group.name, &path.user_id).await? {
        return Err(Problem::not_found());
    }

    Ok(http::StatusCode::NO_CONTENT)
}
