//! `/users`: the people who sign in, their sessions and their links.

use axum::extract;
use axum::http;
use axum::routing;

use super::Administrator;
use super::Body;
use super::List;
use super::Paging;
use super::Problem;
use super::Time;
use super::account;
use super::groups;
use crate::event;
use crate::link;
use crate::server;
use crate::session;
use crate::store;
use crate::user;

/// Returns the routes of the users.
pub(super) fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route("/users", routing::get(list).post(create))
        .route(
            "/users/{id}",
            routing::get(show).patch(update).delete(remove),
        )
        .route("/users/{id}/groups", routing::get(list_groups))
        .route(
            "/users/{id}/sessions",
            routing::get(sessions).delete(end_sessions),
        )
        .route(
            "/users/{id}/sessions/{session_id}",
            routing::delete(end_session),
        )
        .route("/users/{id}/links", routing::post(issue_link))
}

/// A user, without anything that could sign in.
#[derive(serde::Serialize)]
pub(super) struct View {
    /// The id of the user.
    pub(super) id: String,

    /// What the user signs in with.
    email: String,

    /// Whether the address is proven to be theirs.
    email_verified: bool,

    /// The display name.
    name: String,

    /// Whether the user has set a password.
    has_password: bool,

    /// Whether the user is kept from signing in.
    disabled: bool,

    /// Since when.
    disabled_at: Option<Time>,

    /// When the user was created.
    created_at: Time,

    /// When the user changed last.
    updated_at: Time,
}

/// Describes a user.
impl From<user::User> for View {
    fn from(user: user::User) -> Self {
        Self {
            disabled: user.is_disabled(),
            id: user.id,
            email: user.email,
            email_verified: user.email_verified,
            name: user.name,
            has_password: user.has_password,
            disabled_at: user.disabled_at.map(Time),
            created_at: Time(user.created_at),
            updated_at: Time(user.updated_at),
        }
    }
}

/// Returns a user that has to exist.
pub(super) async fn existing(state: &server::State, id: &str) -> Result<user::User, Problem> {
    let found = user::find(state.store(), id).await?;

    found.ok_or_else(Problem::not_found)
}

/// Which users a list shows.
#[derive(serde::Deserialize)]
struct Filter {
    /// What the address or the name contains.
    #[serde(default)]
    search: String,
}

/// Answers `GET /users`.
async fn list(
    _: Administrator,
    paging: Paging,
    extract::Query(filter): extract::Query<Filter>,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = user::list(state.store(), &filter.search, &paging.page()).await?;
    let views = found.into_iter().map(View::from).collect();

    Ok(axum::Json(paging.list(views, |view| &view.id)))
}

/// The body that creates a user.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    /// What the user signs in with.
    email: String,

    /// The display name.
    #[serde(default)]
    name: String,

    /// Whether the address is known to be theirs.
    #[serde(default)]
    email_verified: bool,
}

/// Answers `POST /users`.
async fn create(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<View>), Problem> {
    let draft = user::Draft::new(body.email)
        .with_name(body.name)
        .email_verified(body.email_verified);
    let created = user::create(state.store(), &draft, store::now()).await?;

    let entry = admin
        .event(event::Kind::UserCreated)
        .subject(created.id.as_str());

    event::record(state.store(), entry).await;

    Ok((http::StatusCode::CREATED, axum::Json(created.into())))
}

/// Answers `GET /users/{id}`.
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let user = existing(&state, &id).await?;

    Ok(axum::Json(user.into()))
}

/// The body that changes a user. A field that is left out stays as it is.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    /// The new address.
    #[serde(default, deserialize_with = "super::present")]
    email: Option<String>,

    /// The new display name.
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,

    /// Whether the address is known to be theirs.
    #[serde(default, deserialize_with = "super::present")]
    email_verified: Option<bool>,

    /// Whether the user is kept from signing in.
    #[serde(default, deserialize_with = "super::present")]
    disabled: Option<bool>,
}

/// Answers `PATCH /users/{id}`.
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let fields = super::fields(&[
        ("email", body.email.is_some()),
        ("name", body.name.is_some()),
        ("email_verified", body.email_verified.is_some()),
        ("disabled", body.disabled.is_some()),
    ]);
    let changes = user::Changes {
        email: body.email,
        email_verified: body.email_verified,
        name: body.name,
        disabled: body.disabled,
    };
    let updated = user::update(state.store(), &id, &changes, store::now()).await?;
    let user = updated.ok_or_else(Problem::not_found)?;

    let entry = admin
        .event(event::Kind::UserUpdated)
        .subject(id)
        .detail("fields", fields)
        .detail("disabled", user.is_disabled());

    event::record(state.store(), entry).await;

    Ok(axum::Json(user.into()))
}

/// Answers `DELETE /users/{id}`.
async fn remove(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    if !user::delete(state.store(), &id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin.event(event::Kind::UserDeleted).subject(id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// Answers `GET /users/{id}/groups`.
async fn list_groups(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<List<groups::View>>, Problem> {
    existing(&state, &id).await?;

    let found = user::memberships(state.store(), &id, &paging.page()).await?;

    Ok(axum::Json(groups::page(&paging, found)))
}

/// Answers `GET /users/{id}/sessions`.
async fn sessions(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<List<account::SessionView>>, Problem> {
    existing(&state, &id).await?;

    let list = account::session_list(&state, &paging, &id, None).await?;

    Ok(axum::Json(list))
}

/// Answers `DELETE /users/{id}/sessions`.
async fn end_sessions(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    existing(&state, &id).await?;
    session::revoke_all(state.store(), &id).await?;

    let entry = admin.event(event::Kind::SessionRevoked).subject(id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// The ids in the address of a session.
#[derive(serde::Deserialize)]
struct SessionPath {
    /// The id of the user.
    id: String,

    /// The id of the session.
    session_id: String,
}

/// Answers `DELETE /users/{id}/sessions/{session_id}`.
async fn end_session(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<SessionPath>,
) -> Result<http::StatusCode, Problem> {
    if !session::revoke_of(state.store(), &path.id, &path.session_id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin
        .event(event::Kind::SessionRevoked)
        .subject(path.id)
        .detail("session_id", path.session_id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// The body that issues a link.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkCreate {
    /// What the link is for: `invite` or `recovery`.
    purpose: String,
}

/// A link, in the one answer that has it.
#[derive(serde::Serialize)]
struct LinkView {
    /// The address to give to the user.
    url: String,

    /// What the link is for.
    purpose: &'static str,

    /// When it stops working.
    expires_at: Time,
}

/// Answers `POST /users/{id}/links`.
async fn issue_link(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<LinkCreate>,
) -> Result<(http::StatusCode, axum::Json<LinkView>), Problem> {
    let Some(purpose) = link::Purpose::parse(&body.purpose) else {
        return Err(Problem::invalid("purpose", "must be invite or recovery"));
    };

    existing(&state, &id).await?;

    let issued = link::issue(state.store(), &id, purpose, store::now()).await?;
    let view = LinkView {
        url: link::url(state.settings(), issued.token.expose()),
        purpose: purpose.as_str(),
        expires_at: Time(issued.expires_at),
    };

    let entry = admin
        .event(event::Kind::LinkIssued)
        .subject(id)
        .detail("purpose", purpose.as_str());

    event::record(state.store(), entry).await;

    Ok((http::StatusCode::CREATED, axum::Json(view)))
}
