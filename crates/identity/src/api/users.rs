//! `/users`: the people who sign in, their sessions and their links.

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
use super::account;
use super::contract::Conflict;
use super::contract::Id;
use super::groups;
use crate::attribute;
use crate::event;
use crate::link;
use crate::mail;
use crate::server;
use crate::session;
use crate::store;
use crate::user;

/// Returns the routes of the users.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(show, update, remove))
        .routes(routes!(list_groups))
        .routes(routes!(sessions, end_sessions))
        .routes(routes!(end_session))
        .routes(routes!(issue_link))
}

/// A user, without anything that could sign in.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = User,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3d",
        "email": "ada@example.com",
        "email_verified": true,
        "name": "Ada Lovelace",
        "has_password": true,
        "disabled": false,
        "disabled_at": null,
        "attributes": { "department": "Research" },
        "created_at": "2026-12-30T10:00:00Z",
        "updated_at": "2026-12-30T10:00:00Z"
    }),
)]
pub(super) struct View {
    /// The id of the user.
    #[schema(value_type = Id)]
    pub(super) id: String,

    /// What the user signs in with, in lower case.
    #[schema(format = "email")]
    email: String,

    /// Whether the address is proven to be theirs.
    email_verified: bool,

    /// The display name, which may be empty.
    name: String,

    /// Whether the user has set a password.
    has_password: bool,

    /// Whether the user is kept from signing in.
    disabled: bool,

    /// When the user was disabled.
    #[schema(required, value_type = Option<String>, format = "date-time")]
    disabled_at: Option<Time>,

    /// The values of the attributes that the user has one for, by name.
    #[schema(value_type = std::collections::BTreeMap<String, String>)]
    attributes: attribute::Values,

    /// When the user was created.
    created_at: Time,

    /// When the user changed last.
    updated_at: Time,
}

/// Provides describing users.
impl View {
    /// Describes a user with these attributes.
    fn new(user: user::User, attributes: attribute::Values) -> Self {
        Self {
            disabled: user.is_disabled(),
            id: user.id,
            email: user.email,
            email_verified: user.email_verified,
            name: user.name,
            has_password: user.has_password,
            disabled_at: user.disabled_at.map(Time),
            attributes,
            created_at: Time(user.created_at),
            updated_at: Time(user.updated_at),
        }
    }

    /// Describes users, and reads the attributes of all of them at once.
    pub(super) async fn of(
        state: &server::State,
        users: Vec<user::User>,
    ) -> Result<Vec<Self>, Problem> {
        let ids: Vec<&str> = users.iter().map(|user| user.id.as_str()).collect();
        let mut attributes = attribute::of_users(state.store(), &ids).await?;
        let views = users.into_iter().map(|user| {
            let values = attributes.remove(&user.id).unwrap_or_default();

            Self::new(user, values)
        });

        Ok(views.collect())
    }
}

/// Returns a user that has to exist.
pub(super) async fn existing(state: &server::State, id: &str) -> Result<user::User, Problem> {
    let found = user::find(state.store(), id).await?;

    found.ok_or_else(Problem::not_found)
}

/// Which users a list shows.
#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct Filter {
    /// Only users whose email address or name contains this text. The case counts only for
    /// letters outside ASCII.
    #[param(max_length = 200)]
    #[serde(default)]
    search: String,
}

/// List the users
///
/// In the order they were created.
#[utoipa::path(
    get,
    path = "/users",
    operation_id = "listUsers",
    params(super::PagingQuery, Filter),
    responses((status = 200, description = "A page of users.", body = List<View>)),
)]
async fn list(
    _: Administrator,
    paging: Paging,
    extract::Query(filter): extract::Query<Filter>,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = user::list(state.store(), &filter.search, &paging.page()).await?;
    let views = View::of(&state, found).await?;

    Ok(axum::Json(paging.list(views, |view| &view.id)))
}

/// The body that creates a user.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = UserCreate, example = json!({"email": "ada@example.com", "name": "Ada Lovelace"}))]
struct Create {
    /// What the user signs in with.
    #[schema(format = "email", max_length = 254)]
    email: String,

    /// The display name.
    #[schema(max_length = 200, default = "")]
    #[serde(default)]
    name: String,

    /// Whether the address is known to be theirs.
    #[schema(default = false)]
    #[serde(default)]
    email_verified: bool,

    /// The values of attributes, by name.
    #[schema(value_type = std::collections::BTreeMap<String, String>)]
    #[serde(default)]
    attributes: attribute::Values,
}

/// Create a user
///
/// The user has no password yet. Issue an invite link to let them set one.
#[utoipa::path(
    post,
    path = "/users",
    operation_id = "createUser",
    request_body = Create,
    responses(
        (status = 201, description = "The user that was created.", body = View),
        (status = 409, response = Conflict),
    ),
)]
async fn create(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<View>), Problem> {
    let draft = user::Draft::new(body.email)
        .with_name(body.name)
        .email_verified(body.email_verified);
    let names: Vec<String> = body.attributes.keys().cloned().collect();
    let given = body.attributes.into_iter();
    let values: attribute::Changes = given.map(|(name, value)| (name, Some(value))).collect();

    // Before the user is there, or a wrong value would leave one behind.
    attribute::check(state.store(), &values).await?;

    let created = user::create(state.store(), &draft, store::now()).await?;
    let attributes = write_attributes(&state, &created.id, &values).await?;

    let entry = admin
        .event(event::Kind::UserCreated)
        .subject(created.id.as_str());

    event::record(state.store(), with_names(entry, names)).await;

    let view = View::new(created, attributes);

    Ok((http::StatusCode::CREATED, axum::Json(view)))
}

/// Read a user
#[utoipa::path(
    get,
    path = "/users/{user_id}",
    operation_id = "getUser",
    responses((status = 200, description = "The user.", body = View)),
)]
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let user = existing(&state, &id).await?;
    let attributes = write_attributes(&state, &id, &attribute::Changes::new()).await?;

    Ok(axum::Json(View::new(user, attributes)))
}

/// Adds the names of the attributes that changed to an event, and never their values.
fn with_names(entry: event::Entry, names: Vec<String>) -> event::Entry {
    if names.is_empty() {
        return entry;
    }

    entry.detail("attributes", names)
}

/// Changes the attributes of a user, when there is something to change, and returns all of
/// them.
async fn write_attributes(
    state: &server::State,
    id: &str,
    changes: &attribute::Changes,
) -> Result<attribute::Values, Problem> {
    if !changes.is_empty() {
        return Ok(attribute::set(state.store(), id, changes).await?);
    }

    let mut values = attribute::of_users(state.store(), &[id]).await?;

    Ok(values.remove(id).unwrap_or_default())
}

/// The body that changes a user. A field that is left out stays as it is.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = UserUpdate, example = json!({"name": "Ada King", "disabled": false}))]
struct Update {
    /// A new address is not verified, unless `email_verified` says so in the same request. The
    /// links that were sent to the one before stop working.
    #[schema(value_type = String, format = "email", max_length = 254)]
    #[serde(default, deserialize_with = "super::present")]
    email: Option<String>,

    /// The new display name.
    #[schema(value_type = String, max_length = 200)]
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,

    /// Whether the address is known to be theirs.
    #[schema(value_type = bool)]
    #[serde(default, deserialize_with = "super::present")]
    email_verified: Option<bool>,

    /// Whether the user is kept from signing in.
    #[schema(value_type = bool)]
    #[serde(default, deserialize_with = "super::present")]
    disabled: Option<bool>,

    /// New values of attributes, by name. `null` removes the one there is, and an attribute
    /// that is not named keeps its value.
    #[schema(value_type = std::collections::BTreeMap<String, Option<String>>)]
    #[serde(default)]
    attributes: attribute::Changes,
}

/// Change a user
///
/// Setting `disabled` to `true` ends every session and refresh token of the user. The
/// last administrator who can sign in cannot be disabled.
#[utoipa::path(
    patch,
    path = "/users/{user_id}",
    operation_id = "updateUser",
    request_body = Update,
    responses(
        (status = 200, description = "The user as it is now.", body = View),
        (status = 409, response = Conflict),
    ),
)]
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
        ("attributes", !body.attributes.is_empty()),
    ]);
    let names: Vec<String> = body.attributes.keys().cloned().collect();

    // Before anything is written, so a change is made whole or not at all.
    attribute::check(state.store(), &body.attributes).await?;

    let changes = user::Changes {
        email: body.email,
        email_verified: body.email_verified,
        name: body.name,
        disabled: body.disabled,
    };
    let updated = user::update(state.store(), &id, &changes, store::now()).await?;
    let user = updated.ok_or_else(Problem::not_found)?;
    let attributes = write_attributes(&state, &id, &body.attributes).await?;

    let entry = admin
        .event(event::Kind::UserUpdated)
        .subject(id)
        .detail("fields", fields)
        .detail("disabled", user.is_disabled());

    event::record(state.store(), with_names(entry, names)).await;

    Ok(axum::Json(View::new(user, attributes)))
}

/// Delete a user
///
/// Deletes everything the user has: sessions, links, factors, consents and memberships.
/// It cannot be undone. The last administrator who can sign in cannot be deleted.
#[utoipa::path(
    delete,
    path = "/users/{user_id}",
    operation_id = "deleteUser",
    responses(
        (status = 204, description = "The user is gone."),
        (status = 409, response = Conflict),
    ),
)]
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

/// List the groups of a user
///
/// In the order the groups were created.
#[utoipa::path(
    get,
    path = "/users/{user_id}/groups",
    operation_id = "listUserGroups",
    params(super::PagingQuery),
    responses((status = 200, description = "A page of groups.", body = List<groups::View>)),
)]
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

/// List the sessions of a user
///
/// Only sessions that are still good, the newest first.
#[utoipa::path(
    get,
    path = "/users/{user_id}/sessions",
    operation_id = "listUserSessions",
    params(super::PagingQuery),
    responses(
        (status = 200, description = "A page of sessions.", body = List<account::SessionView>),
    ),
)]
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

/// End every session of a user
///
/// Their refresh tokens end too.
#[utoipa::path(
    delete,
    path = "/users/{user_id}/sessions",
    operation_id = "revokeUserSessions",
    responses((status = 204, description = "The user has no session.")),
)]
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
    user_id: String,

    /// The id of the session.
    session_id: String,
}

/// End a session of a user
///
/// Its refresh tokens end too.
#[utoipa::path(
    delete,
    path = "/users/{user_id}/sessions/{session_id}",
    operation_id = "revokeUserSession",
    responses((status = 204, description = "The session has ended.")),
)]
async fn end_session(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<SessionPath>,
) -> Result<http::StatusCode, Problem> {
    if !session::revoke_of(state.store(), &path.user_id, &path.session_id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin
        .event(event::Kind::SessionRevoked)
        .subject(path.user_id)
        .detail("session_id", path.session_id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// The body that issues a link.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(example = json!({"purpose": "invite"}))]
struct LinkCreate {
    /// `invite` for a new user, good for seven days. `recovery` for one who forgot the
    /// password, good for an hour.
    #[schema(value_type = link::Purpose)]
    purpose: String,

    /// Whether Identity sends the link to the address of the user, which needs a mail server
    /// in its settings. The answer then comes without the link.
    #[serde(default)]
    send: bool,
}

/// A link, in the one answer that has it.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Link,
    example = json!({
        "url": "https://id.example.com/link/q2Xv0c5l3m8Yb1Zt7Rk4Nw9Js6Pd2Hf5Gg8Vx1Cz3Bn",
        "purpose": "invite",
        "expires_at": "2027-01-06T10:00:00Z"
    }),
)]
struct LinkView {
    /// The address to give to the user. Whoever has it can set the password. It is null
    /// when the link was sent by email.
    #[schema(format = "uri", required)]
    url: Option<String>,

    /// `invite` for a new user, good for seven days. `recovery` for one who forgot the
    /// password, good for an hour.
    #[schema(value_type = link::Purpose)]
    purpose: &'static str,

    /// When it stops working.
    expires_at: Time,
}

/// Issue a link that sets a password
///
/// The link works once. Deliver it yourself, or let Identity send it by email. It is in this
/// response and nowhere else. A new link closes the earlier ones of the user.
///
/// A user who sets a password with a link that was sent by email has a verified address. When
/// the mail server does not take the message, the answer is a problem and there is no link.
#[utoipa::path(
    post,
    path = "/users/{user_id}/links",
    operation_id = "createUserLink",
    request_body = LinkCreate,
    responses((status = 201, description = "The link.", body = LinkView)),
)]
async fn issue_link(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<LinkCreate>,
) -> Result<(http::StatusCode, axum::Json<LinkView>), Problem> {
    let Some(purpose) = link::Purpose::parse(&body.purpose) else {
        return Err(Problem::invalid("purpose", "must be invite or recovery"));
    };

    let user = existing(&state, &id).await?;

    let issued = if body.send {
        send_link(&state, &user, purpose).await?
    } else {
        link::issue(state.store(), &id, purpose, store::now()).await?
    };
    let url = link::url(state.settings(), issued.token.expose());
    let view = LinkView {
        url: (!body.send).then_some(url),
        purpose: purpose.as_str(),
        expires_at: Time(issued.expires_at),
    };

    let entry = admin
        .event(event::Kind::LinkIssued)
        .subject(id)
        .detail("purpose", purpose.as_str())
        .detail("by_email", body.send);

    event::record(state.store(), entry).await;

    Ok((http::StatusCode::CREATED, axum::Json(view)))
}

/// Issues a link and sends it. The caller waits for the mail server, and hears when it refuses.
async fn send_link(
    state: &server::State,
    user: &user::User,
    purpose: link::Purpose,
) -> Result<link::Issued, Problem> {
    if !state.mailer().is_on() {
        return Err(mail::Error::Off.into());
    }

    let issued = link::issue_by_email(state.store(), user, purpose, store::now()).await?;
    let url = link::url(state.settings(), issued.token.expose());
    let letter = mail::Letter {
        user_id: Some(user.id.clone()),
        to: user.email.clone(),
        message: match purpose {
            link::Purpose::Invite => mail::Message::Invite(url),
            link::Purpose::Recovery => mail::Message::Recovery(url),
        },
    };

    // Nobody has the link of a message that did not go out.
    if let Err(error) = mail::deliver(state, &letter).await {
        link::withdraw(state.store(), &issued.token).await?;

        return Err(error.into());
    }

    Ok(issued)
}
