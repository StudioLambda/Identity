//! `/attributes`: what the deployment keeps about its users besides a name and an address.

use axum::extract;
use axum::http;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::Body;
use super::List;
use super::Problem;
use super::Time;
use super::contract::Conflict;
use crate::attribute;
use crate::event;
use crate::server;
use crate::store;

/// Returns the routes of the attributes.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(show, update, remove))
}

/// Something the deployment keeps about its users.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Attribute,
    example = json!({
        "name": "department",
        "description": "See your department",
        "with_profile": false,
        "created_at": "2026-12-30T10:00:00Z",
        "updated_at": "2026-12-30T10:00:00Z"
    }),
)]
struct View {
    /// The claim that carries it, and the scope that asks for it unless it goes with
    /// `profile`. It never changes.
    name: String,

    /// What an app learns, in words for the person who is asked.
    description: String,

    /// Whether an app gets it with the scope `profile`, instead of one of its own. It never
    /// changes.
    with_profile: bool,

    /// When it was defined.
    created_at: Time,

    /// When it changed last.
    updated_at: Time,
}

/// Describes an attribute.
impl From<attribute::Attribute> for View {
    fn from(attribute: attribute::Attribute) -> Self {
        Self {
            name: attribute.name,
            description: attribute.description,
            with_profile: attribute.with_profile,
            created_at: Time(attribute.created_at),
            updated_at: Time(attribute.updated_at),
        }
    }
}

/// List the attributes
///
/// In the order of their names. There are at most 50, so the list has one page.
#[utoipa::path(
    get,
    path = "/attributes",
    operation_id = "listAttributes",
    responses((status = 200, description = "Every attribute.", body = List<View>)),
)]
async fn list(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = attribute::list(state.store()).await?;
    let views = found.into_iter().map(View::from).collect();

    Ok(axum::Json(List::whole(views)))
}

/// The body that defines an attribute.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = AttributeCreate,
    example = json!({ "name": "department", "description": "See your department" }),
)]
struct Create {
    /// A letter, and then letters, digits, `_`, `-`, `.` or `:`. The claims and scopes of
    /// `OpenID Connect` that Identity uses are taken, and so are `roles`, `permissions` and
    /// `entitlements`. Others, such as `preferred_username`, are not.
    #[schema(pattern = r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$")]
    name: String,

    /// What an app learns, in words for the person who is asked.
    #[schema(min_length = 1, max_length = 256)]
    description: String,

    /// Whether an app gets it with the scope `profile`, instead of one of its own. Every app
    /// that has `profile` gets it from then on, without asking again.
    #[schema(default = false)]
    #[serde(default)]
    with_profile: bool,
}

/// Define an attribute
///
/// Its name is also the name of its scope, unless it goes with `profile`. There can be 50.
#[utoipa::path(
    post,
    path = "/attributes",
    operation_id = "createAttribute",
    request_body = Create,
    responses(
        (status = 201, description = "The attribute that was defined.", body = View),
        (status = 409, response = Conflict),
    ),
)]
async fn create(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<View>), Problem> {
    let draft = attribute::Draft {
        name: body.name,
        description: body.description,
        with_profile: body.with_profile,
    };
    let created = attribute::create(state.store(), &draft, store::now()).await?;

    let entry = admin
        .event(event::Kind::AttributeCreated)
        .subject(created.name.as_str());

    event::record(state.store(), entry).await;

    Ok((http::StatusCode::CREATED, axum::Json(created.into())))
}

/// Read an attribute
#[utoipa::path(
    get,
    path = "/attributes/{attribute_name}",
    operation_id = "getAttribute",
    responses((status = 200, description = "The attribute.", body = View)),
)]
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(name): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let found = attribute::find(state.store(), &name).await?;

    Ok(axum::Json(found.ok_or_else(Problem::not_found)?.into()))
}

/// The body that changes an attribute.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AttributeUpdate, example = json!({ "description": "See where you work" }))]
struct Update {
    /// What an app learns, in words for the person who is asked.
    #[schema(value_type = String, min_length = 1, max_length = 256)]
    #[serde(default, deserialize_with = "super::present")]
    description: Option<String>,
}

/// Change an attribute
///
/// Only the description can change. To rename one, define another and delete the first.
#[utoipa::path(
    patch,
    path = "/attributes/{attribute_name}",
    operation_id = "updateAttribute",
    request_body = Update,
    responses((status = 200, description = "The attribute as it is now.", body = View)),
)]
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(name): extract::Path<String>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let fields = super::fields(&[("description", body.description.is_some())]);
    let description = body.description.as_deref();
    let updated = attribute::update(state.store(), &name, description, store::now()).await?;
    let attribute = updated.ok_or_else(Problem::not_found)?;

    let entry = admin
        .event(event::Kind::AttributeUpdated)
        .subject(name)
        .detail("fields", fields);

    event::record(state.store(), entry).await;

    Ok(axum::Json(attribute.into()))
}

/// Delete an attribute
///
/// Every user loses their value, and every client its scope. It cannot be undone.
#[utoipa::path(
    delete,
    path = "/attributes/{attribute_name}",
    operation_id = "deleteAttribute",
    responses((status = 204, description = "The attribute is gone.")),
)]
async fn remove(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(name): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    if !attribute::delete(state.store(), &name).await? {
        return Err(Problem::not_found());
    }

    let entry = admin.event(event::Kind::AttributeDeleted).subject(name);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}
