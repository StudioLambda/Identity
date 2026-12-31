//! `/brand`: the primary color and the logo of the public pages and the console.

use axum::extract;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::Body;
use super::Problem;
use super::contract::Conflict;
use super::contract::Throttled;
use crate::brand;
use crate::change;
use crate::config;
use crate::event;
use crate::server;

/// Returns the routes of the brand.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new().routes(routes!(show, update))
}

/// How the public pages and the console look.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Brand,
    example = json!({
        "primary_color": "#4f46e5",
        "primary_color_fixed": false,
        "logo_url": "/assets/logo?v=5f1c",
        "logo_fixed": true
    }),
)]
struct View {
    /// The color of the main action and of what is chosen, as `#rrggbb`. `null` is black, or
    /// white in dark. The pages make it darker or lighter where its text could not be read.
    #[schema(required)]
    primary_color: Option<String>,

    /// Whether the deployment was started with the color, so that it cannot be changed here.
    primary_color_fixed: bool,

    /// The path of the logo on this deployment, or `null` when there is none. Another logo has
    /// another path.
    #[schema(required)]
    logo_url: Option<String>,

    /// Whether the deployment was started with the logo, so that it cannot be changed here.
    logo_fixed: bool,
}

/// Describes the brand of a deployment.
fn view(brand: &brand::Brand, settings: &config::Settings) -> View {
    View {
        primary_color: brand.color.as_ref().map(|color| color.as_str().to_owned()),
        primary_color_fixed: settings.primary_color.is_some(),
        logo_url: brand.logo_address(),
        logo_fixed: settings.logo.is_some(),
    }
}

/// Read the brand
///
/// It needs no token: whoever opens the login page sees it.
#[utoipa::path(
    get,
    path = "/brand",
    operation_id = "getBrand",
    responses(
        (status = 200, description = "The brand.", body = View),
        (status = 429, response = Throttled),
    ),
    security(()),
)]
async fn show(
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<View>, Problem> {
    let settings = state.settings();
    let brand = brand::current(state.store(), settings).await?;

    Ok(axum::Json(view(&brand, settings)))
}

/// The body that changes the brand.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = BrandUpdate, example = json!({"primary_color": "#4f46e5"}))]
struct Update {
    /// The new color, as `#rrggbb`, or `null` to go back to black and white.
    #[schema(value_type = Option<String>, pattern = "^#[0-9A-Fa-f]{6}$")]
    #[serde(default)]
    primary_color: change::Field<String>,

    /// The new logo, or `null` to remove it. An SVG or a PNG of at most 40 KB, as a `data:`
    /// address with base64. It shows on a light and on a dark page, and an SVG can tell them
    /// apart with `prefers-color-scheme`.
    #[schema(value_type = Option<String>)]
    #[serde(default)]
    logo: change::Field<String>,
}

/// Refuses to change what the settings fix.
fn check_fixed(update: &Update, settings: &config::Settings) -> Result<(), Problem> {
    let fixed = [
        (
            "color",
            update.primary_color.is_change() && settings.primary_color.is_some(),
        ),
        ("logo", update.logo.is_change() && settings.logo.is_some()),
    ];

    match fixed.iter().find(|(_, is_refused)| *is_refused) {
        Some((name, _)) => Err(Problem::conflict(format!(
            "the {name} is in the settings Identity was started with, so it is changed there"
        ))),
        None => Ok(()),
    }
}

/// Change the brand
///
/// Every page has it from its next request on. What the deployment was started with cannot be
/// changed here.
#[utoipa::path(
    patch,
    path = "/brand",
    operation_id = "updateBrand",
    request_body = Update,
    responses(
        (status = 200, description = "The brand as it is now.", body = View),
        (status = 409, response = Conflict),
    ),
)]
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let settings = state.settings();

    check_fixed(&body, settings)?;

    let changed = super::fields(&[
        ("primary_color", body.primary_color.is_change()),
        ("logo", body.logo.is_change()),
    ]);

    if changed.is_empty() {
        return show(extract::State(state)).await;
    }

    let color = body.primary_color.try_map(|text| text.parse());
    let color = color.map_err(|error: brand::InvalidColor| {
        Problem::invalid("primary_color", error.to_string())
    })?;
    let logo = body
        .logo
        .try_map(|address| brand::Logo::from_data_address(&address));
    let logo = logo.map_err(|error| Problem::invalid("logo", error.to_string()))?;

    let change = brand::Change { color, logo };
    let brand = brand::change(state.store(), settings, change).await?;
    let entry = admin
        .event(event::Kind::BrandUpdated)
        .detail("fields", changed);

    event::record(state.store(), entry).await;

    Ok(axum::Json(view(&brand, settings)))
}
