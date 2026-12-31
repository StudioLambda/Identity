//! `/instance`: what this deployment is set up to do, for the programs that show it.

use axum::extract;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::contract::Throttled;
use crate::server;

/// Returns the route of the instance.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new().routes(routes!(show))
}

/// What this deployment is set up to do.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(as = Instance, example = json!({"can_send_email": true}))]
struct View {
    /// Whether it has a mail server, so that links can go out by email.
    can_send_email: bool,
}

/// Read what this deployment can do
///
/// It follows from the settings, and needs no access token.
#[utoipa::path(
    get,
    path = "/instance",
    operation_id = "getInstance",
    responses(
        (status = 200, description = "What it can do.", body = View),
        (status = 429, response = Throttled),
    ),
    security(()),
)]
async fn show(extract::State(state): extract::State<server::State>) -> axum::Json<View> {
    axum::Json(View {
        can_send_email: state.mailer().is_on(),
    })
}
