//! `/sign-up`: who can make an account without an invitation.

use axum::extract;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::Body;
use super::Problem;
use super::contract::Conflict;
use crate::event;
use crate::server;
use crate::sign_up;

/// Returns the routes of the sign-up.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new().routes(routes!(show, update))
}

/// Who can make an account.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = SignUp,
    example = json!({"mode": "domains", "domains": ["example.com"], "fixed": false}),
)]
struct View {
    /// `closed` is only those who are invited, `domains` anyone with an address at one of
    /// the domains, and `open` anyone.
    mode: sign_up::Mode,

    /// The domains, which are also kept while the mode is another one.
    domains: Vec<String>,

    /// Whether the deployment was started with it, so that it cannot be changed here.
    fixed: bool,
}

/// Describes the policy of a deployment.
fn view(policy: &sign_up::Policy, state: &server::State) -> View {
    View {
        mode: policy.mode(),
        domains: policy.listed().to_vec(),
        fixed: state.settings().sign_up.is_some(),
    }
}

/// Read who can make an account
#[utoipa::path(
    get,
    path = "/sign-up",
    operation_id = "getSignUp",
    responses((status = 200, description = "Who can make an account.", body = View)),
)]
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<View>, Problem> {
    let policy = sign_up::current(state.store(), state.settings()).await?;

    Ok(axum::Json(view(&policy, &state)))
}

/// The body that changes who can make an account.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = SignUpUpdate,
    example = json!({"mode": "domains", "domains": ["example.com"]}),
)]
struct Update {
    /// Who can from now on.
    #[schema(value_type = sign_up::Mode)]
    #[serde(default, deserialize_with = "super::present")]
    mode: Option<sign_up::Mode>,

    /// The domains from now on. A domain matches exactly, and not its subdomains. The mode
    /// `domains` needs at least one.
    #[schema(value_type = Vec<String>, max_items = 100)]
    #[serde(default, deserialize_with = "super::present")]
    domains: Option<Vec<String>>,
}

/// Change who can make an account
///
/// It works from the next request on. People prove their address before they have an account,
/// so anything but `closed` is a conflict without a mail server. What the deployment was
/// started with cannot be changed here.
#[utoipa::path(
    patch,
    path = "/sign-up",
    operation_id = "updateSignUp",
    request_body = Update,
    responses(
        (status = 200, description = "Who can make an account now.", body = View),
        (status = 409, response = Conflict),
    ),
)]
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    if state.settings().sign_up.is_some() {
        return Err(Problem::conflict(
            "it is in the settings Identity was started with, so it is changed there",
        ));
    }

    let changed = super::fields(&[
        ("mode", body.mode.is_some()),
        ("domains", body.domains.is_some()),
    ]);
    let before = sign_up::current(state.store(), state.settings()).await?;

    if changed.is_empty() {
        return Ok(axum::Json(view(&before, &state)));
    }

    let mode = body.mode.unwrap_or(before.mode());
    let domains = body.domains.unwrap_or_else(|| before.listed().to_vec());
    let policy = sign_up::Policy::new(mode, domains)
        .map_err(|error| Problem::invalid("domains", error.to_string()))?;

    if mode != sign_up::Mode::Closed && !state.mailer().is_on() {
        return Err(Problem::conflict(
            "people prove their address by email, and this deployment has no mail server in its \
            settings",
        ));
    }

    sign_up::change(state.store(), &policy).await?;

    let entry = admin
        .event(event::Kind::SignUpUpdated)
        .detail("fields", changed)
        .detail("mode", mode.as_str());

    event::record(state.store(), entry).await;

    Ok(axum::Json(view(&policy, &state)))
}
