//! `/keys`: the signing keys and their rotation.

use std::time::Duration;

use axum::extract;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::List;
use super::Problem;
use super::Time;
use crate::event;
use crate::key;
use crate::server;
use crate::store;

/// How often the answer to a rotation looks for the change in the local copy.
const POLL: Duration = Duration::from_millis(20);

/// How many times it looks before it answers with what there is.
const POLLS: u32 = 50;

/// Returns the routes of the keys.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(rotate))
}

/// A signing key, without anything that could sign.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Key,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c41",
        "algorithm": "ES256",
        "state": "active",
        "created_at": "2026-12-30T10:00:00Z",
        "activated_at": "2026-12-30T10:00:00Z",
        "retired_at": null
    }),
)]
struct View {
    /// The `kid` of the tokens it signed.
    id: String,

    /// The JOSE name of its algorithm.
    #[schema(value_type = key::Algorithm)]
    algorithm: &'static str,

    /// `next` is published and does not sign yet. `active` signs. `retired` only verifies,
    /// until its last token has expired.
    #[schema(value_type = key::State)]
    state: &'static str,

    /// When it was made.
    created_at: Time,

    /// When it started to sign.
    #[schema(required, value_type = Option<String>, format = "date-time")]
    activated_at: Option<Time>,

    /// When it stopped signing.
    #[schema(required, value_type = Option<String>, format = "date-time")]
    retired_at: Option<Time>,
}

/// Describes the keys this instance holds, which are the ones JWKS publishes.
fn views(state: &server::State) -> List<View> {
    let snapshot = state.keys().snapshot();

    let keys = snapshot.keys().iter().map(|key| View {
        id: key.id.clone(),
        algorithm: key.algorithm.as_str(),
        state: key.state.as_str(),
        created_at: Time(key.created_at),
        activated_at: key.activated_at.map(Time),
        retired_at: key.retired_at.map(Time),
    });

    List::whole(keys.collect())
}

/// List the signing keys
///
/// The same keys as `/oauth/jwks`, with their state. The oldest is first. The list is
/// short and has one page.
#[utoipa::path(
    get,
    path = "/keys",
    operation_id = "listKeys",
    responses((status = 200, description = "Every signing key.", body = List<View>)),
)]
async fn list(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
) -> axum::Json<List<View>> {
    axum::Json(views(&state))
}

/// Rotate the signing keys
///
/// Starts a rotation, or takes the next step of one when it is due. The first call
/// publishes a successor of every active key. Identity makes it the active key on its
/// own once every client had time to see it, a few minutes later. Calling again before
/// that changes nothing.
#[utoipa::path(
    post,
    path = "/keys/rotate",
    operation_id = "rotateKeys",
    responses(
        (status = 200, description = "Every signing key as it is now.", body = List<View>),
    ),
)]
// takes the steps that are due, and starts a rotation where none is going on.
// The other instances learn a change at their next read, within a minute. This one reads again
// now, so that the answer shows what the call did.
async fn rotate(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let settings = state.settings();
    let steps = key::rotate_now(state.store(), settings, store::now()).await?;

    for step in &steps {
        let entry = admin
            .event(step.event_kind())
            .subject(step.change().id.as_str())
            .detail("algorithm", step.change().algorithm.as_str());

        event::record(state.store(), entry).await;
    }

    // The write went to the leader, and the copy here can trail it by a moment.
    for _ in 0..POLLS {
        state
            .keys()
            .refresh(state.store(), &settings.master_key)
            .await?;

        if steps.iter().all(|step| shows(&state, step)) {
            break;
        }

        tokio::time::sleep(POLL).await;
    }

    Ok(axum::Json(views(&state)))
}

/// Tells whether the keys in memory show a step of a rotation.
fn shows(state: &server::State, step: &key::Step) -> bool {
    let snapshot = state.keys().snapshot();

    match step {
        key::Step::Prepared(change) => snapshot.find(&change.id).is_some(),
        key::Step::Promoted(change) => snapshot
            .find(&change.id)
            .is_some_and(|key| key.state == key::State::Active),
        key::Step::Dropped(change) => snapshot.find(&change.id).is_none(),
    }
}
