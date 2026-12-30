//! `/keys`: the signing keys and their rotation.

use std::time::Duration;

use axum::extract;
use axum::routing;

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
pub(super) fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route("/keys", routing::get(list))
        .route("/keys/rotate", routing::post(rotate))
}

/// A signing key, without anything that could sign.
#[derive(serde::Serialize)]
struct View {
    /// The `kid` of the tokens it signs.
    id: String,

    /// The JOSE name of its algorithm.
    algorithm: &'static str,

    /// Where it is in its life.
    state: &'static str,

    /// When it was made.
    created_at: Time,

    /// When it started to sign.
    activated_at: Option<Time>,

    /// When it stopped signing.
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

/// Answers `GET /keys`.
async fn list(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
) -> axum::Json<List<View>> {
    axum::Json(views(&state))
}

/// Answers `POST /keys/rotate`: takes the steps that are due, and starts a rotation where
/// none is going on.
///
/// The other instances learn a change at their next read, within a minute. This one reads
/// again now, so that the answer shows what the call did.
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
