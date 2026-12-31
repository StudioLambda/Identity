//! Fills an empty store with one user and two clients, for the tools that drive a real
//! instance from outside, such as the `OpenID` conformance suite.
//!
//! It reads the same `IDENTITY_*` variables as the server, and every argument is an address
//! that both clients register: `signed-out=<address>` is where a logout returns to,
//! `notice=<address>` is told about one, and any other is a redirect address. Run it while the server is stopped, because the store
//! has one owner at a time. It prints what it created as one JSON object.

use identity::client;
use identity::config;
use identity::oauth;
use identity::password;
use identity::secret;
use identity::store;
use identity::user;

/// The address the user signs in with.
const EMAIL: &str = "ada@example.com";

/// The password of the user. The store it goes into is thrown away.
const PASSWORD: &str = "a password for the seeded user";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings = config::Settings::from_env()?;
    let store = store::Store::open(&settings).await?;

    store.migrate().await?;

    seed_user(&store, &settings).await?;

    let first = seed_client(&store, "First app").await?;
    let second = seed_client(&store, "Second app").await?;

    let seeded = serde_json::json!({
        "email": EMAIL,
        "password": PASSWORD,
        "client": first,
        "client2": second,
    });

    println!("{seeded}");
    store.close().await?;

    Ok(())
}

/// Creates the user with every claim a scope can release.
async fn seed_user(
    store: &store::Store,
    settings: &config::Settings,
) -> Result<(), Box<dyn std::error::Error>> {
    let draft = user::Draft::new(EMAIL).with_name("Ada Lovelace");
    let user = user::create(store, &draft, store::now()).await?;
    let hasher = password::Hasher::new(settings.password_cost.clone());
    let hash = hasher.hash(PASSWORD).await?;

    user::set_password_hash(store, &user.id, &hash, store::now()).await?;

    let changes = user::Changes {
        email_verified: Some(true),
        ..user::Changes::default()
    };

    user::update(store, &user.id, &changes, store::now()).await?;

    Ok(())
}

/// Registers a confidential client with every scope and grant it may have, and returns its credentials.
///
/// It is not trusted, so a login passes the consent page as well.
async fn seed_client(
    store: &store::Store,
    name: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut draft = client::Draft::new(name, client::Kind::Confidential);

    for scope in oauth::SCOPES {
        draft = draft.scope(scope);
    }

    for grant in client::Grant::ALL {
        // Only a trusted client may exchange tokens.
        if grant != client::Grant::TokenExchange {
            draft = draft.grant(grant);
        }
    }

    for argument in std::env::args().skip(1) {
        draft = match argument.split_once('=') {
            Some(("signed-out", uri)) => draft.post_logout_redirect_uri(uri),
            Some(("notice", uri)) => draft.backchannel_logout_uri(uri),
            _ => draft.redirect_uri(argument),
        };
    }

    let created = client::create(store, &draft, store::now()).await?;
    let secret = created.secret.as_ref().map(secret::Token::expose);

    Ok(serde_json::json!({
        "client_id": created.client.id,
        "client_secret": secret,
    }))
}
