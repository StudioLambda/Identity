//! The people who sign in: their data, sessions, links and factors.

use std::collections::BTreeMap;

use reqwest::Method;
use time::OffsetDateTime;

use crate::client::Client;
use crate::consents::Consent;
use crate::groups::Group;
use crate::page::List;
use crate::page::Page;
use crate::problem::Error;
use crate::providers::Connection;

/// A person who can sign in.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct User {
    /// The id of the user, the `sub` of their tokens.
    pub id: String,

    /// What the user signs in with.
    pub email: String,

    /// Whether the address is proven to be theirs.
    pub email_verified: bool,

    /// The display name, which may be empty.
    pub name: String,

    /// Whether the user has set a password.
    pub has_password: bool,

    /// Whether the user is kept from signing in.
    pub disabled: bool,

    /// When the user was disabled.
    #[serde(with = "time::serde::rfc3339::option")]
    pub disabled_at: Option<OffsetDateTime>,

    /// The values of the attributes that the user has one for, by name.
    pub attributes: BTreeMap<String, String>,

    /// When the user was created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When the user changed last.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// A user to create.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Create {
    /// What the user signs in with.
    email: String,

    /// The display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    /// Whether the address is known to be theirs.
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,

    /// The values of attributes, by name.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    attributes: BTreeMap<String, String>,
}

/// Provides building a user.
impl Create {
    /// Starts a user with the address they sign in with.
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            name: None,
            email_verified: None,
            attributes: BTreeMap::new(),
        }
    }

    /// Sets the display name.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());

        self
    }

    /// Says whether the address is known to be theirs.
    #[must_use]
    pub fn email_verified(mut self, verified: bool) -> Self {
        self.email_verified = Some(verified);

        self
    }

    /// Gives an attribute of the deployment a value.
    #[must_use]
    pub fn attribute(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(name.into(), value.into());

        self
    }
}

/// What to change about a user. What is not set stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Update {
    /// The new address.
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,

    /// The new display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    /// Whether the address is known to be theirs.
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,

    /// Whether the user is kept from signing in.
    #[serde(skip_serializing_if = "Option::is_none")]
    disabled: Option<bool>,

    /// New values of attributes, by name, or `None` to remove the one there is.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    attributes: BTreeMap<String, Option<String>>,
}

/// Provides building a change.
impl Update {
    /// Starts a change that changes nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the address the user signs in with.
    #[must_use]
    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());

        self
    }

    /// Sets the display name.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());

        self
    }

    /// Says whether the address is known to be theirs.
    #[must_use]
    pub fn email_verified(mut self, verified: bool) -> Self {
        self.email_verified = Some(verified);

        self
    }

    /// Keeps the user from signing in, which ends every session, or lets them again.
    #[must_use]
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = Some(disabled);

        self
    }

    /// Gives an attribute of the deployment a value.
    #[must_use]
    pub fn attribute(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(name.into(), Some(value.into()));

        self
    }

    /// Removes the value of an attribute.
    #[must_use]
    pub fn without_attribute(mut self, name: impl Into<String>) -> Self {
        self.attributes.insert(name.into(), None);

        self
    }
}

/// A browser that is signed in.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Session {
    /// The id of the session, the `sid` of its tokens.
    pub id: String,

    /// How the user signed in (RFC 8176), such as `pwd`.
    pub amr: Vec<String>,

    /// What the browser says it is, or an empty text.
    pub user_agent: String,

    /// The IP address of the login, or an empty text.
    pub address: String,

    /// The name of the application on a device that the session is for, or `None` for a browser.
    pub app: Option<String>,

    /// When the user signed in.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When the session was last used.
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,

    /// When the session ends at the latest.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,

    /// Whether the token of the call belongs to the session.
    pub current: bool,
}

/// What a link is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// For a new user. The link is good for seven days.
    Invite,

    /// For a user who forgot the password. The link is good for an hour.
    Recovery,
}

/// The body that issues a link.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LinkCreate {
    /// What the link is for.
    pub purpose: Purpose,

    /// Whether the deployment sends the link to the address of the user.
    pub send: bool,
}

/// A link that sets a password, once.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Link {
    /// The address to give to the user. Whoever has it can set the password. It is `None`
    /// when the deployment sent it by email.
    pub url: Option<String>,

    /// What the link is for.
    pub purpose: Purpose,

    /// When the link stops working.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// What a factor is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactorKind {
    /// An authenticator app.
    Totp,

    /// A passkey.
    Passkey,
}

/// Something a user proves who they are with, besides the password.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Factor {
    /// The id of the factor.
    pub id: String,

    /// What it is.
    pub kind: FactorKind,

    /// The name of a passkey, or an empty text.
    pub name: String,

    /// When it was added.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it last signed the user in.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// The query of a search.
#[derive(serde::Serialize)]
struct Search<'a> {
    /// What the address or the name contains.
    search: &'a str,
}

/// The users of a deployment. [`Client::users`] leads here.
#[derive(Clone, Copy)]
pub struct Users<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Users<'_> {
    /// Lists the users, in the order they were created.
    pub async fn list(&self, page: &Page) -> Result<List<User>, Error> {
        let call = self.client.call(Method::GET, &["users"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Lists the users whose address or name contains `text`.
    pub async fn search(&self, text: &str, page: &Page) -> Result<List<User>, Error> {
        let call = self.client.call(Method::GET, &["users"])?;
        let call = call.query(&Search { search: text });

        self.client.fetch(call.query(page)).await
    }

    /// Creates a user. They have no password until they open a link of [`Users::link`].
    pub async fn create(&self, user: &Create) -> Result<User, Error> {
        let call = self.client.call(Method::POST, &["users"])?;

        self.client.fetch(call.body(user)).await
    }

    /// Reads a user.
    pub async fn get(&self, id: &str) -> Result<User, Error> {
        let call = self.client.call(Method::GET, &["users", id])?;

        self.client.fetch(call).await
    }

    /// Changes a user, and returns them as they are now.
    pub async fn update(&self, id: &str, changes: &Update) -> Result<User, Error> {
        let call = self.client.call(Method::PATCH, &["users", id])?;

        self.client.fetch(call.body(changes)).await
    }

    /// Deletes a user and everything they have. It cannot be undone.
    pub async fn delete(&self, id: &str) -> Result<(), Error> {
        let call = self.client.call(Method::DELETE, &["users", id])?;

        self.client.run(call).await
    }

    /// Lists the groups of a user.
    pub async fn groups(&self, id: &str, page: &Page) -> Result<List<Group>, Error> {
        let call = self.client.call(Method::GET, &["users", id, "groups"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Lists the sessions of a user, the newest first.
    pub async fn sessions(&self, id: &str, page: &Page) -> Result<List<Session>, Error> {
        let call = self.client.call(Method::GET, &["users", id, "sessions"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Ends every session of a user, and their refresh tokens.
    pub async fn end_sessions(&self, id: &str) -> Result<(), Error> {
        let call = self
            .client
            .call(Method::DELETE, &["users", id, "sessions"])?;

        self.client.run(call).await
    }

    /// Ends one session of a user, and its refresh tokens.
    pub async fn end_session(&self, id: &str, session_id: &str) -> Result<(), Error> {
        let path = ["users", id, "sessions", session_id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }

    /// Lists what a user approved for applications on the consent page.
    pub async fn consents(&self, id: &str, page: &Page) -> Result<List<Consent>, Error> {
        let call = self.client.call(Method::GET, &["users", id, "consents"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Takes back what a user approved for an application, and ends its refresh tokens.
    pub async fn revoke_consent(&self, id: &str, client_id: &str) -> Result<(), Error> {
        let path = ["users", id, "consents", client_id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }

    /// Issues a link that sets a password. It is in this answer and nowhere else, and it
    /// closes the earlier ones of the user.
    pub async fn link(&self, id: &str, purpose: Purpose) -> Result<Link, Error> {
        let call = self.client.call(Method::POST, &["users", id, "links"])?;

        let body = LinkCreate {
            purpose,
            send: false,
        };

        self.client.fetch(call.body(&body)).await
    }

    /// Has the deployment send a link that sets a password to the address of the user, which
    /// needs a mail server in its settings. The link is not in the answer.
    pub async fn send_link(&self, id: &str, purpose: Purpose) -> Result<Link, Error> {
        let call = self.client.call(Method::POST, &["users", id, "links"])?;
        let body = LinkCreate {
            purpose,
            send: true,
        };

        self.client.fetch(call.body(&body)).await
    }

    /// Lists the authenticator app and the passkeys of a user.
    pub async fn factors(&self, id: &str) -> Result<List<Factor>, Error> {
        let call = self.client.call(Method::GET, &["users", id, "factors"])?;

        self.client.fetch(call).await
    }

    /// Removes a factor of a user who lost it.
    pub async fn remove_factor(&self, id: &str, factor_id: &str) -> Result<(), Error> {
        let path = ["users", id, "factors", factor_id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }

    /// Lists the accounts at providers that sign a user in.
    pub async fn connections(&self, id: &str) -> Result<List<Connection>, Error> {
        let call = self
            .client
            .call(Method::GET, &["users", id, "connections"])?;

        self.client.fetch(call).await
    }

    /// Removes such an account of a user, also when it is the last way in.
    pub async fn remove_connection(&self, id: &str, connection_id: &str) -> Result<(), Error> {
        let path = ["users", id, "connections", connection_id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }
}
