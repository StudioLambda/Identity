//! Groups of users, which the `groups` claim carries.

use reqwest::Method;
use time::OffsetDateTime;

use crate::client::Client;
use crate::clients::Registration;
use crate::page::List;
use crate::page::Page;
use crate::problem::Error;
use crate::users::User;

/// A group of users.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Group {
    /// The id of the group.
    pub id: String,

    /// The name, which is what the `groups` claim carries.
    pub name: String,

    /// When the group was created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// The body that names a group, a new one or one that exists.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Name {
    /// The name.
    pub name: String,
}

/// The groups of a deployment. [`Client::groups`] leads here.
#[derive(Clone, Copy)]
pub struct Groups<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Groups<'_> {
    /// Lists the groups, in the order they were created.
    pub async fn list(&self, page: &Page) -> Result<List<Group>, Error> {
        let call = self.client.call(Method::GET, &["groups"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Creates a group.
    pub async fn create(&self, name: &str) -> Result<Group, Error> {
        let call = self.client.call(Method::POST, &["groups"])?;
        let name = name.to_owned();

        self.client.fetch(call.body(&Name { name })).await
    }

    /// Reads a group.
    pub async fn get(&self, id: &str) -> Result<Group, Error> {
        let call = self.client.call(Method::GET, &["groups", id])?;

        self.client.fetch(call).await
    }

    /// Renames a group. The next tokens of its members carry the new name.
    pub async fn rename(&self, id: &str, name: &str) -> Result<Group, Error> {
        let call = self.client.call(Method::PATCH, &["groups", id])?;
        let name = name.to_owned();

        self.client.fetch(call.body(&Name { name })).await
    }

    /// Deletes a group. Its members stay.
    pub async fn delete(&self, id: &str) -> Result<(), Error> {
        let call = self.client.call(Method::DELETE, &["groups", id])?;

        self.client.run(call).await
    }

    /// Lists the members of a group, in the order the users were created.
    pub async fn members(&self, id: &str, page: &Page) -> Result<List<User>, Error> {
        let call = self.client.call(Method::GET, &["groups", id, "members"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Lists the applications that are limited to a group, in the order of their ids.
    pub async fn clients(&self, id: &str, page: &Page) -> Result<List<Registration>, Error> {
        let call = self.client.call(Method::GET, &["groups", id, "clients"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Adds a user to a group. Adding a member again changes nothing.
    pub async fn add_member(&self, id: &str, user_id: &str) -> Result<(), Error> {
        let path = ["groups", id, "members", user_id];
        let call = self.client.call(Method::PUT, &path)?;

        self.client.run(call).await
    }

    /// Removes a user from a group.
    pub async fn remove_member(&self, id: &str, user_id: &str) -> Result<(), Error> {
        let path = ["groups", id, "members", user_id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }
}
