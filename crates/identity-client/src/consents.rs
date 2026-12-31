//! What people let applications do.
//!
//! [`crate::account::Account::consents`] lists those of the user of the token, and
//! [`crate::users::Users::consents`] those of any user.

use time::OffsetDateTime;

/// What a user approved for an application on the consent page.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Consent {
    /// The `client_id` of the application.
    pub client_id: String,

    /// The name of the application.
    pub client_name: String,

    /// What was approved.
    pub scopes: Vec<Scope>,

    /// When the user last approved something for it.
    #[serde(with = "time::serde::rfc3339")]
    pub granted_at: OffsetDateTime,
}

/// A scope that a user approved.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Scope {
    /// The name of the scope.
    pub name: String,

    /// What it lets the application do, in words for people.
    pub description: String,
}
