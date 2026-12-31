//! What signed-in users do for themselves.
//!
//! These calls need an access token of the user with the scope `identity:account`, given
//! with [`crate::client::Builder::token`].

use reqwest::Method;
use time::OffsetDateTime;

use crate::client::Client;
use crate::consents::Consent;
use crate::page::List;
use crate::page::Page;
use crate::problem::Error;
use crate::providers::Connection;
use crate::users::Session;

/// The account of a user, as the user sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a field of the contract, and none excludes another"
)]
pub struct Profile {
    /// The id of the user.
    pub id: String,

    /// What the user signs in with.
    pub email: String,

    /// Whether the address is proven to be theirs.
    pub email_verified: bool,

    /// The display name, which may be empty.
    pub name: String,

    /// Whether the user has set a password.
    pub has_password: bool,

    /// Whether a login asks for a code of an authenticator app.
    pub has_totp: bool,

    /// How many recovery codes are not used yet.
    pub recovery_codes_left: u32,

    /// Whether the user is an administrator who cannot manage in this login, because it has
    /// no second factor.
    pub needs_second_factor: bool,

    /// Whether they can move to another address on their own.
    pub can_change_email: bool,

    /// The names of the groups of the user.
    pub groups: Vec<String>,

    /// What the deployment keeps about them besides, by name.
    pub attributes: std::collections::BTreeMap<String, String>,

    /// When the user was created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When the user changed last.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// What users may change about themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Update {
    /// The new display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The body of a password change.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct PasswordChange {
    /// The password the account has now.
    pub current_password: String,

    /// The password it gets.
    pub new_password: String,
}

/// The body that proves an address, or moves to another one.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct EmailChange {
    /// The address of the account, to prove that it is theirs, or the one to move to.
    pub email: String,

    /// The password, or nothing for an account that has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_password: Option<String>,
}

/// Proof that the person is still there: the current password.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct Reauthentication {
    /// The password, or nothing for an account that has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_password: Option<String>,
}

/// The secret of a new authenticator app. No other answer has it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct TotpSetup {
    /// The secret in Base32, to type into the app.
    pub secret: String,

    /// The same as an address, to show as a QR code.
    pub otpauth_uri: String,
}

/// The body that confirms an authenticator app.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct TotpConfirm {
    /// The code the app shows now.
    pub code: String,
}

/// Codes that each replace a code of the app once. No other answer has them.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct RecoveryCodes {
    /// The codes.
    pub recovery_codes: Vec<String>,
}

/// What a browser needs to make a passkey.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct PasskeyRegistration {
    /// The id of the registration, for [`PasskeyCreate::registration_id`].
    pub id: String,

    /// The `PublicKeyCredentialCreationOptionsJSON` of `WebAuthn`.
    pub options: serde_json::Map<String, serde_json::Value>,

    /// When the registration can no longer be finished.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// What a browser made of a [`PasskeyRegistration`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PasskeyCreate {
    /// The id of the registration.
    pub registration_id: String,

    /// A name to tell the passkeys apart.
    pub name: String,

    /// The `RegistrationResponseJSON` of `WebAuthn`.
    pub credential: serde_json::Map<String, serde_json::Value>,
}

/// A provider that can be connected.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct ProviderName {
    /// The id of the provider.
    pub id: String,

    /// Its name.
    pub name: String,
}

/// The body that starts connecting an account at a provider.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct ConnectionCreate {
    /// The provider to connect.
    pub provider_id: String,

    /// The password, or nothing for an account that has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_password: Option<String>,

    /// Where the browser goes afterwards: a path on the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_to: Option<String>,
}

/// Where the browser goes to connect an account.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct ConnectionStart {
    /// The address, which works for five minutes in the browser of the user.
    pub url: String,
}

/// The body that renames a passkey.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PasskeyUpdate {
    /// The new name.
    pub name: String,
}

/// A passkey of the account.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Passkey {
    /// The id of the passkey.
    pub id: String,

    /// Its name.
    pub name: String,

    /// When it was added.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it last signed the user in.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// The account of a signed-in user. [`Client::account`] leads here.
#[derive(Clone, Copy)]
pub struct Account<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Account<'_> {
    /// Reads the account.
    pub async fn get(&self) -> Result<Profile, Error> {
        let call = self.client.call(Method::GET, &["account"])?;

        self.client.fetch(call).await
    }

    /// Changes the account, and returns it as it is now.
    pub async fn update(&self, changes: &Update) -> Result<Profile, Error> {
        let call = self.client.call(Method::PATCH, &["account"])?;

        self.client.fetch(call.body(changes)).await
    }

    /// Changes the password, and ends every other session.
    pub async fn change_password(&self, change: &PasswordChange) -> Result<(), Error> {
        let call = self.client.call(Method::POST, &["account", "password"])?;

        self.client.run(call.body(change)).await
    }

    /// Sends a link to an address. It becomes the verified address of the account once the
    /// person confirms behind the link.
    pub async fn change_email(&self, change: &EmailChange) -> Result<(), Error> {
        let call = self.client.call(Method::POST, &["account", "email"])?;

        self.client.run(call.body(change)).await
    }

    /// Lists the sessions, the newest first.
    pub async fn sessions(&self, page: &Page) -> Result<List<Session>, Error> {
        let call = self.client.call(Method::GET, &["account", "sessions"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Ends every session but the one of the token.
    pub async fn end_other_sessions(&self) -> Result<(), Error> {
        let call = self.client.call(Method::DELETE, &["account", "sessions"])?;

        self.client.run(call).await
    }

    /// Ends one session.
    pub async fn end_session(&self, id: &str) -> Result<(), Error> {
        let path = ["account", "sessions", id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }

    /// Lists what the user approved for applications on the consent page.
    pub async fn consents(&self, page: &Page) -> Result<List<Consent>, Error> {
        let call = self.client.call(Method::GET, &["account", "consents"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Takes back what the user approved for an application, and ends its refresh tokens.
    pub async fn revoke_consent(&self, client_id: &str) -> Result<(), Error> {
        let path = ["account", "consents", client_id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }

    /// Starts adding an authenticator app. It counts once [`Account::confirm_totp`] has
    /// proven that it works.
    pub async fn start_totp(&self, proof: &Reauthentication) -> Result<TotpSetup, Error> {
        let call = self.client.call(Method::POST, &["account", "totp"])?;

        self.client.fetch(call.body(proof)).await
    }

    /// Confirms an authenticator app with a code of it. From now on a login asks for one.
    pub async fn confirm_totp(&self, code: &str) -> Result<RecoveryCodes, Error> {
        let path = ["account", "totp", "confirm"];
        let call = self.client.call(Method::POST, &path)?;
        let code = code.to_owned();

        self.client.fetch(call.body(&TotpConfirm { code })).await
    }

    /// Removes the authenticator app and the recovery codes.
    pub async fn remove_totp(&self, proof: &Reauthentication) -> Result<(), Error> {
        let path = ["account", "totp", "remove"];
        let call = self.client.call(Method::POST, &path)?;

        self.client.run(call.body(proof)).await
    }

    /// Lists the passkeys, in the order they were added.
    pub async fn passkeys(&self) -> Result<List<Passkey>, Error> {
        let call = self.client.call(Method::GET, &["account", "passkeys"])?;

        self.client.fetch(call).await
    }

    /// Starts adding a passkey. A browser has to go on with the answer.
    pub async fn start_passkey(
        &self,
        proof: &Reauthentication,
    ) -> Result<PasskeyRegistration, Error> {
        let path = ["account", "passkeys", "registrations"];
        let call = self.client.call(Method::POST, &path)?;

        self.client.fetch(call.body(proof)).await
    }

    /// Finishes adding a passkey with what the browser made.
    pub async fn create_passkey(&self, passkey: &PasskeyCreate) -> Result<Passkey, Error> {
        let call = self.client.call(Method::POST, &["account", "passkeys"])?;

        self.client.fetch(call.body(passkey)).await
    }

    /// Renames a passkey.
    pub async fn rename_passkey(&self, id: &str, name: &str) -> Result<Passkey, Error> {
        let path = ["account", "passkeys", id];
        let call = self.client.call(Method::PATCH, &path)?;
        let name = name.to_owned();

        self.client.fetch(call.body(&PasskeyUpdate { name })).await
    }

    /// Removes a passkey.
    pub async fn delete_passkey(&self, id: &str) -> Result<(), Error> {
        let path = ["account", "passkeys", id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }

    /// Lists the providers that can be connected.
    pub async fn providers(&self) -> Result<List<ProviderName>, Error> {
        let call = self.client.call(Method::GET, &["account", "providers"])?;

        self.client.fetch(call).await
    }

    /// Lists the accounts at providers that sign the user in.
    pub async fn connections(&self) -> Result<List<Connection>, Error> {
        let call = self.client.call(Method::GET, &["account", "connections"])?;

        self.client.fetch(call).await
    }

    /// Starts connecting an account. The browser of the user has to go on with the answer.
    pub async fn start_connection(
        &self,
        connection: &ConnectionCreate,
    ) -> Result<ConnectionStart, Error> {
        let call = self
            .client
            .call(Method::POST, &["account", "connections"])?;

        self.client.fetch(call.body(connection)).await
    }

    /// Removes a connection, unless it is the last way to sign in.
    pub async fn remove_connection(&self, id: &str) -> Result<(), Error> {
        let path = ["account", "connections", id];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }
}
