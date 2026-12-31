//! The brand: the primary color and the logo of the public pages and the console.

use reqwest::Method;
use serde_json::Value;

use crate::client::Client;
use crate::problem::Error;

/// How the public pages and the console look.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Brand {
    /// The primary color, as `#rrggbb`, or `None` for black and white.
    pub primary_color: Option<String>,

    /// Whether the deployment was started with the color, so that no call changes it.
    pub primary_color_fixed: bool,

    /// The path of the logo on the deployment, or `None` when there is none.
    pub logo_url: Option<String>,

    /// Whether the deployment was started with the logo, so that no call changes it.
    pub logo_fixed: bool,
}

/// What to change about the brand. What is not set stays as it is.
///
/// # Examples
///
/// ```
/// use identity_client::brand;
///
/// let changes = brand::Update::new().primary_color("#4f46e5").without_logo();
/// # let _ = changes;
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[must_use]
pub struct Update {
    /// The new color. `Value::Null` goes back to black and white.
    #[serde(skip_serializing_if = "Option::is_none")]
    primary_color: Option<Value>,

    /// The new logo. `Value::Null` removes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<Value>,
}

/// Provides the changes.
impl Update {
    /// Changes nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the primary color, as `#rrggbb`.
    pub fn primary_color(mut self, color: impl Into<String>) -> Self {
        self.primary_color = Some(Value::String(color.into()));

        self
    }

    /// Goes back to black and white.
    pub fn without_primary_color(mut self) -> Self {
        self.primary_color = Some(Value::Null);

        self
    }

    /// Sets the logo: an SVG or a PNG of at most 40 KB, as a `data:` address with base64.
    pub fn logo(mut self, address: impl Into<String>) -> Self {
        self.logo = Some(Value::String(address.into()));

        self
    }

    /// Removes the logo.
    pub fn without_logo(mut self) -> Self {
        self.logo = Some(Value::Null);

        self
    }
}

/// The brand of a deployment. [`Client::brand`] leads here.
#[derive(Clone, Copy)]
pub struct Branding<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Branding<'_> {
    /// Reads the brand.
    pub async fn get(&self) -> Result<Brand, Error> {
        let call = self.client.call(Method::GET, &["brand"])?;

        self.client.fetch(call).await
    }

    /// Changes the brand. Every page has it from its next request on.
    pub async fn update(&self, changes: &Update) -> Result<Brand, Error> {
        let call = self.client.call(Method::PATCH, &["brand"])?;

        self.client.fetch(call.body(changes)).await
    }
}
