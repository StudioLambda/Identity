//! What a deployment is set up to do.

use reqwest::Method;

use crate::client::Client;
use crate::problem::Error;

/// What a deployment is set up to do.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Instance {
    /// Whether it has a mail server, so that links can go out by email.
    pub can_send_email: bool,
}

/// Provides reading it.
impl Client {
    /// Reads what the deployment is set up to do.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the call fails.
    pub async fn instance(&self) -> Result<Instance, Error> {
        let call = self.call(Method::GET, &["instance"])?;

        self.fetch(call).await
    }
}
