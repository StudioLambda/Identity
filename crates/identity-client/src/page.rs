//! Reading lists page by page.

/// Which part of a list to read.
///
/// # Examples
///
/// ```no_run
/// # async fn run(identity: &identity_client::Client) -> Result<(), identity_client::Error> {
/// use identity_client::Page;
///
/// let mut page = Page::first().limit(100);
///
/// loop {
///     let groups = identity.groups().list(&page).await?;
///
///     for group in &groups.data {
///         println!("{}", group.name);
///     }
///
///     let Some(next) = groups.next else {
///         break;
///     };
///
///     page = page.after(next);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Page {
    /// The `next` of the page before, or nothing at the start.
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<String>,

    /// The most entries of the page, or nothing for what the server picks.
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u32>,
}

/// Provides building a page.
impl Page {
    /// Starts at the beginning of the list, with as many entries as the server picks.
    pub fn first() -> Self {
        Self::default()
    }

    /// Goes on after the page whose [`List::next`] this is.
    #[must_use]
    pub fn after(mut self, next: impl Into<String>) -> Self {
        self.after = Some(next.into());

        self
    }

    /// Sets the most entries of the page, from 1 to 200.
    #[must_use]
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);

        self
    }
}

/// A page of a list.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct List<T> {
    /// The entries of the page.
    pub data: Vec<T>,

    /// What to give to [`Page::after`] for the next page, or `None` at the end.
    pub next: Option<String>,
}
