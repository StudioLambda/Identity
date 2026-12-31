//! Reading the document of a client that nobody registered.

use std::time::Duration;

use axum::http;
use identity::document;

/// The documents of two tools as they were on 2026-12-31: Claude Code, and Claude on the web,
/// which also names a grant that does not exist here.
#[test]
fn documents_of_real_tools_are_good() {
    let command_line = r#"{"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"application_type":"native","token_endpoint_auth_method":"none"}"#;
    let web = r#"{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","client_uri":"https://claude.ai","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],"token_endpoint_auth_method":"none"}"#;
    let id = "https://claude.ai/oauth/claude-code-client-metadata";
    let described = document::read(command_line.as_bytes(), id).unwrap();

    assert_eq!(described.name, "Claude Code");
    assert_eq!(described.redirect_uris.len(), 2);
    assert!(described.can_refresh);

    let id = "https://claude.ai/oauth/mcp-oauth-client-metadata";

    assert_eq!(document::read(web.as_bytes(), id).unwrap().name, "Claude");
}

/// A name is only for people to read, so a bad one is no reason to refuse the client.
#[test]
fn name_that_cannot_be_shown_is_replaced() {
    let id = "https://tool.example.com/client.json";
    let named = |name: &str| {
        let body = serde_json::json!({
            "client_id": id,
            "client_name": name,
            "redirect_uris": ["https://tool.example.com/callback"],
        });

        document::read(body.to_string().as_bytes(), id)
            .unwrap()
            .name
    };

    assert_eq!(named(""), "tool.example.com");
    assert_eq!(named("Two\nlines"), "tool.example.com");
    assert_eq!(named(&"n".repeat(100)), "n".repeat(64));
}

/// What a server says about keeping its document counts between two limits.
#[test]
fn document_is_kept_within_limits() {
    let minute = Duration::from_mins(1);

    for (said, kept) in [
        ("max-age=0", 5 * minute),
        ("public, max-age=1200", 20 * minute),
        ("MAX-AGE=1200", 20 * minute),
        ("max-age=99999999", 24 * 60 * minute),
        ("no-store, max-age=1200", 5 * minute),
        ("max-age=soon", 60 * minute),
    ] {
        let mut headers = http::HeaderMap::new();

        headers.insert("cache-control", said.parse().unwrap());

        assert_eq!(document::life_of(&headers), kept, "{said}");
    }
}
