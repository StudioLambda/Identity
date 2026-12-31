# AI tools and other apps that nobody registered

An AI assistant that connects to a server of yours with the [Model Context
Protocol](https://modelcontextprotocol.io) (MCP) has to sign people in, and you never heard of it. Identity can let such an app in
without a registration. Its `client_id` is the address of a document that describes it, which is a [draft of the
IETF](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/), and people decide whether it gets
what it asks for.

This is off until you turn it on, in two steps.

## 1. Say which apps you accept

```sh
IDENTITY_CLIENT_METADATA_HOSTS=claude.ai,vscode.dev
```

It is a list of the hosts of the documents. Each name is that host alone, without the ones below it. `*` accepts every host on the
internet, and then the consent page is all there is between a person and an app that lies about itself. Prefer a list when you
know the tools of your people.

## 2. Open the API

Register your MCP server under **APIs**, with the address of the server as its identifier, and turn on **Open to other apps**, or
send `"allows_unregistered": true` to `PATCH /api/v1/apis/{api_id}`:

```json
{
  "identifier": "https://notes.example.com/mcp",
  "name": "Notes",
  "scopes": [{ "name": "notes:read", "description": "Read your notes" }],
  "allows_unregistered": true
}
```

These apps may only ask for the scopes of open APIs, and for `openid`, `profile`, `email` and `offline_access`. They never get
groups, attributes, or anything of Identity itself. Groups still limit who can have a scope of the API.

## 3. What the MCP server does

- It answers a request without a token with `401` and this header:

  ```
  WWW-Authenticate: Bearer resource_metadata="https://notes.example.com/.well-known/oauth-protected-resource/mcp", scope="notes:read"
  ```

- It serves that document:

  ```json
  {
    "resource": "https://notes.example.com/mcp",
    "authorization_servers": ["https://id.example.com"],
    "scopes_supported": ["notes:read"]
  }
  ```

  Name the scopes in both places. A tool that finds none asks for a token without any.
- It checks every token as [any API does](apis.md#what-the-api-must-check). `resource` is the identifier in Identity,
  character by character.

Then add `https://notes.example.com/mcp` in the tool, and it opens the login page.

## What people see

The consent page starts with the host of the app, because its name is only what it says. It also says where the answer goes, and
warns when that is a program on the same computer, since any program there can pretend to be another. People are asked once,
and again when the app wants more, wants another API or returns to other addresses than before.

They take it back on their account page, as for any app.

## What you see

The apps that people used are at the end of the **Clients** page. You can block one, limit it to some groups, or require a second
factor. Everything else comes from its document. One that nobody used for 90 days is forgotten, unless you changed it.

- **To keep an app out**, block it. Deleting it ends its logins, but it comes back with the next one.
- **Taking a host out of the setting** stops its apps at once: they get no more tokens, and introspection calls the ones they
  have inactive.
- **Closing the API** again ends the logins that they have for it.

## What an app needs

- An `https` address with a path, that answers `200` with the JSON itself: no redirect, no more than 5 KB.
- `client_id` in it is that address, character by character.
- `redirect_uris` with `https`, or `http` on `localhost`, `127.0.0.1` or `[::1]`, where any port is fine. Others, such as
  `myapp://callback`, are left out.
- `token_endpoint_auth_method` is `none` or absent. Every login uses PKCE.

Identity keeps the document for as long as its `Cache-Control` says, between 5 minutes and a day. When it cannot be read later,
the app goes on with the last one. Only public addresses are called. For a tool inside your network, name its host in the
setting and its network in `IDENTITY_OUTBOUND_NETWORKS`.

A tool that wants a dynamic registration (RFC 7591) instead does not find one here. Register a client for it, public and with
its redirect address, and give the tool the `client_id`.
