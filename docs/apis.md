# Tokens for your own APIs

Register each service that takes tokens from Identity. An app then gets a token that is for that service alone, with only
the permissions the person has in it. A service that is not registered can still take tokens, but it cannot tell whether
they were meant for it.

## Register an API

Add it under **APIs** in the console, or with `POST /api/v1/apis`:

```json
{
  "identifier": "https://orders.example.com",
  "name": "Orders",
  "scopes": [
    { "name": "orders:read", "description": "See your orders" },
    { "name": "orders:refund", "description": "Refund orders", "groups": ["019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c40"] }
  ]
}
```

- The **identifier** is usually the address of the service. Every token for it carries it as `aud`, so it never changes.
- A **scope** is something an app can do there. People read its description when an app asks. Its name belongs to one API, so
  start it with the name of the service.
- **Groups** limit who can have a scope. With `null` everyone can, and with an empty list no person can. A service that acts for
  itself is limited by what its client is registered for, not by groups.

Then choose the scopes that each app may ask for, in its client.

## Ask for a token

The app asks for the scopes in the usual login:

```
/oauth/authorize?...&scope=openid orders:read orders:refund
```

Identity finds the API from the scopes. An app that needs a token without any of its scopes names it with
`resource=https://orders.example.com`. A person gets the scopes that both the app and their groups allow, and the answer
lists them. Asking for more is no error.

A login is for one API. Scopes of two APIs together, or of an API and of Identity (`identity:...`), are refused with
`invalid_target`, so that one service can never use a token at another. An app that uses two starts a second login, which
asks the person for nothing when they are signed in and have agreed.

`openid` is optional here. Without it there is no ID token.

A service that acts for itself asks at the token endpoint:

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" https://id.example.com/oauth/token \
  -d grant_type=client_credentials -d resource=https://orders.example.com
```

## What the API must check

Use a library for JWT access tokens, and give it the keys at `https://id.example.com/oauth/jwks`. It must check, on every
request:

1. the signature, with `ES256` or `RS256` only, and the `typ` header `at+jwt`;
2. `iss`, which is your `IDENTITY_ISSUER`;
3. `aud`, which is the identifier of this API;
4. `exp`;
5. **`scope`**, which has the permission that this request needs.

The last one matters as much as the others. A token of somebody with no permission still names your API, with an empty
`scope`.

```json
{
  "iss": "https://id.example.com",
  "aud": "https://orders.example.com",
  "sub": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3d",
  "client_id": "shop",
  "scope": "orders:read",
  "exp": 1798625100
}
```

`sub` is the user, or the client when a service acts for itself. With the scope `groups`, the token also has the names of their
groups. A token for an API opens nothing in Identity itself, not even UserInfo.

A service that cannot check signatures sends the token to `/oauth/introspect` with a client of its own. That answer is also
newer than the token: it leaves out the scopes that the person has lost since.

## When one service calls another

The orders API gets a call from a person's app, and has to call the billing API for the same person. It cannot pass its token
on, because that one is for the orders API alone. So it trades it ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)):

1. Register a client for the orders API: confidential, trusted, with the grant
   `urn:ietf:params:oauth:grant-type:token-exchange` and the scopes it may use at the billing API.
2. Set it as the `client_id` of the orders API, which the console calls "its own client". Only that client can trade the
   tokens of the orders API.
3. Trade the token that came with the call:

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" https://id.example.com/oauth/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d resource=https://billing.example.com
```

The new token is about the same person and the same login, has only what both the client and the person may use at the
billing API, and expires with the one it came from. Its `act` claim names each service it went through, the last one first.
There is no refresh token: trade the next token the app sends. When no person is involved, use `client_credentials` instead.

## Apps that nobody registered

An API can be open to apps that you never registered, such as the AI tools of your people. See [AI tools and other apps that
nobody registered](mcp.md).

## When something changes

- **Somebody leaves a group.** Their next token, within five minutes, has the scope no more. Joining a group counts from the
  next login of the app.
- **A scope is deleted.** It is taken from every client and from what people agreed to. Logins go on without it.
- **An API is deleted.** Its scopes go as above, and every login that is for it ends.
- **A group is deleted.** A scope that was only for that group is then for nobody, never for everyone.
