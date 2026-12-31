# Security

## What Identity protects against

- **Stolen passwords and guessing.** Passwords are hashed with Argon2id. Failed logins are counted for each account across
  the whole cluster, with growing delays and then a lock, and guesses that arrive together get no more tries than a queue. An unknown address and a wrong password give the same answer in
  the same time.
- **A password that leaked.** A user can add a passkey, or an authenticator app with ten recovery codes. With an app, a
  password alone no longer signs in. A passkey only answers at the address of the issuer, so a copied login page gets
  nothing from it. Administrators need one of the two to manage anything, unless `IDENTITY_ADMIN_SECOND_FACTOR=false`. For
  everyone else it is their choice, except in a client that is set to require it: nobody gets a code or a refresh for it in
  a login with a password alone, also when that login is older than the rule. Somebody who has no second factor adds one on
  the way, within ten minutes of giving their password. Somebody who has one can only use it.
- **People in apps that are not for them.** A client can be limited to some groups. Everyone else gets no code and no token for
  it, and introspection calls the ones they had inactive. A change counts at the next login and the next refresh, so it is
  complete within five minutes, when the last access token has expired. Members of `admins` always get into the console.
- **Stolen codes and tokens.** Every client must use PKCE, confidential ones too. A code works once, and presenting it or a
  refresh token twice ends every refresh token of that login. Access tokens live for five minutes.
- **A token used at another service.** A token for a registered API names it and has only the scopes of that API, and it opens
  nothing in Identity. The API has to check both, see [Tokens for your own APIs](apis.md).
  A service can trade its token for one for the next service only when an administrator allowed it, for the same person, and
  never for a longer time.
- **Forged requests and embedded pages.** Forms carry a token bound to the browser and check where they were sent from.
  Pages cannot be framed, and they run under a content security policy.
- **An app somebody no longer trusts.** People see on their account page what they let each app do, and take it back. That ends
  the refresh tokens of the app for them, and it has to ask again. An administrator can do it for them.
- **Open redirects.** The browser is only sent to addresses that a client registered, compared exactly.
- **A copy of the database.** Sessions, codes, tokens and client secrets are stored as digests, and signing keys and
  the secrets of authenticator apps are sealed with the master key. Names, email addresses and the audit log can be read in it.
- **Calls to the machines next to it.** Identity calls other servers only at public addresses, checked after the name is
  resolved, and at the networks in `IDENTITY_OUTBOUND_NETWORKS`. It follows no redirect.
- **Apps that nobody registered.** There are none unless you name their hosts. Then they are public, always ask for consent, and
  get only the name, the address and the APIs you opened. Their document is read from a public address, without a redirect,
  and a request with a wrong one sends nobody anywhere. See [the guide](mcp.md).
- **Forged calls to your webhooks.** Each is signed with a secret that only the receiver has, over its time as well, so an old
  one is of no use. They carry ids and no addresses. See [Webhooks](webhooks.md).
- **Asking who has an account.** The "Forgot your password?" page gives every address the same answer in the same time.
  One person gets at most three links an hour, whoever asks. A link sets a password and signs nobody in, so a second
  factor still counts.
- **An address that is not theirs.** An account moves to another address only after its password and a link that went to
  that address. The one before gets a message, every other session ends, and an address that somebody has gives no hint.
- **Accounts for anyone.** Only invited people have an account, unless you open sign-up. Even then there is no user until
  someone opens the link that went to the address, and the page gives an address that has an account the same answer.
- **Somebody else's account at a provider.** An account at Google, GitHub or another [provider](providers.md) is known by its id
  there. An address only finds a user when an administrator trusts the provider with addresses, both sides have it
  verified, and the user is not an administrator. An answer counts once, in the browser that it was started in, for the provider it was started with.
- **An account that waits for its owner.** Somebody can get an account under your address from a provider that nobody trusts with
  addresses. The first emailed link that you use to set a password, or to connect a provider, ends whatever they signed in with.
- **An app that asks for more than you allowed.** A person approves the scopes and each API that the tokens are for. Another
  API is a new question.
- **A listener between instances.** Their traffic is encrypted with TLS, and no instance joins without two shared secrets.

`crates/identity/tests/suite/security.rs` attacks the server the way RFC 9700 describes, and the conformance suite of the OpenID
Foundation runs in CI.

## What it does not

- **Whoever holds the master key and the data** can sign tokens as this deployment. Keep the two apart. See
  [when the master key leaks](#when-the-master-key-leaks).
- **A stolen access token works until it expires.** An app that verifies tokens on its own accepts one for the five minutes
  it lives, also after the session ended. Introspection does not.
- **Confirming an address that you did not ask to confirm.** The button behind such a message proves the address for the account
  that asked. If you did not ask, close the message.
- **An app that keeps people signed in on its own.** It learns that a session ended here only when it has [an address to
  be told at](deployment.md#telling-apps-about-a-logout), and it has to act on it. A session that expires tells nobody.
- **A flood of requests.** The limit by address sheds a careless client. It is counted by each instance and is no
  protection from a distributed attack, which belongs in front of the proxy.
- **Someone who controls the network between instances.** An instance does not check the certificate of the others, so whoever
  can answer in the place of one can read the traffic and the secret of the store. Keep the two ports on a private network
  that only the instances are on. The Kubernetes example has a network policy for it.
- **Someone who locks an account on purpose.** Ten wrong passwords lock the password login of any address for 15 minutes.
  Passkeys still work during that time.
- **An administrator who has not added a second factor yet.** Until they do, whoever knows their password can add one in
  their place. Add it at the first login. The same goes for everyone in a client that requires one: the first set-up trusts
  the password.
- **An attribute shared with the name.** Every app that already sees the names of people sees it from then on, and nobody is
  asked again. Give an attribute a scope of its own when that is too much: see [Attributes](attributes.md).
- **Someone who approves the code of a stranger.** Whoever gets a person to type a code of theirs at `/device` is signed in as
  that person, in one app and with what the page lists. The page warns of it every time. End it by ending the session of the
  device on the account page or on the page of the user. Give the grant for [devices](devices.md) only to apps that need it.
- **A provider that you trust too much.** One that is trusted with addresses can sign in as any user who is not an
  administrator, and one that makes accounts decides who gets them.
- **An app that nobody registered and that lies.** The page of the consent shows the host of the app and warns about programs on the
  same computer, but the person decides. With `*` in `IDENTITY_CLIENT_METADATA_HOSTS`, anybody can make such an app.
- **An open instance port.** Identity speaks plain HTTP and relies on a proxy for TLS. Never publish its port, nor the two
  ports the instances talk over.
- **`/metrics` asks for no credentials.** It names no user, client or address, but do not let the proxy pass it on.

## When the master key leaks

The key alone opens nothing without the data, but whoever gets a backup later could use it. [Change
it](backup.md#changing-the-master-key), and delete the backups from before as soon as you can do without them.

If the data or a backup may have leaked with it, changing the key does not take back what was read. Do these too:

1. Rotate the signing keys with `POST /api/v1/keys/rotate`. A few minutes later a new key signs, and once the last token of
   the old one has expired it is no longer published. If `GET /api/v1/keys` already showed a key as `next` before you
   started, rotate again after that one signs.
2. Have everyone add their authenticator app again, because the secrets of the old ones are known. Remove a person's app on
   their page in the console.
3. Replace the password of the email server, and the credentials of the bucket, if they were next to the key.

Passwords, client secrets, sessions and links are only in the data as digests, which the key does not open.

## Certification

Identity passes the Basic OP, Config OP and Back-Channel OP plans of the OpenID Foundation with PKCE added to their requests. The official
plan signs in without PKCE, which Identity refuses, so it cannot be officially certified as it stands.
[conformance/README.md](../conformance/README.md) has the details.
