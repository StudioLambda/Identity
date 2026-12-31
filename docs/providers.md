# Signing in with other providers

People can sign in with an account they have elsewhere: Google, GitHub, or any provider that speaks OpenID Connect. A
second Identity is one too. There are none until an administrator adds one in the console, under Providers, or with
`POST /api/v1/providers`.

Identity stays the only one that your apps talk to. They see the same user, whichever way the person signed in.

## Adding one

1. Register an app at the provider, as below. It gives you a client id and a client secret.
2. Add the provider in the console with the two. Its page then shows a callback address.
3. Add the callback address to the app at the provider. If the provider wants one before it gives you the id and the
   secret, use the address of your Identity for now, and replace it.

The button is on the login page at once. The secret is sealed with the master key, and nobody can read it back.

### Google

In the [Google Cloud console](https://console.cloud.google.com), open Google Auth Platform and create a client of the type
"Web application". The callback address is one of its authorized redirect URIs.

If your company has Google Workspace, set the audience to **Internal**. Then only the people of your company can sign in, and
Google is the one who checks it. With **External**, anyone with a Google account can, and what they get here depends on
the choices below.

### GitHub

Create an [OAuth app](https://github.com/settings/developers), in the organization and not in your own account, so that it stays
when you leave. The callback address is its authorization callback URL. Anyone with a GitHub account can sign in there,
and Identity does not look at which organizations they are in.

For a GitHub Enterprise Server, add it through the API with `"kind": "github"` and its address as the `issuer`.

### Any other

It needs OpenID Connect with discovery, the authorization code flow, and a client secret sent with HTTP Basic. The issuer is
the address in front of `/.well-known/openid-configuration`. When Identity may not reach it because it is on a private
network, name the network in [`IDENTITY_OUTBOUND_NETWORKS`](configuration.md).

Apple does not work, because its client secret expires and has to be signed again. Neither does the address of Microsoft that
all its customers share: use the one of your own tenant, `https://login.microsoftonline.com/<tenant id>/v2.0`.

## Who gets in

An account at a provider signs in the user it is connected to. It is known by the id that it has there, never by its address,
so it stays connected when the address changes. It gets connected in one of these ways:

- **The person connects it**, on their account page. This always works.
- **They accept an invite with it**, in place of setting a password. This always works too.
- **"New people get an account"** is on, and nobody has their address yet. Limit it to the domains of your company, unless
  the provider only lets your people in. The provider must say that the address is verified.
- **"Trust its addresses"** is on, and the provider says that the address is verified. Then they get into the account that has
  the same verified address here. Turn it on only for a provider that you trust to say who has an address: whoever runs it
  could sign in as any of your users. It never finds an administrator, who connects their account on their own.

Both choices are off for a new provider. Everybody else sees a page that says they have no account.

A domain in the list says something about the address, not about the account at the provider. Somebody can have a
personal Google account under the address of a company they have left. Only an Internal app at Google keeps them out.

## What stays the same

- A user with an authenticator app is still asked for a code after they come back.
- A login with a provider does not count as a second factor, so an administrator needs one here to manage anything.
- A disabled user stays out.
- An app can ask for a new login. Identity then tells the provider to ask again. It checks the time of the login when the
  provider says it, and Microsoft Entra, for one, can leave it out. Google and GitHub only ask which account to use. An app
  that depends on it should require a second factor here.
- A provider that you do not trust with addresses can still make accounts. Whoever proves the address with an emailed link
  gets such an account alone: the connections, passkeys and sessions from before end.
- Signing out here does not sign anyone out at the provider.

Closing an account at the provider does not end the sessions that the person has here. When somebody leaves, disable
them here too.

## Removing one

Deleting a provider forgets every account that was connected to it. Whoever has no password and no passkey then needs a link
from an administrator. Users, and the sessions they have, stay.
