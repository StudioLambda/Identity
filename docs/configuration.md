# Configuration

Identity reads its settings once, at the start, from environment variables, a file, or both. A value that breaks a
rule stops the start with a message that names the variable. Times are whole seconds. An empty variable counts as not
set.

Two are required: `IDENTITY_ISSUER` and `IDENTITY_MASTER_KEY`.

## Settings file

`IDENTITY_CONFIG` is the path of a TOML file with any of the settings below. Their names are those of the variables, in
lower case and without `IDENTITY_`. A variable wins over the file, so secrets can stay out of it, and a name that is no
setting stops the start.

```toml
issuer = "https://id.example.com"
trusted_proxies = ["10.0.0.0/8"]
console = true
primary_color = "#4f46e5"
logo = "/etc/identity/logo.svg"
```

```sh
docker run -v ./identity:/etc/identity:ro -e IDENTITY_CONFIG=/etc/identity/identity.toml ...
```

Give every instance the same file. It is read at the start, so a change needs a restart.

## Basics

| Variable                       | Default        | What it is                                                                                   |
| ------------------------------ | -------------- | -------------------------------------------------------------------------------------------- |
| `IDENTITY_ISSUER`              | required       | The public address, such as `https://id.example.com`. It has no path, and only a loopback host may use `http`. Every token carries it, so it cannot change later |
| `IDENTITY_MASTER_KEY`          | required       | 64 hexadecimal characters from `openssl rand -hex 32`. It seals the secrets in the store. Keep a copy. To change it, follow [the guide](backup.md#changing-the-master-key) |
| `IDENTITY_OTHER_MASTER_KEY`    | none           | Another master key, which only opens, [while the key is changed](backup.md#changing-the-master-key) |
| `IDENTITY_DATA_DIR`            | `data`         | The directory of the store. The image sets `/data`                                           |
| `IDENTITY_LISTEN`              | `0.0.0.0:8080` | The address the HTTP server listens on                                                       |
| `IDENTITY_TRUSTED_PROXIES`     | none           | The networks of your proxy, separated by commas, such as `10.0.0.0/8`. Only their `X-Forwarded-For` is believed |
| `IDENTITY_OUTBOUND_NETWORKS`   | none           | Private networks that Identity may call besides the public internet, such as `10.0.0.0/8`, when an administrator chose the address. Only these may use `http` |
| `IDENTITY_CLIENT_METADATA_HOSTS` | none         | The hosts whose apps sign people in without a registration, separated by commas, or `*` for every host. See [AI tools and other apps that nobody registered](mcp.md) |
| `IDENTITY_CORS_ORIGINS`        | none           | Origins that may read answers in a browser, besides those of the registered clients          |

## First start

| Variable                           | Default | What it is                                                                                          |
| ---------------------------------- | ------- | --------------------------------------------------------------------------------------------------- |
| `IDENTITY_BOOTSTRAP_EMAIL`         | none    | Creates the first administrator, and logs a link that sets the password. It does nothing once there is an administrator |
| `IDENTITY_BOOTSTRAP_CLIENT_SECRET` | none    | Registers a first client of the management API with this secret, of 32 characters or more            |
| `IDENTITY_CONSOLE`                 | `false` | `true` registers the client of the management console, and serves the console at `/console/` in the image that has it |
| `IDENTITY_OPENAPI`                 | `false` | `true` serves the contract of the management API at `/api/v1/openapi.json`, to anyone who can reach it |

## Email

Email is optional. With a mail server, administrators can have links sent, and the login page has a "Forgot your
password?" page, and people confirm and change their address on their own.

| Variable                 | Default | What it is                                                                                              |
| ------------------------ | ------- | ------------------------------------------------------------------------------------------------------- |
| `IDENTITY_SMTP_URL`      | none    | The mail server: `smtps://mail.example.com` for TLS on port 465, or `smtp://mail.example.com` for STARTTLS on port 587. Add a port when yours differs |
| `IDENTITY_SMTP_USERNAME` | none    | The user name, when the server asks for one                                                             |
| `IDENTITY_SMTP_PASSWORD` | none    | The password that goes with it                                                                          |
| `IDENTITY_EMAIL_FROM`    | none    | The sender, such as `Example <id@example.com>`. It is needed with the server                            |
| `IDENTITY_EMAIL_LIMIT`   | `20`    | Messages an hour that one network address can cause from the public pages, across the cluster. `0` is no limit |
| `IDENTITY_ACCOUNT_EMAIL_CHANGE` | `true` | Whether people move their account to another address on their own, after they confirm it. `false` leaves that to administrators |

A connection is always encrypted, except to a server on the same machine. For one in a network that you trust,
`smtp://mail.internal?tls=none` turns encryption off, for the password too. Use a sender whose domain lists the mail
server in SPF and DKIM, or the messages end up as spam.

## Sign-up

| Variable           | Default               | What it is                                                                                         |
| ------------------ | --------------------- | -------------------------------------------------------------------------------------------------- |
| `IDENTITY_SIGN_UP` | chosen in the console | Who can make an account: `closed` for only the people you invite, `open` for anyone, or domains with commas in between, such as `example.com, example.org` |

It starts closed, and an administrator changes it under **Sign-up** in the console. What is set here is fixed. Opening it
needs a mail server, because people prove their address before they have an account. A domain does not include its
subdomains. New people are in no group, so an app that is limited to certain groups stays closed to them.

## Brand

| Variable                 | Default                | What it is                                                                                |
| ------------------------ | ---------------------- | ----------------------------------------------------------------------------------------- |
| `IDENTITY_PRIMARY_COLOR` | chosen in the console  | The color of the main button and of what is chosen, such as `#4f46e5`, on the public pages and in the console |
| `IDENTITY_LOGO`          | chosen in the console  | The path of an SVG or a PNG of at most 40 KB, which shows above the login and in the console |

What is set here is fixed: the console shows it and cannot change it. What is not set is changed under **Brand** in the
console, or with `PATCH /api/v1/brand`. Every page has the change from its next request on, on every instance, with no
restart. Without either, the pages are black and white and have no logo.

One color is enough for light and dark. It turns darker or lighter where its text could not be read, so a bright yellow
is a dark one on a light page. A logo has to show on both, and an SVG can change itself with `prefers-color-scheme`.

## Administrators

| Variable                       | Default | What it is                                                                                   |
| ------------------------------ | ------- | -------------------------------------------------------------------------------------------- |
| `IDENTITY_ADMIN_SECOND_FACTOR` | `true`  | Administrators manage only in a login with a passkey, or with a password and a code. `false` lets a password alone do it, for a test or a small install. Set the same on every instance |

An administrator without a second factor can still sign in, and adds the first one on their account page or under
`/api/v1/account`. It counts at once, with no new login. Clients that act for themselves are never asked for one.

If the only administrator loses their second factor, start with `false`, remove what was lost, and start without it
again. Someone with an authenticator app also needs one of its recovery codes to sign in, or another administrator or a
client of the management API to remove the app.

## Lifetimes

| Variable                          | Default             | What it is                                                             |
| --------------------------------- | ------------------- | ---------------------------------------------------------------------- |
| `IDENTITY_ACCESS_TOKEN_TTL`       | `300`               | How long an access token and an ID token are valid                     |
| `IDENTITY_AUTHORIZATION_CODE_TTL` | `60`                | How long an app has to exchange an authorization code                  |
| `IDENTITY_DEVICE_CODE_TTL`        | `600`, ten minutes  | How long somebody has to approve the login of a device                 |
| `IDENTITY_SESSION_TTL`            | `1209600`, 14 days  | The longest a session lives                                            |
| `IDENTITY_SESSION_IDLE_TTL`       | `86400`, one day    | How long a session may stay unused. It cannot be longer than its life  |
| `IDENTITY_EVENT_RETENTION`        | `7776000`, 90 days  | How long an entry of the audit log is kept. `0` keeps it for good      |
| `IDENTITY_KEY_ROTATION_INTERVAL`  | `7776000`, 90 days  | How long a signing key signs before a new one replaces it. `0` turns the schedule off |

## Limits

| Variable                         | Default         | What it is                                                                               |
| -------------------------------- | --------------- | ---------------------------------------------------------------------------------------- |
| `IDENTITY_ADDRESS_REQUEST_LIMIT` | `600`           | Requests a minute from one address to the login page, the token endpoint and the API. `0` is no limit. Each instance counts alone |
| `IDENTITY_REQUEST_BODY_LIMIT`    | `65536`         | The largest request body, in bytes                                                       |
| `IDENTITY_REQUEST_TIMEOUT`       | `10`            | The longest a request may take                                                           |
| `IDENTITY_CLEANUP_INTERVAL`      | `300`           | How often expired rows are removed                                                       |
| `IDENTITY_CLEANUP_BATCH_SIZE`    | `500`           | How many rows one statement of the cleanup removes                                       |

## Cluster

A single node needs none of these. [Deployment](deployment.md) shows them in use.

| Variable                | Default           | What it is                                                                                  |
| ----------------------- | ----------------- | ------------------------------------------------------------------------------------------- |
| `IDENTITY_NODES`        | none              | Every instance, one on each line, the same on all of them: id, Raft address, store address  |
| `IDENTITY_NODE_ID`      | from the host name | The id of this instance, 1 or more. A pod named `identity-0` is node 1 without it          |
| `IDENTITY_SECRET_RAFT`  | required with nodes | A secret the instances share, of 16 characters or more                                    |
| `IDENTITY_SECRET_STORE` | required with nodes | A second secret, different from the first                                                 |
| `IDENTITY_STORE_DRAIN`  | `9.5` seconds     | How long a stopping instance keeps answering, so the proxy notices. At least `3`            |

## Backups

[Backups and recovery](backup.md) has these settings.
