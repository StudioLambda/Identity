# Deployment

Identity is one binary with its store inside. Run one instance for a small install, or three for one that keeps working
when a machine fails. [Configuration](configuration.md) lists every setting.

## Which size

| Instances | Survives           | For                                                    |
| --------- | ------------------ | ------------------------------------------------------ |
| 1         | nothing            | Development and small installs. A restart is downtime  |
| 3         | one instance down  | High availability                                      |
| 5         | two instances down | An update and a failure at the same time               |

Every instance takes any request, so a proxy can spread them freely. Password hashing and reads grow with the number of
instances. Writes do not, because one of them, the leader, puts them in order. An even number gains nothing.

The number is fixed when you start. Identity is not meant for an autoscaler.

## One instance

```sh
docker run -d --name identity --read-only --restart unless-stopped \
  -v identity:/data -p 127.0.0.1:8080:8080 --env-file identity.env --stop-timeout 30 identity
```

```sh
# identity.env
IDENTITY_ISSUER=https://id.example.com
IDENTITY_MASTER_KEY=<openssl rand -hex 32>
IDENTITY_TRUSTED_PROXIES=<the network the proxy calls from>
IDENTITY_BOOTSTRAP_EMAIL=you@example.com
```

The log of the first start has a link that sets the password of the first administrator. It works once, for seven days.

**Keep a copy of the master key away from the machine.** Without it neither the data nor a backup can be used.

## Three machines

Every instance has a volume of its own, its own id, and the same list of all three. The list has one line for each: the
id, the address of its Raft port and the address of its store port.

```sh
docker run -d --name identity --read-only --restart unless-stopped --network host \
  -v identity:/data --env-file identity.env --stop-timeout 30 \
  -e IDENTITY_NODE_ID=1 \
  -e IDENTITY_NODES="1 10.0.0.1:8100 10.0.0.1:8200;2 10.0.0.2:8100 10.0.0.2:8200;3 10.0.0.3:8100 10.0.0.3:8200" \
  identity
```

Add two different secrets to `identity.env`, the same on every machine: `IDENTITY_SECRET_RAFT` and
`IDENTITY_SECRET_STORE`, each from `openssl rand -hex 24`. The machines must reach each other on ports 8100 and 8200, and
nobody else should.

Start the three close together. Node 1 waits for the others before it forms the cluster. Each one answers 200 on `/readyz`
once it can serve.

## Kubernetes

[`deploy/kubernetes/identity.yaml`](../deploy/kubernetes/identity.yaml) is a StatefulSet of three with a volume for each
pod. Replace the secrets and the issuer first. CI runs this file on every change.

The pages people sign in on need JavaScript in the browser.

## The management console

Use the image with `-console` at the end of its tag, or build it with `docker build --target console -t identity .`, and
set `IDENTITY_CONSOLE=true` on every instance. It opens at `/console/`, and an administrator signs in there like in any
other app. At the first login they add a passkey or an authenticator app, which managing needs unless
`IDENTITY_ADMIN_SECOND_FACTOR=false`. Everything it does is also in the API, so the plain image lacks nothing but the pages.

## The proxy

Identity speaks plain HTTP. The proxy in front of it has the certificate, and must:

- add `X-Forwarded-For`, and call from a network named in `IDENTITY_TRUSTED_PROXIES`. Without that, all users share the
  request limit of one address;
- send requests only to instances whose `/readyz` answers 200;
- keep `/metrics` to the private network.

With [Caddy](https://caddyserver.com), for three machines:

```
id.example.com {
    respond /metrics 404
    reverse_proxy 10.0.0.1:8080 10.0.0.2:8080 10.0.0.3:8080 {
        health_uri /readyz
        health_interval 2s
    }
}
```

## Updating

Update one instance at a time, and wait until `/readyz` answers 200 before the next. A stopping leader hands over first, so
the cluster keeps working. Until the next one leads, requests that write can fail, and work when they are sent again. That
took under half a second in our tests, with three instances on one machine. An event of that moment is written once
the next one leads. Give each 30 seconds to stop. Kubernetes does all of this for you.

The first instance of a new release migrates the store for all of them, and the ones still on the previous release keep
working until they stop. If one restarts on the previous release, it stays not ready and harms nothing: start it on the new
one. There is no way back to an older release after that but a backup from before, so take one first.

## Signing keys

They rotate on their own every 90 days, and apps notice nothing: a new key is published ten minutes before it signs, and the
old one stays for an hour after. To rotate now, call `POST /api/v1/keys/rotate`.

## The secret of an app

Replace it in the console, or with `POST /api/v1/clients/{client_id}/secret`. With `keep_old_for` the old one goes on working
for up to seven days, so a service that runs in several copies fails no request while they get the new one. End it early with
`DELETE /api/v1/clients/{client_id}/old-secret`. Leave `keep_old_for` out when the secret may have leaked: the old one then
stops at once.

## Telling apps about a logout

An app that keeps its own session does not notice when somebody signs out here. Give its client a back-channel logout
address, in the console or as `backchannel_logout_uri`, and Identity posts a signed `logout_token` there, as [OpenID Connect
Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html) says. Most libraries can read it.

- The app hears of every session it had a login in: when the person signs out, sets a new password or is disabled, and
  when an administrator or the person ends the session. The token names it as `sid`, like the ID token did.
- It hears nothing of a session that expired, so a day of rest here signs nobody out of an app they are using.
- An app that is down is called again for an hour. It can be called twice for the same logout, and has to answer 2xx in ten
  seconds. A 400 means that it refused the token, and it is not called again.
- The address is `https`. A server in your own network needs that network in
  [`IDENTITY_OUTBOUND_NETWORKS`](configuration.md), and may use `http`.

`/metrics` has `identity_calls_waiting` and `identity_calls_oldest_seconds`, to notice an app that does not answer, and
`identity_calls_total` by outcome. Only the instance that leads makes the calls, so look at the highest value.

## Moving to another address

Choose the host of `IDENTITY_ISSUER` to last. After a change every app needs the new address, and every passkey stops
working, because a passkey belongs to the host it was made for. Those users sign in with their password and add a new one.

## When an instance fails

- **One of three stops.** Nothing to do. It catches up when it returns.
- **One loses its volume.** Start it with an empty one. It copies everything from the others.
- **Two of three stop.** The last one refuses writes and is not ready, so nobody can sign in. It recovers when one of the
  others returns.
- **Two of three lose their volumes, or all do.** See [Backups and recovery](backup.md).

## Changing the number of instances

Take a backup, stop every instance, and [restore](backup.md#restoring-every-instance-from-a-backup) it with the new
`IDENTITY_NODES` on all of them. That is a few seconds of downtime, and the same steps as a recovery. It works from one
instance to three as well.
