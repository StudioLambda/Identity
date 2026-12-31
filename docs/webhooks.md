# Webhooks

A webhook tells a server of yours what happens in Identity, right when it does: a chat hears of locked accounts, a CRM of new
users, a log system of everything. An administrator adds one in the console under Webhooks, or with `POST /api/v1/webhooks`,
and says which kinds of events it hears of. The kinds are those of the audit log.

The calls follow [Standard Webhooks](https://www.standardwebhooks.com), which has libraries for most languages.

## A call

```http
POST /hooks/identity
content-type: application/json
webhook-id: 019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c42
webhook-timestamp: 1798624800
webhook-signature: v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=

{
  "type": "user_created",
  "timestamp": "2026-12-30T10:00:00Z",
  "data": {
    "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c42",
    "kind": "user_created",
    "actor": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3d",
    "subject": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c40",
    "address": "203.0.113.7",
    "details": {},
    "created_at": "2026-12-30T10:00:00Z"
  }
}
```

`data` is the event as `GET /api/v1/events` has it, without the names. It has ids and no email addresses, so what a receiver
keeps names nobody. It reads the rest from the API with the id, such as `GET /api/v1/users/{user_id}`.

A receiver answers 2xx within ten seconds, so it puts long work aside and answers first.

## Checking that it is from Identity

Anyone can post to the address, so check the signature before you believe a call. A library does it, or a few lines:

```ts
import { createHmac, timingSafeEqual } from 'node:crypto'

/** Tells whether a call is from Identity, and not an old one that somebody sends again. */
export function isFromIdentity(secret: string, headers: Headers, body: string) {
  const id = headers.get('webhook-id')
  const timestamp = headers.get('webhook-timestamp')
  const key = Buffer.from(secret.replace('whsec_', ''), 'base64')
  const expected = createHmac('sha256', key).update(`${id}.${timestamp}.${body}`).digest()
  const isRecent = Math.abs(Date.now() / 1000 - Number(timestamp)) < 300
  const signatures = headers.get('webhook-signature')?.split(' ') ?? []

  return (
    isRecent &&
    signatures.some((signature) => {
      const given = Buffer.from(signature.replace('v1,', ''), 'base64')

      return given.length === expected.length && timingSafeEqual(given, expected)
    })
  )
}
```

`body` is the text as it came. JSON that was read and written again has another signature.

The secret is shown once, when the webhook is added. When you replace it, calls carry two signatures for a day, one for each
secret, so nothing is lost while the receiver gets the new one.

## What to expect

- **A call can come twice.** Remember the `webhook-id` of the ones you handled. It is the id of the event.
- **They can come in another order** than they happened. `timestamp` says when that was.
- **A failure is tried again for a day**, after ten seconds at first and then every 15 minutes at most. An answer with
  `Retry-After` is respected. After a day the call is dropped, and `GET /api/v1/events` still has the event.
- **410 turns the webhook off.** The event `webhook_disabled` says so. A redirect is a failure: Identity follows none.
- **Turning it off or deleting it** drops the calls that wait.
- **An event that Identity makes for your receiver's own calls comes back to it.** A receiver of `tokens_granted` that gets a
  token each time never stops. Have it ask for the kinds it needs.

The address is `https`. A server in your own network needs that network in
[`IDENTITY_OUTBOUND_NETWORKS`](configuration.md), and may use `http` there.

The page of a webhook in the console shows how its last call went, and has a test: one call at once, of the type `test`.
`/metrics` counts the calls, as described for [logouts](deployment.md#telling-apps-about-a-logout).
