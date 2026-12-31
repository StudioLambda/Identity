Manage the users, groups, clients, APIs, keys and brand of an Identity deployment, and let people
manage their own account.

**Authentication.** Every route but the contract itself and reading the brand or the instance takes an access token in
`Authorization: Bearer`, issued by this deployment for itself. A cookie is never read.
The scope `identity:manage` is granted to members of the group `admins` and to clients
that act for themselves with `client_credentials`. When anyone else asks for it, the
login goes on without it, and the `scope` of the token answer says what was granted. The scope `identity:account` is
granted to any user, and reaches only that user.

**Second factor.** Unless the deployment turned it off, an administrator manages only in a
login with a second factor: a passkey, or a password and a code. Without one the routes of
`identity:manage` answer 403 with the type `urn:identity:problem:second-factor-required`.
An administrator who has no second factor adds the first one under `/account`, which counts
for that login at once. Clients that act for themselves are not asked for one.

**Names.** Paths use plural nouns. Fields are `snake_case`. Ids are UUIDs, except those
of clients, which may be chosen. Times are RFC 3339 in UTC, such as
`2026-12-30T10:00:00Z`.

**Lists.** A list answers with `data` and `next`. To read the next page, send the value
of `next` as `after`. When `next` is `null`, the list has ended.

**Changes.** `PATCH` changes the fields that are in the body and leaves the others as
they are. A field that this contract does not name is refused.

**Errors.** Every error is `application/problem+json` (RFC 9457). Its `type` says what
went wrong and never changes for the same cause. When fields of the body are at fault,
`errors` names each one.

**Secrets.** A secret is in the response that creates it, once, and in no other.
