# Attributes

What you keep about people besides their name, address and groups, such as a department or an employee number. Define an
attribute once, give people a value, and choose which apps see it.

## Define one

In the console under **Attributes**, or with the API:

```sh
curl https://id.example.com/api/v1/attributes \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{ "name": "department", "description": "See your department" }'
```

- **The name** is the claim that carries it. It never changes. The ones that `OpenID Connect` and Identity use are taken, and
  `roles`, `permissions` and `entitlements` are kept free. Others of the standard, such as `preferred_username`, `locale` or
  `picture`, can be used.
- **The description** is what people read when an app asks for it.
- **`with_profile`** decides who sees it, and never changes. With `true`, every app that has the scope `profile` gets it from then
  on, without asking anyone again. With `false`, the attribute has a scope with its own name, and only the apps you register for
  that scope can ask.

There can be 50 of them. A value is a text of 1 to 1024 bytes.

## Give people a value

On the page of a user in the console, or with `attributes` when you create or change a user. `null` removes a value, and an
attribute you do not name keeps its own:

```json
{ "attributes": { "department": "Research", "employee_id": null } }
```

People see their own values on their account page and cannot change them. The audit log has the name of what changed, and never
the value.

## What an app gets

A claim with the name of the attribute, in the ID token and from UserInfo. Whoever has no value has no claim. A change is there at the
next refresh.

- Access tokens for your own APIs do not carry attributes. An API that needs one can ask for the user.
- Discovery does not list them, because everyone can read it.

Deleting an attribute deletes its values and takes its scope from every app. Logins go on without it.
