# Devices without a browser

A television, a command line on a server, a printer: an app that cannot show a login page can still sign people in. It shows
a short code, the person types the code on their phone or computer, and the app gets its tokens
([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)).

## Set it up

Register a client with the grant `urn:ietf:params:oauth:grant-type:device_code`, which the console calls "Sign people in on a
device with no browser". Add `refresh_token` to keep them signed in. An app that people install is `public`, because it cannot
keep a secret. It needs no redirect address.

## What the app does

1. It asks for its codes:

   ```sh
   curl https://id.example.com/oauth/device -d client_id="$CLIENT_ID" -d scope="openid email"
   ```

   ```json
   {
     "device_code": "...",
     "user_code": "WDJB-MJHT",
     "verification_uri": "https://id.example.com/device",
     "verification_uri_complete": "https://id.example.com/device?user_code=WDJB-MJHT",
     "expires_in": 600,
     "interval": 5
   }
   ```

2. It shows `verification_uri` and `user_code`. `verification_uri_complete` is for a QR code. Show the code next to it, since
   people compare the two.
3. Every `interval` seconds, it asks for its tokens:

   ```sh
   curl https://id.example.com/oauth/token -d client_id="$CLIENT_ID" -d device_code="$DEVICE_CODE" \
     -d grant_type=urn:ietf:params:oauth:grant-type:device_code
   ```

| Error                   | What it means                                             |
| ----------------------- | --------------------------------------------------------- |
| `authorization_pending` | Nobody has decided yet. Go on asking                      |
| `slow_down`             | Wait five seconds more between two questions, from now on |
| `access_denied`         | The person refused. Stop                                  |
| `expired_token`         | The codes are too old. Ask for new ones                   |

A request can name a `resource`, for the tokens of [an API of yours](apis.md).

## What the person does

They open the page, sign in as always, type the code, and see which app asks, for what, and from which address. The page asks
every time, for trusted clients too. The groups of the client and its second factor count here as in any other login.

The device then has a session of its own, which the account page lists with the name of the app. Signing out in the browser
leaves it alone. Ending that session, taking back what the app was allowed, or a new password signs the device out.
