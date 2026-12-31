# OpenID conformance

This runs the OpenID Foundation's [conformance suite](https://gitlab.com/openid/conformance-suite)
against Identity: the plans for the Config OP and the Basic OP profiles. CI does it for every change to the
server, and keeps the logs of each run as an artifact.

## Result

Every test passes, warns for a reason listed below, or is skipped because Identity does not have the
feature. Four more end in `REVIEW`: the suite wants a person to look at a page, and stores that page in its log.

**Identity cannot be officially certified as it stands.** The Basic OP plan signs in without PKCE, and
Identity requires PKCE from every client, as the OAuth 2.1 draft and RFC 9700 advise. So `pkce.patch` makes
the suite send PKCE with every request, and changes nothing else. Certification needs the suite unmodified.

`expected-warnings.json` and `expected-skips.json` hold each accepted result with its reason. A run fails
when a result is not in them, and also when one of them no longer happens.

The suite signs in with HtmlUnit, a browser that cannot parse the script of the pages. So nginx serves
`login.ts` in its place, which reads the same data and posts the same fields. What a person sees is not tested here.

## Run it

It needs the pages built (`npm ci && npm run build` in `ui`), Docker, cargo, Node 26, jq, openssl, Java 21,
Maven and Python 3.

```sh
git clone https://gitlab.com/openid/conformance-suite.git suite
git -C suite checkout "$(cat conformance/suite-commit)"
git -C suite apply "$PWD/conformance/pkce.patch"
(cd suite && mvn --batch-mode -DskipTests package)
pip install -r suite/scripts/requirements.txt

conformance/run.sh suite conformance-results
```

The run takes about a minute after the builds. It uses the ports 8080, 8081, 8443, 8444, 9443 and 27017.

The commit is newer than release 5.3.6 of the suite, whose browser turns the address of a page that forwards
into lower case. That breaks every login that returns to an app.
