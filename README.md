# hive-console

The Hive management page: a login-protected web UI for one NanoClaw instance, a thin layer over the instance's `ncl` socket. No runtime
dependencies (Node's standard library only), so there is little to review and nothing to pin but this repo. Design: `hive-infra/docs/management-page.md`.

## Security model (what the tests pin down)

* **Not public by default**: binds to loopback; a non-loopback bind needs `allowPublicBind: true`. Only the `Host` names in `allowedHosts`
  are answered (DNS rebinding), and every state change needs an `Origin` equal to the `Host`, a JSON body and the CSRF token.
* **Login**: scrypt password hash plus TOTP (RFC 6238; a code is accepted once, never for an older step). Both are always checked and the
  failure never says which. After five failures each further failure doubles a wait (30 s to 1 h); a success clears it.
* **Sessions**: server side, random ids kept hashed, idle 15 min and absolute 8 h, `HttpOnly`, `SameSite=Strict`, `__Host-` and `Secure`
  unless `insecureCookies` (local testing only). A restart logs everyone out.
* **NanoClaw access**: only through `src/ncl.mjs`'s allowlist (command, exact arguments, value checks). Version 1 is read-only. The `ncl`
  socket has host authority, so nothing from the browser is forwarded as it is.
* **Output**: the API returns whitelisted fields only (a shim's `env`, tokens and anything unknown never leave the server); the UI builds
  the page with `textContent` (a test fails on `innerHTML` and friends); strict CSP, no inline script, no external resources.
* **Audit**: `audit.log`, append only, each line carrying the hash of the one before; `cli.mjs audit-verify` checks the chain. No secrets, no
  message text.
* **Credentials**: one JSON file, mode 0600 (refused otherwise), written by `cli.mjs init-login` with the password on stdin.

## Run

```
printf '%s' "$PASSWORD" | node src/cli.mjs init-login /state/credentials.json operator    # prints the TOTP secret once
HIVE_CONSOLE_CONFIG=/state/config.json node src/main.mjs
```

Config (`config.json`): `socketPath` (the instance's `data/ncl.sock`), `credentialsFile`, `auditFile` (all absolute), `allowedHosts`
(for example `["localhost:8480"]`), optional `bind` (127.0.0.1), `port` (8480), `instanceName`, `insecureCookies`.

## Tests

`npm test` (Node 24). The server tests run the whole stack against a fake `ncl` socket.

## Edit mode

The page opens **read-only**. The "Edit mode" button asks for a fresh authenticator code (a newer one than the code that logged you in, so a code that was seen or logged cannot be reused), then allows changes for `editMinutes` (default 10, at most 30) or until you leave edit mode or log out. The server enforces this for every request that changes anything; the button only shows the state. Entering, leaving and refused attempts are in the audit log.
