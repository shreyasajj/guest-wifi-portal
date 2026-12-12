# Passkeys and Verified Elevated Access: design

Status: design for implementation. The requirements are in the workspace file
`passkey-verified-access-spec.md` (revision 2). This document fixes the architecture, the data
model, the protocol and the contracts between modules and between the two repositories.

## 1. Summary

The portal becomes a WebAuthn relying party and a small authorization server for websites behind
Traefik. A site that asks for `verified_elevated` gets, in addition to the existing device and
access-level check, a check for an application session that was created by a passkey ceremony on the
portal's own hostname. Nothing about `standard` and `elevated` changes.

Three rules shape everything else:

1. **A passkey is a second factor on top of the device, never a replacement for it.** Every verified
   request still needs: client in the guest networks, IP -> MAC -> registered, unblocked, unrevoked
   device -> person with `elevated`. The session and the passkey must belong to that same person.
2. **Every credential is approved by an administrator in the admin UI.** No API token, Home Assistant
   action, auto-approve window or existing passkey can approve a credential.
3. **Everything security-relevant is in the database and re-read on every check.** Signed cookies and
   process memory never decide access by themselves.

## 2. Hosts and trust boundaries

| Host | Served by | What it serves |
|---|---|---|
| guest host (`PUBLIC_GUEST_URL`, e.g. `wifi.home.example`) | portal | existing guest pages, plus `/passkeys*` and `/auth/passkey*`. This is the WebAuthn origin and RP ID. |
| admin host (`PUBLIC_ADMIN_URL`) | portal | existing admin pages plus passkeys, sessions, protected applications |
| each protected application host (e.g. `guest.home.example`) | Traefik: `/_guest_auth/*` -> portal, everything else -> ForwardAuth -> the application | the application, unmodified |
| portal internal address | portal | `/auth/verify`, called only by Traefik |

Trust:

- The portal trusts a peer in `TRUSTED_PROXIES` to report the client address (rightmost untrusted hop
  of `X-Forwarded-For`, existing `resolve_client_ip`) and, on `/auth/verify`, `X-Forwarded-Host`,
  `X-Forwarded-Uri`, `X-Forwarded-Method`, and the forwarded `Cookie`, `Accept`, `Sec-Fetch-Mode`,
  `Sec-Fetch-Dest`. From any other peer `/auth/verify` and `/_guest_auth/*` answer 403/404.
- `Sec-Fetch-*` and `Accept` only choose between a redirect and a 401. They never grant anything.
- The application id comes only from the middleware address (`app=`), never from the client.
- The client address identifies a device only through OPNsense ARP/NDP, as today. MAC spoofing on the
  guest network is an accepted limit of the existing system; the passkey is what makes it insufficient
  for verified applications.
- The application backend is semi-trusted: it receives the application session cookie (Traefik cannot
  strip one cookie without a plugin). A stolen cookie is only usable from a device registered to the
  same person on the guest network, for that application, until expiry or revocation.

## 3. Data model (new tables, all additive)

Names are SQLModel classes in `app/models.py`; `create_all` creates them. No existing table changes.
Timestamps are timezone-aware UTC. All ids and tokens come from `secrets`.

### `PasskeyIdentity` (table `passkey_identity`)
One row per person, created lazily.

| column | meaning |
|---|---|
| `person_uid` PK, FK person | |
| `generation` int, default 0 | bumped by Reset. Credentials, challenges, transactions, sessions and step-ups carry the generation they were created under and are dead when it differs. |
| `established` bool | true once any credential of the current generation has been approved. Cleared only by Reset. While true and no approved credential exists, the guest cannot enroll (recovery needs the admin). |
| `reset_count` int | number of resets; >0 makes the next first credential `replacement`. |
| `updated_at` | |

### `PasskeyCredential` (table `passkey_credential`)

| column | meaning |
|---|---|
| `id` str PK (uuid hex) | the handle used in admin URLs, events and audit. Not the WebAuthn id. |
| `person_uid` FK, index | owner |
| `credential_id` str unique | WebAuthn credential id, base64url |
| `public_key` str | COSE key, base64url |
| `sign_count` int | |
| `name` str | label: guest-supplied (max 60 chars) or derived from the user agent hint |
| `kind` str | `first`, `additional`, `replacement` |
| `status` str, index | `pending`, `approved`, `denied`, `expired`, `cancelled`, `revoked` |
| `generation` int | identity generation at registration |
| `confirm_code` str | 6 digits, shown to the guest and to the admin so the admin can match the request to the person in front of them (or on the phone). Not a secret and grants nothing. |
| `aaguid`, `transports_json`, `device_type` (`single_device`/`multi_device`), `backed_up` bool | authenticator metadata as reported; shown as "reported by the authenticator" |
| `created_at`, `expires_at` (pending deadline), `decided_at`, `decided_by` (admin username), `last_used_at`, `revoked_at`, `revoke_reason` | |
| `request_ip`, `request_mac`, `user_agent` | where the registration came from |

Allowed transitions, each one a single conditional `UPDATE ... WHERE id = :id AND status = :from`
(row count decides who won): `pending -> approved | denied | expired | cancelled`,
`approved -> revoked`, `pending -> revoked` (reset). Nothing leaves `denied`, `expired`, `cancelled`
or `revoked`. Approval additionally requires `generation = identity.generation` in the same
transaction, so an approval racing a reset loses.

### `WebAuthnChallenge` (table `webauthn_challenge`)

| column | meaning |
|---|---|
| `id` str PK | random, sent to the browser with the options |
| `purpose` | `register`, `login` (application sign-in), `stepup` (manage page) |
| `person_uid`, `generation` | who it was issued to |
| `challenge` | base64url, 32 random bytes |
| `binding` | sha256 hex of the browser's guest-session nonce (see 5.1) |
| `transaction_id` nullable | the `AuthTransaction` for `login` |
| `created_at`, `expires_at`, `consumed_at` | consumed with `UPDATE ... WHERE id = :id AND consumed_at IS NULL AND expires_at > now`; verification happens only after winning that update, so a challenge is usable once even if verification then fails |

### `ProtectedApp` (table `protected_app`)

| column | meaning |
|---|---|
| `app_id` str PK | slug `[a-z0-9][a-z0-9-]{0,62}`, used in `app=` |
| `name`, `description`, `icon` (optional emoji or short text) | presentation |
| `hostname` str unique | lower-case public host, no scheme or port |
| `policy` | `standard`, `elevated`, `verified_elevated` |
| `enabled` bool | |
| `audience` | `all` (everyone meeting the policy) or `selected` (only people with an `AppGrant`) |
| `return_prefixes_json` | allowed return path prefixes, default `["/"]` |
| `session_absolute_seconds`, `session_idle_seconds` | defaults from settings |
| `reauth_seconds` | 0 = off; otherwise a session whose passkey ceremony is older than this must sign in again |
| `allowed_networks` | comma list of CIDRs; empty = `FORWARD_AUTH_UNTRUSTED_NETWORKS` |
| `generation` int | bumped to revoke every session of the application at once |
| `created_at`, `updated_at` | |

The origin is always `https://<hostname>` and the callback namespace is always `/_guest_auth/`; both are
shown in the admin UI but are not free-form, so they cannot be misconfigured into an open redirect.

### `AppGrant` (table `app_grant`)
`id`, `app_id` FK, `person_uid` FK, `granted_at`, `granted_by`; unique `(app_id, person_uid)`.

### `AuthTransaction` (table `auth_transaction`)
One per sign-in attempt for an application.

| column | meaning |
|---|---|
| `id` str PK | random 32 bytes urlsafe; travels in URLs |
| `app_id` | audience |
| `binding` | sha256 hex of the state cookie value set on the application host by `/_guest_auth/start` |
| `return_to` | validated relative path |
| `person_uid`, `credential_pk`, `generation`, `mac` | filled in when the passkey ceremony succeeds |
| `code_hash`, `code_expires_at`, `code_consumed_at` | the authorization code is 32 random bytes; only its sha256 is stored |
| `created_at`, `expires_at`, `authenticated_at` | |
| `status` | `started`, `authenticated`, `completed`, `cancelled` |

### `AppSession` (table `app_session`)

| column | meaning |
|---|---|
| `id` str PK (uuid hex) | handle for the admin UI |
| `token_hash` str unique | sha256 hex of the cookie value (32 random bytes urlsafe). The token itself is never stored or logged. |
| `app_id`, `app_generation` | audience and the application generation at creation |
| `person_uid`, `generation` | owner and identity generation at creation |
| `credential_pk` FK | the credential that signed in |
| `created_at`, `authenticated_at`, `last_seen_at`, `expires_at` (absolute) | |
| `revoked_at`, `revoke_reason` | |
| `created_ip`, `created_mac`, `user_agent` | for the admin's session list |

## 4. Settings (env, `app/config.py`)

| setting | default | meaning |
|---|---|---|
| `WEBAUTHN_RP_ID` | host of `PUBLIC_GUEST_URL` | relying party id |
| `WEBAUTHN_RP_NAME` | `SITE_NAME` | |
| `WEBAUTHN_ORIGINS` | origin of `PUBLIC_GUEST_URL` | comma list of exact allowed origins; each must be `https://` |
| `PASSKEY_CHALLENGE_SECONDS` | 120 | |
| `PASSKEY_PENDING_TTL_SECONDS` | 259200 (3 days) | pending credential deadline |
| `PASSKEY_MAX_PER_PERSON` | 5 | approved + pending |
| `PASSKEY_MAX_PENDING` | 1 | pending per person |
| `PASSKEY_ENROLL_MAX_PER_HOUR` | 5 | registration attempts per person and per MAC |
| `PASSKEY_AUTH_MAX_FAILURES` / `PASSKEY_AUTH_WINDOW_SECONDS` | 10 / 600 | failed ceremonies per MAC before a cool-off |
| `PASSKEY_STEPUP_SECONDS` | 300 | how long a manage-page step-up lasts |
| `AUTH_TRANSACTION_SECONDS` | 600 | |
| `AUTH_CODE_SECONDS` | 60 | |
| `APP_SESSION_ABSOLUTE_SECONDS` | 28800 | default for new applications |
| `APP_SESSION_IDLE_SECONDS` | 1800 | default for new applications |
| `ADMIN_SENSITIVE_REAUTH_SECONDS` | 900 | Reset Passkeys needs an admin login at most this old; 0 = off |
| `PASSKEY_EXPIRY_CHECK_SECONDS` | 60 | worker interval |

`Settings.passkeys_enabled` is true when the RP id and at least one https origin resolve. When false,
passkey pages show "not available", no enrollment prompt is shown, and `verified_elevated` checks
answer 503 (fail closed).

## 5. Protocol

### 5.1 Browser binding on the guest host
The existing signed `gw_session` cookie gets a random `pk_nonce` the first time a passkey page is
opened. Challenges store `sha256(pk_nonce)`; a ceremony response is accepted only from the browser
whose cookie produced the options. The cookie is not an authority for anything else.

### 5.2 Who is asking (every guest-host passkey route)
`subject(request)`: client IP -> MAC (existing `_lookup_mac`) -> `Device` (not revoked, not blocked) ->
`Person` (exists, not blocked, `access_level == elevated`). Anything else is "not eligible": standard
guests get the ordinary portal with no passkey UI and a 403 on passkey endpoints. This is the same
identification `/auth/verify` uses.

### 5.3 Registration
1. `POST /passkeys/register/options` (CSRF). Checks: eligible subject; rate limit; credential and pending
   limits; then one of
   - identity not established and no approved credential -> kind `first` (`replacement` if
     `reset_count > 0`);
   - approved credential exists -> requires a valid step-up (5.5) for this person -> kind `additional`;
   - established but no approved credential -> 403 "contact the administrator".
   Creates a `register` challenge. Options: `rp`, `user.id` = 32 random bytes stored per identity
   generation (never the contact UID), `residentKey: preferred`, `userVerification: required`,
   `attestation: none`, `excludeCredentials` = the person's pending and approved credentials.
2. Browser: `navigator.credentials.create()`.
3. `POST /passkeys/register/verify` (CSRF) with challenge id, response JSON and an optional name. Consume
   the challenge (binding, person, generation, purpose must match), verify with the library
   (`expected_rp_id`, `expected_origin` list, `require_user_verification=True`), recheck the kind's
   preconditions, insert the credential as `pending` with a confirm code, audit `passkey_requested`,
   publish event `passkey_requested`. A duplicate `credential_id` is rejected.
4. The guest sees "Waiting for the administrator" with the confirm code; the page polls
   `GET /passkeys/status` (JSON: state only, for this subject).

### 5.4 Application sign-in
```
browser                    Traefik                  portal
GET app/x  ───────────────▶ forwardAuth ──────────▶ /auth/verify?required_access=verified_elevated&app=A
                                                    no valid session, navigation
           ◀─────────────────────────────────────── 302 https://app/_guest_auth/start?rt=/x
GET app/_guest_auth/start?rt=/x ─(router to portal)▶ create AuthTransaction(app=A, binding=sha256(state))
           ◀─────────────────────────────────────── 302 https://guest-host/auth/passkey?tx=T
                                                    Set-Cookie: __Host-gwa_state=<state>
GET guest-host/auth/passkey?tx=T ─────────────────▶ subject + state page (enroll / pending / continue)
POST guest-host/auth/passkey/options ─────────────▶ login challenge bound to T, person, pk_nonce
navigator.credentials.get()
POST guest-host/auth/passkey/verify ──────────────▶ verify, recheck, mint code -> {"redirect": "https://app/_guest_auth/callback?tx=T&code=C"}
GET app/_guest_auth/callback?tx=T&code=C ─────────▶ state cookie, code, full recheck, create AppSession
           ◀─────────────────────────────────────── 303 /x ; Set-Cookie: __Host-gwa_session=<token>; clear state
GET app/x  ───────────────▶ forwardAuth ──────────▶ 200
```

`/auth/verify` for `verified_elevated` (in order; any exception -> 503):
1. Trusted proxy and `X-Forwarded-For` (existing). Query is exactly `required_access` and `app`.
2. App exists, enabled, `policy == verified_elevated`, and `X-Forwarded-Host` (port stripped,
   lower-cased) equals `app.hostname`; otherwise 403 and an error log (misconfigured middleware).
   `app=` with `standard`/`elevated` is allowed and only adds the app's enabled/audience/network checks.
3. Passkeys enabled, else 503.
4. Client address in the app's networks (or the global untrusted networks); otherwise 403. There is no
   outside-untrusted-networks pass for this policy. With no networks configured anywhere, the device
   requirement alone applies.
5. Device and person exactly as `decide()` with `elevated`; unknown device -> 403 with the portal link
   (existing behaviour), insufficient/blocked/revoked -> 403.
6. Audience: `audience == selected` needs an `AppGrant`, else 403.
7. Session: cookie `__Host-gwa_session` from the forwarded `Cookie` header. Valid when the row for
   `sha256(token)` exists and: `app_id` matches, `app_generation == app.generation`, `person_uid` is the
   device's person, `generation == identity.generation`, not revoked, `now < expires_at`,
   `now - last_seen_at < idle`, the credential is still `approved`, and (`reauth_seconds == 0` or
   `now - authenticated_at < reauth_seconds`). Valid -> 200, with no level and no name in the
   answer (changed after this design: see `/auth/lookup`); `last_seen_at` is written at most once a minute.
8. Otherwise: a navigation (`X-Forwarded-Method` GET and (`Sec-Fetch-Mode: navigate` or, when no
   `Sec-Fetch-Mode` was forwarded, `Accept` containing `text/html`)) -> 302 to
   `https://<app.hostname>/_guest_auth/start?rt=<X-Forwarded-Uri>`; anything else -> 401 with
   `Cache-Control: no-store`. A state-changing request is never redirected and never replayed.

`/_guest_auth/*` (portal routes reached through the application's host):
- Common: peer must be a trusted proxy; `Host` (or `X-Forwarded-Host`) must be the hostname of an
  enabled `verified_elevated` app, else 404. Responses carry `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`. These routes never read or write `gw_session`.
- `GET start?rt=`: `rt` must be a relative path: starts with `/`, not `//`, no backslash, no control
  characters, at most 2000 chars, not under `/_guest_auth/`, and under one of the app's return prefixes;
  otherwise `/`. Rate limited per client. Creates the transaction and sets
  `__Host-gwa_state` (Secure, HttpOnly, SameSite=Lax, Path=/, max-age = transaction lifetime).
- `GET callback?tx=&code=`: transaction exists, is `authenticated`, belongs to this host's app, not
  expired; `sha256(state cookie) == binding`; consume the code with one conditional update
  (`code_hash` matches, `code_consumed_at IS NULL`, `code_expires_at > now`); then recheck everything
  from steps 3-6 for the caller's device, plus person == transaction person, identity generation ==
  transaction generation, credential still approved. Create the session, set
  `__Host-gwa_session` (Secure, HttpOnly, SameSite=Lax, Path=/, max-age = absolute lifetime), clear the
  state cookie, `303` to `return_to`. Any failure -> 403 page with a "start again" link to `/`; the
  transaction is marked `cancelled`.
- `GET logout` shows a confirmation with a button; `POST logout` revokes the session of the presented
  cookie, clears it and shows "signed out". SameSite=Lax keeps a cross-site POST from carrying the
  cookie.

`/auth/passkey*` (guest host):
- `GET /auth/passkey?tx=`: transaction must exist and be `started` and unexpired. Subject must be
  eligible and pass the app's audience, else the generic denial page. Then by passkey state:
  approved -> "Continue with passkey" (button; the ceremony starts on click);
  pending -> the waiting page (continues to the sign-in when approved);
  none and not established -> the enrollment page, keeping `tx`;
  established without an approved credential -> "contact the administrator".
- `POST /auth/passkey/options` (CSRF): `login` challenge for the transaction; `allowCredentials` = the
  person's approved credentials, `userVerification: required`.
- `POST /auth/passkey/verify` (CSRF): consume challenge; the credential named in the response must be
  `approved`, owned by the subject's person, of the current generation; verify signature, origin, RP id,
  user verification; counter rule (5.6); recheck app enabled/audience and subject; stamp the
  transaction (`authenticated`, person, credential, generation, mac), mint the code, update
  `last_used_at`, audit `passkey_login`, and return the callback URL as JSON. A transaction mints at
  most one code.

### 5.5 Step-up for the manage page
`POST /passkeys/auth/options` and `/passkeys/auth/verify` run the same assertion with purpose `stepup`.
Success stores `pk_stepup = {person_uid, generation, credential_pk, at}` in `gw_session`. It is honoured
only when: the current subject is that person, the generation is current, the credential is still
approved, and it is younger than `PASSKEY_STEPUP_SECONDS`. With it the manage page lists credentials
(name, status, registered, last used) and allows registering an additional passkey. Without it the page
shows only whether passkeys are set up, the pending request's state and confirm code, and recovery
instructions.

A guest may cancel their own pending request when stepped up, or from the browser that created it
(the credential's pk is remembered in `gw_session`).

### 5.6 Signature counter
If the stored and the new counter are both 0, accept (synced passkeys). If the new counter is greater
than the stored one, accept and store it. Otherwise reject the ceremony, write a `needs_review` audit
entry `passkey_counter_regression`, and leave the credential as it is for the admin to judge.

## 6. Lifecycle rules

| event | effect |
|---|---|
| credential approved | `established = true`. No session is created; the guest still has to sign in with it. |
| credential revoked | its sessions are revoked. `established` stays true, so losing the last credential means admin recovery. |
| Reset Passkeys | one transaction: `generation += 1`, `established = false`, `reset_count += 1`, new `user.id`; every pending or approved credential -> `revoked`; unconsumed challenges consumed; open transactions cancelled; sessions revoked. Grants, devices, access level and the contact are untouched. |
| person demoted to standard | sessions revoked, pending credentials cancelled, open transactions cancelled. Approved credentials are kept but unusable until the person is elevated again. |
| person blocked | same as demotion. |
| person removed (existing cleanup when the last device goes, or contact gone) | credentials, identity, grants, sessions, challenges and transactions of that person are deleted, so a recreated person starts with nothing. |
| device revoked/blocked/reassigned | sessions created from that MAC are revoked. Every request is still checked against the device's current owner. |
| application disabled, policy changed, hostname changed, or "revoke all sessions" | `app.generation += 1`. |
| grant removed | the person's sessions for that application are revoked. |
| contact sync | never touches any of these tables. |
| expiry worker | pending credentials past `expires_at` -> `expired` (event `passkey_expired`); expired challenges, transactions and long-dead sessions are deleted after a day. |

Revocation is always also enforced by the per-request checks; the explicit session revocation is there
so that nothing comes back to life when a person is promoted, unblocked or re-granted later.

## 7. Events, audit and API (contract with `ha-guest-wifi-portal`)

New event types on the existing bus and SSE stream:

| type | data |
|---|---|
| `passkey_requested` | `id`, `person_uid`, `person_name`, `credential_name`, `kind`, `confirm_code`, `created_at`, `expires_at`, `device_hint`, `admin_url` |
| `passkey_approved`, `passkey_denied`, `passkey_expired`, `passkey_cancelled`, `passkey_revoked` | `id`, `person_uid`, `person_name`, `credential_name`, `kind`, `status`, `decided_by` |
| `passkeys_reset` | `person_uid`, `person_name`, `revoked` (count), `decided_by` |
| `app_session_started`, `app_session_revoked` | `id`, `app_id`, `person_uid`, `person_name`, `reason` |

`admin_url` is `PUBLIC_ADMIN_URL + /admin/passkeys/<id>` or `""` when `PUBLIC_ADMIN_URL` is unset.

API (bearer token, existing rules), read-only:
- `GET /api/passkeys?status=pending` -> `[{id, person_uid, person_name, credential_name, kind, status, confirm_code, created_at, expires_at, admin_url}]`
- `GET /api/snapshot` gains `"passkeys": {"pending": [ ...same objects... ]}`.

There is deliberately no API endpoint that approves, denies, revokes or resets a passkey.

Audit actions: `passkey_requested`, `passkey_approved`, `passkey_denied`, `passkey_expired`,
`passkey_cancelled`, `passkey_revoked`, `passkey_renamed`, `passkeys_reset`, `passkey_login`,
`passkey_login_failed`, `passkey_stepup`, `passkey_counter_regression`, `app_created`, `app_updated`,
`app_deleted`, `app_grant_added`, `app_grant_removed`, `app_session_started`, `app_session_revoked`.
Audit targets use the credential `id`, never the WebAuthn credential id, public key, token or code.

## 8. Admin UI

- Dashboard: "Passkey requests" above the feed with a badge, each with name, kind, confirm code,
  device hint, age, and Approve / Deny (with confirmation). `GET /admin/passkeys/<id>` is the deep link
  and shows that one request (or its final state).
- People: per person a Passkeys block (credentials with status, registered, approved, last used,
  approved by, reported authenticator data; rename, revoke), Sessions (application, started, last
  seen, expires; revoke one / revoke all), and Reset passkeys (confirmation, recent admin login).
- Protected applications (`/admin/apps`): list, create, edit, delete, grants, sessions, "revoke all
  sessions", and "Traefik configuration" (file-provider YAML and Docker labels, with warnings).

## 9. Traefik

Generated per application (placeholders in `<angle brackets>`):

- router `<app>-guest-auth`: `Host(app) && PathPrefix(/_guest_auth/)`, explicit high priority, service =
  the portal, no auth middleware;
- router `<app>`: `Host(app)` (plus the application's path rule when given), middleware chain
  `[<ip allowlist>, <authelia if used>, <app>-verified-auth]`, service = the application;
- middleware `<app>-verified-auth`: `forwardAuth` with the address above, `trustForwardHeader: false`,
  `authRequestHeaders: [Cookie, Accept, User-Agent, Sec-Fetch-Mode, Sec-Fetch-Dest]`,
  `authResponseHeaders: [X-Guest-Access, X-Guest-Name]` (the portal sends neither; listed so Traefik deletes
  a client-sent copy).

The portal's 302 reaches the browser because Traefik returns the auth server's non-2xx response as it
is. `/_guest_auth/*` must not sit behind Authelia or the verified middleware (it would loop); it may
sit behind the IP allowlist.

## 10. Module layout

| file | responsibility |
|---|---|
| `app/models.py`, `app/config.py`, `app/db.py` | tables, settings |
| `app/passkeys.py` | `PasskeyService`: identities, challenges, registration, assertion, lifecycle (approve, deny, cancel, expire, revoke, reset), step-up validation. The only module that imports the WebAuthn library. |
| `app/protected.py` | `ProtectedAppService`: applications, grants, transactions, codes, sessions, the verified decision, lifecycle hooks, return-path validation |
| `app/traefik.py` | pure functions: application -> YAML / labels / warnings |
| `app/routes/forwardauth.py`, `app/forwardauth.py` | extended parser and the verified branch |
| `app/routes/appauth.py` | `/_guest_auth/*` |
| `app/routes/passkeys.py` | `/passkeys*` and `/auth/passkey*` on the guest host |
| `app/routes/admin.py` (+ `admin_apps.py` if it grows) | admin pages |
| `app/static/passkeys.js` | the only script: base64url helpers, `create()`/`get()`, fetch with CSRF. Served from `'self'`; the CSP does not change. |
| `tests/webauthn_fake.py` | a software authenticator: real P-256 keys, real attestation (`none`) and assertion signatures |

## 11. Out of scope and known limits

- No remote access; no per-action passkey prompt; no per-entity permissions inside an application.
- An open WebSocket or stream is not cut when a session is revoked; only new requests are refused.
- The application backend sees the session cookie.

## 12. Amendments from the threat model (binding; they override the sections above)

The threat model is `docs/security/passkey-threat-model.md`. These changes came out of it.

1. **Confirm code only in the requesting browser.** The confirm code of a pending credential is shown
   only in the browser that created the request (the credential's pk is remembered in `gw_session`
   next to `pk_nonce`). Any other browser of the same person sees "A passkey request from another
   device is waiting. If that was not you, tell the administrator." The code binds a request to a
   screen, not to an identity: the admin UI says so and tells the admin to confirm with the person over
   a channel the admin initiates (in person, or a call to the contact's stored number).
2. **The admin sees where a request came from.** A pending credential shows, from the requesting
   device (`request_mac` -> `Device`): label and type, whether it is the person's tracked phone, when
   it was first registered, and a warning when that was less than 24 hours before the request
   (`PASSKEY_NEW_DEVICE_WARNING_SECONDS`, default 86400). `PasskeyCredential` stores
   `request_device_first_seen` at registration for this.
3. **Approving a first credential cancels its siblings.** Approving a `first` or `replacement`
   credential cancels the person's other pending `first`/`replacement` credentials in the same write
   transaction.
4. **Write transactions.** Every multi-statement security operation (registration finish, approve,
   deny, cancel, revoke, reset, code mint, code redemption + session creation, person purge) runs
   inside `BEGIN IMMEDIATE` (a helper in `app/db.py`, e.g. `immediate(session)`), so its reads and
   writes are isolated from concurrent writers. In addition the decisive statement carries its own
   preconditions: approval is `UPDATE passkey_credential SET status='approved' ... WHERE id=:id AND
   status='pending' AND generation=(SELECT generation FROM passkey_identity WHERE person_uid=...)`,
   and `established` is set only when exactly one row changed. A credential takes its generation from
   the consumed challenge. Code redemption's predicate includes `status='authenticated'`. Reset
   cancels `authenticated` transactions as well as `started` ones.
5. **Guest networks are mandatory.** `passkeys_enabled` also requires a non-empty
   `FORWARD_AUTH_UNTRUSTED_NETWORKS`. An application's `allowed_networks` must lie inside those
   networks (validated on save). Section 5.4 step 4 therefore always has networks to check; there is
   no "device requirement alone" case.
6. **No downgrade through the middleware address.** When `app=` is given, `required_access` must equal
   the application's policy; otherwise 403 and an error log.
7. **Host rules for the new routes.** `/passkeys*` and `/auth/passkey*` answer only when the request's
   `Host` is the guest host (host of `PUBLIC_GUEST_URL`); `/_guest_auth/*` answers only when `Host` is
   the hostname of an enabled `verified_elevated` application, using the `Host` header and never
   `X-Forwarded-Host`; anything else is 404. Existing routes keep their behaviour (no portal-wide Host
   allowlist, so existing deployments are not broken); WebAuthn origin and RP id validation cover the
   ceremonies themselves.
8. **Fetch-metadata denial.** `Sec-Fetch-Site` is added to `authRequestHeaders`. For a
   `verified_elevated` application, when `Sec-Fetch-Site` is present: a non-safe method (anything but
   GET, HEAD, OPTIONS) with a value other than `same-origin` or `none` is 403; a GET that is not a
   navigation with value `cross-site` is 403. This only ever denies.
9. **One identification path.** All passkey and `/_guest_auth` identification uses the
   `NeighborResolver` (ARP and NDP, normalized) and requires the client address to be in the guest
   networks, exactly like `/auth/verify`. A shared helper returns the subject or a reason.
10. **Strong secret key.** `passkeys_enabled` is false when `SECRET_KEY` is the default or shorter than
    32 characters. A startup log line explains every reason passkeys are disabled.
11. **Person removal.** `remove_person_if_orphaned` deletes the person's passkey, challenge,
    transaction, session and grant rows and the identity row in the same transaction, before the
    person row (foreign keys are enforced).

Adopted recommendations:

- `/_guest_auth/start` records the starting device's person on the transaction when it can be
  identified; `/auth/passkey` refuses the ceremony for any other person.
- The callback revokes a still-valid session presented for the same application before issuing the
  new one (rotation).
- `/auth/verify` for a verified application answers 403 "misconfigured" (error log) instead of
  redirecting when `X-Forwarded-Proto` is not `https`.
- `rt` is percent-encoded in redirects; return prefixes match on path-segment boundaries; `Location`
  is always absolute; the generated middleware sets nothing that depends on relative locations.
- `confirm_code` is not part of any event or API response. It appears only on the guest's screen and
  on the admin page.
- A failed `last_seen_at` write after a positive decision is logged and the request stays allowed.
- `passkeys_enabled` is false, with an error log, when `TRUSTED_PROXIES` overlaps the guest networks.

Not adopted (accepted risk, recorded in the threat model): a tombstone for removed identities,
server-side step-up storage, recent admin login for approvals, per-session MAC binding,
per-transaction state cookie names.
