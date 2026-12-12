# Passkeys and Verified Elevated Access: independent security review

Date: 2026-12-11
Branches: portal `feat/passkey-verified-access` (`623a532..49a294a`), Home Assistant integration
`feat/passkey-notifications` (`ed55367..89f1969`).

## 1. Scope and method

What was reviewed:

- **Admin and API work (Task 4)**, reviewed in full for the first time: `app/routes/admin_passkeys.py`,
  `app/routes/admin_apps.py`, the changes to `app/routes/admin.py`, `app/routes/api.py`, `app/views.py`,
  `app/security.py` (`safe_admin_next`), `app/main.py`, `app/traefik.py`, the new and changed templates in
  `app/templates/admin/`, and `app/static/admin_apps.js`.
- **The fix rounds** after the earlier reviews: portal `ac9a4ce`, `575e487`, `a37bded`, `550b230`, `0d840c2`;
  Home Assistant `b480d4f`, `4955306`, `487dc0b`, `ead7869`, `89f1969`.
- **The system as a whole**, read end to end as it stands now: `app/passkeys.py`, `app/protected.py`,
  `app/subject.py`, `app/forwardauth.py`, `app/routes/forwardauth.py`, `app/routes/appauth.py`,
  `app/routes/passkeys.py`, `app/db.py`, `app/devices.py` (lifecycle hooks), `app/services.py`,
  `app/workers.py`, `app/blocksync.py`, `app/config.py` (passkey settings), `app/main.py`, and the Home
  Assistant `coordinator.py`, `const.py`, `config_flow.py`, `sensor.py`, `api.py`.

Measured against the owner's requirements (`passkey-verified-access-spec.md`, sections 5, 7-15, 18-23, 26, 31),
the design (`docs/superpowers/specs/2026-12-11-passkey-verified-access-design.md`, section 12 overriding the
rest) and the threat model (`docs/security/passkey-threat-model.md`).

Method: line-by-line reading of every route and service; tracing every path that can produce a `200` on
the verified branch; checking every state-changing route's dependencies; reading every template for
unescaped guest data; checking the Traefik generator's output against the design; walking every entry
point that blocks, demotes, removes or reassigns (admin routes, API routes, workers, block sync). The full
unit and component suites were run (`1095 passed`). Suspected defects were confirmed with throwaway tests
run from outside the repository; nothing in the repositories was changed except this file.

Decisions the owner made (spec section 31) and the accepted risks in design section 12 ("Not adopted") are
not reported as findings.

## 2. Findings

Severity: Critical (verified access without a passkey, or approval without the admin), High (a security
control can be bypassed under realistic conditions), Medium (a control is weaker than stated, or a
supply-chain gap), Low (narrow, nuisance, or robustness).

No Critical or High findings.

### M1. "Recent sign-in" before Reset is a click-through for OIDC admins (Medium)

Where: `app/routes/admin.py:163-175` (`oidc_login` calls `authorize_redirect` with no `prompt` or `max_age`),
`app/routes/admin.py:203-206`, `app/routes/admin_passkeys.py:167-184`, `app/main.py:106-112`.

Scenario: an admin who signs in with OIDC (Authelia) leaves the admin browser unlocked. Someone else opens a
person's page and presses **Reset passkeys**. The portal correctly refuses and sends them to sign in again,
but the "Sign in with ..." button goes to the identity provider without `prompt=login` or `max_age`, so an
existing Authelia session (or "remember me") signs them straight back in without a password. `login_at` is
then fresh and the reset goes through. For password admins the control works as intended (the password
must be typed again). The server-side check itself is correct: it runs on the POST, and sessions created
before this feature (no `login_at`) count as stale.

Fix: when the sign-in was triggered by the re-authentication requirement (or always), pass
`prompt="login"` and `max_age=ADMIN_SENSITIVE_REAUTH_SECONDS` to `authorize_redirect`, and in the callback
take `login_at` from the ID token's `auth_time` claim (refuse the sensitive action if `auth_time` is missing
or older than the limit). Note in the README which identity providers honour `prompt=login`.

### M2. The Docker image installs the WebAuthn library's dependencies unpinned (Medium)

Where: `requirements.txt:16` (`webauthn==3.0.1`, no hashes, no transitive pins), `Dockerfile:6-7`
(`pip install -r requirements.txt`).

Scenario: the tests run against the hash-locked `requirements-test.txt`, but the image installs
`requirements.txt`, which pins only direct dependencies. `webauthn` pulls in `cbor2`, `cryptography`,
`pyOpenSSL`, `pyasn1` and `pyasn1-modules`, which do the attestation and signature parsing; each image build
can pick up a newer (or compromised) release of any of them that no test ever ran against. The spec lists
"dependency compromise" and "malicious upstream updates" as threats, and `AGENTS.md` requires every
dependency CI installs, indirect ones included, to be pinned. The pattern predates this feature (Authlib's
dependencies were already unpinned), but this feature puts the signature-verification stack behind it.

Fix: compile a runtime lock (`pip-compile --generate-hashes requirements.txt -o requirements.lock` or the
same tool already used for `requirements-test.txt`) and install it in the image with
`pip install --require-hashes -r requirements.lock`; let Dependabot update it.

### L1. Switching an application's audience back to "everyone" revives old sessions (Low)

Where: `app/protected.py:341-345` (the generation is bumped only for disable, policy change and hostname
change), `app/protected.py:413-416`, `app/protected.py:772-786`.

Scenario: application `lock` has audience "everyone"; Bob signs in. The admin switches it to "selected
people" without granting Bob: Bob is refused, correctly, but his session row stays live. Later the admin
switches back to "everyone" within the session lifetime: Bob's old session is accepted again with no
passkey ceremony. Confirmed with a test. Removing a grant revokes sessions explicitly; changing the audience
does not, so the design's rule "nothing comes back to life when re-granted later" has this gap. Impact is
small (Bob would be allowed to sign in again anyway).

Fix: in `update_app`, when `audience` changes to `selected`, revoke the sessions of people without a grant
(or simply include an audience change in `bump`).

### L2. The admin sign-in "next" accepts dot segments (Low)

Where: `app/security.py:85-92`.

Scenario: `safe_admin_next("/admin/../api/status")` and `"/admin/..//x"` are accepted (confirmed). After
sign-in the browser normalises them to `/api/status` or `//x` on the same host. It cannot leave the
portal's origin (no scheme-relative, backslash, control characters or absolute URLs get through, and the
value is always resolved as a path), and every admin and portal `GET` is read-only, so this is a hygiene
gap rather than an open redirect. The same class was fixed for application return paths in `575e487` but
not here.

Fix: reject `.` and `..` segments in both the raw and the percent-decoded value (reuse
`protected._dot_segment` and `unquote`), and require a path that stays under `/admin/`.

### L3. Passkey challenge creation is not rate limited for signed-up guests (Low)

Where: `app/passkeys.py:639-673` (`assertion_options` checks only the failure count), reached from
`app/routes/passkeys.py:192-214` and `:452-470`.

Scenario: an elevated guest with an approved passkey calls `/passkeys/auth/options` (or
`/auth/passkey/options` with an open transaction) in a loop. Each call inserts a `webauthn_challenge` row;
the rows are kept for a day. Nothing is granted, but the database can be grown without bound from the guest
network. Registration options are limited (5 per hour), sign-in starts are limited (30 per 10 minutes);
assertion options are not.

Fix: count options requests per MAC (or per person) in the same window as the failure limiter, or refuse
when a person already has more than a handful of unconsumed, unexpired challenges.

### L4. A return path with non-Latin-1 characters ends the callback in a 500 after the session is saved (Low)

Where: `app/protected.py:150-169` (`validate_return_path` accepts any printable Unicode),
`app/routes/appauth.py:167-168` (the `Location` header is built from it).

Scenario: a link such as `https://lock.example/_guest_auth/start?rt=%E2%82%AC` stores `rt="/€"`. After a
successful passkey ceremony the callback commits the session row and then fails to encode the `Location`
header: the guest gets the generic error page, no cookie, and an orphaned live session row (confirmed with
a test). Browsers percent-encode their own paths, so this only happens with a crafted link; it is a
nuisance, not a bypass.

Fix: in `validate_return_path`, return `/` unless `rt` is ASCII (or percent-encode it with
`quote(rt, safe="/?&=%#;:@+,-._~!$'()*")` before storing).

### L5. Revoking or resetting overwrites who approved the credential (Low, requirement)

Where: `app/passkeys.py:917` (`revoke` sets `decided_by=actor`), `app/passkeys.py:984` (`reset` likewise).

Scenario: after a credential is revoked, the People page's "Decided or revoked by" shows the revoking
admin; the approving administrator (spec section 10 lists "Approving administrator" as a field to display)
survives only in the audit history. Already noted as a concern in the Task 4 report.

Fix: add `revoked_by` and leave `decided_by` as the decision on the pending request.

### L6. Home Assistant does not clear passkey notifications resolved while it was down (Low)

Where: Home Assistant `custom_components/guest_wifi/coordinator.py:67` (`_passkey_notified` is in memory
only) and `:79-83` (the reconciliation clears only what this process remembers).

Scenario: a passkey request is notified, Home Assistant restarts, and the request is approved, denied or
expires before it is back. The phone keeps the notification: the new process never knew the id, so the
first snapshot has nothing to clear. Acceptance line "The notification clears when the request is
resolved" fails in this case. Nothing can be approved from it (it only opens the admin page, which shows the
final state).

Fix: keep `_passkey_notified` in a `homeassistant.helpers.storage.Store`, or after the first snapshot send
`clear_notification` for every remembered id not in the pending list.

## 3. What was checked and found sound

### Admin and API (Task 4)

- **Every new admin route** is behind `require_admin_network` (router level, `admin_passkeys.py:21`,
  `admin_apps.py:18`) and `require_admin`; every POST also has `csrf_protect`. No GET changes state:
  `person_view`, `review_view`, `passkeys.state` and the Traefik generator only read.
- **Approve, deny, revoke, rename, reset** take the credential handle (or person uid) from the URL and pass it
  unchanged to the service. Refusals are shown, never retried (`admin_passkeys.py:33-42`). Each transition
  is one conditional `UPDATE` inside `BEGIN IMMEDIATE`; approval also requires the current generation and an
  unexpired request, and re-reads the person under the write lock. A stale tab, double submit or replayed
  POST cannot restore a revoked, denied, expired or cancelled credential, or approve after a reset (also
  covered by `test_approve_racing_reset_loses_and_changes_nothing`). Approve appears only on the review
  page, next to the confirm code, the requesting device, the new-device warning and the "confirm over a
  channel you start" text.
- **Reset**: recent sign-in checked server-side on the POST, sessions without `login_at` are stale
  (`admin_passkeys.py:167-171`), nothing changes when it is refused. See M1 for OIDC.
- **Sign-in `next`**: only paths starting `/admin/`, at most 300 characters, no control characters or
  backslash, not the sign-in pages; carried through the password form (re-validated on POST) and through
  OIDC (stored in the session before the redirect, re-validated after, read before the session is cleared).
  No off-site redirect is possible. See L2 for dot segments.
- **Templates**: Jinja autoescaping is on; the only `|safe` values are the static background SVGs. Guest
  data (credential names, user agents through `device_hint`, nicknames, contact names, application names,
  descriptions, icons) is escaped in text, attributes and `hx-confirm`; `hx-vals` and `data-copy` values are
  static; flash messages are `html.escape`d. The Traefik output is shown in a `textarea`, escaped.
- **Traefik generator** (`app/traefik.py`): every value is validated (ids, host names, names and URLs against
  strict patterns, CIDRs parsed) and written as a JSON double-quoted scalar; the title comment strips
  non-printable characters (no YAML line break, including NEL/LS/PS, survives). No value can contain a
  backtick, newline, `$` (Compose interpolation), `#` outside a quoted scalar, or close a `Host()` rule. The
  output enforces the design: callback router `Host(app) && PathPrefix(/_guest_auth/)` at priority 10000
  with no auth middleware (only the allowlist); app chain in the order allowlist, Authelia, portal check;
  `trustForwardHeader: false`; `Sec-Fetch-Site` in `authRequestHeaders`; `X-Guest-Access`/`X-Guest-Name`
  in `authResponseHeaders` (Traefik deletes any client-sent copy; the portal sends neither); the address carries the application's own
  policy and id. Standard and elevated applications get the same check as the portal enforces, with the
  documented "outside the guest networks passes" warning.
- **API**: no `/api` route approves, denies, revokes, resets or renames a passkey, or creates or changes an
  application or grant (the Task 4 AST test enforces this). `/api/passkeys` and the snapshot return id,
  person uid and name, credential name, kind, status, times and admin URL: no confirm code, WebAuthn
  credential id, public key, token or code. Events and audit rows carry the same handles only.
- **Deep link** `/admin/passkeys/<id>`: outside the admin networks 404; before sign-in a redirect to the sign-in
  page that reveals nothing; for an unknown id a 404 page saying the request doesn't exist.

### Fix rounds

- `ac9a4ce`: the access-log filter strips the query string for `/_guest_auth/`, `/auth/passkey` and
  `/passkeys` only, and is installed after uvicorn configures logging (factory mode), so it is in effect.
- `575e487`: return paths reject dot segments in raw and decoded form, double encoding, `//`, backslash and
  control characters; prefixes are matched on segment boundaries; lifetime bounds are enforced
  (`protected.py:227-235`).
- `a37bded`: block and demotion flush, then run the disqualify hooks inside the same transaction, and commit
  once; no hook commits (`test_disqualify_hook_never_commits_the_callers_transaction`). A vanished device or
  owner after the decision is a 503, not an allow.
- `550b230`, `0d840c2`: the confirm code of an additional request is shown only in the creating browser; the
  status JSON's `pending` flag concerns the caller's own person only.
- Home Assistant `b480d4f`..`89f1969`: the Wi-Fi approval action handler is unchanged and only reacts to its
  own `ACTION_PREFIX`; passkey notifications carry one URI action whose address must be http(s) with a host;
  `confirm_code` is dropped from any event before it is re-fired; the portal client has no passkey mutator
  and no service resolves a passkey.

### The whole system

**A full sign-in, and every check on the way.**

1. `/auth/verify?required_access=verified_elevated&app=A` (`routes/forwardauth.py:83-105, 186-275`): peer
   is a trusted proxy and `X-Forwarded-For` present; query is exactly `required_access` and `app`; client
   address resolved right-to-left from trusted hops and not itself a proxy; application exists; its policy
   equals the requested one (no downgrade); `X-Forwarded-Host` equals its hostname; enabled;
   `X-Forwarded-Proto` is https; passkeys enabled; fetch metadata; client in the guest networks and the
   application's networks; MAC from ARP/NDP; `decide(..., elevated)` (device known, not blocked directly,
   through its owner or by hand, not revoked, owner exists, elevated); owner in the audience; session check
   (`protected.py:756-786`). Without a valid session: a navigation gets a 302 to
   `https://A/_guest_auth/start?rt=<quoted X-Forwarded-Uri>`, anything else 401. Any exception: 503.
2. `/_guest_auth/start` (`appauth.py:89-122`): trusted peer; `Host` is an enabled verified application;
   passkeys enabled; per-address start limit; subject eligible (same identification); in the application's
   networks and audience; transaction stores the validated return path, the starting person and
   `sha256(state)`; state cookie `__Host-`, Secure, HttpOnly, Lax.
3. `/auth/passkey?tx=` (guest host only): transaction open; application enabled and verified; subject
   eligible; subject's person is the transaction's starting person; networks; audience.
4. `/auth/passkey/options` (CSRF): the same context; failure limit per MAC; login challenge bound to the
   transaction, person, generation and `sha256(pk_nonce)`; `allowCredentials` = approved credentials of the
   current generation; user verification required.
5. `/auth/passkey/verify` (CSRF): the same context; challenge consumed once (atomic `UPDATE`), then
   purpose, person, browser binding, transaction and generation checked; the credential named by the
   response must be approved, of this person and generation, user handle matching; signature, origin
   (exact list), RP id, user verification verified by the library; counter rule; counter update
   conditional on status and generation. Then, under `BEGIN IMMEDIATE`: application still enabled and
   verified, transaction for it, device still registered to this person who is still elevated and in the
   audience, credential still approved and current, transaction stamped (only for the starting person, only
   once), one code minted (hash stored).
6. `/_guest_auth/callback?tx=&code=` (`appauth.py:125-171`, `protected.py:693-753`): trusted peer and
   application host; passkeys enabled; caller's subject eligible and in the networks; under `BEGIN
   IMMEDIATE`: transaction for this application, authenticated, unexpired; state cookie matches; code
   redeemed by one conditional `UPDATE`; transaction person is the caller's person; application enabled and
   verified; device and audience rechecked; identity generation unchanged; credential still approved; a
   presented session for this application rotated; session created with a hashed token. Any failure cancels
   the transaction.
7. `/auth/verify` again: the session check above passes; `last_seen_at` is written at most once a minute.

Attempts to reach a `200` without all three conditions failed: a session token exists only through step 6,
which needs a code that exists only after step 5, which needs a signature from an approved credential of
the same person and a browser holding the challenge's nonce; the callback needs the state cookie of the
browser that started, on a device of the same person. A code phished from another browser is burnt by that
browser's own failed callback. Sessions are bound to the application id and generation, the person and the
identity generation, and are re-checked against the current device owner, access level, block state and
audience on every request. Pending, denied, expired, cancelled and revoked credentials are refused at
`allowCredentials`, at `_assert`, at `authenticate`, at the callback and at every session check.

**Failure handling.** Every passkey and `/_guest_auth` route catches broad exceptions and answers 403 or 503
with generic text; the application branch of `/auth/verify` is wrapped in a catch-all 503. Malformed JSON,
non-dict bodies, missing cookies, oversized tokens (`TOKEN_MAX`), malformed step-up values and unknown enum
values deny. Unhandled admin errors produce the existing error page with a reference; the recorded detail
holds the route template, not the URL or query.

**Secrets.** Tokens, codes and state values are stored as SHA-256 only; challenges are never logged; confirm
codes appear only on the creating browser's page and the admin review page; events, audit rows and API
responses use handles. The authorization code appears in one URL (the callback), which is kept out of the
portal access log; Traefik's own access log may contain it (on the manual checklist, item 27).

**Concurrency.** Approve vs reset, approve vs deny, approve vs block or demotion, code double redemption,
session creation vs reset, grant removal vs callback, and person purge vs an in-flight ceremony are all
serialised by `BEGIN IMMEDIATE` and decided by conditional statements; the loser changes nothing. The
explicit `session.commit()` inside `remove_person_if_orphaned` commits the caller's device deletion together
with the purge, which is the intended atomic unit.

**Lifecycle.** Every path that blocks, demotes, removes or reassigns goes through `DeviceService`: admin and
API block, revoke and access-level routes, MAC expiry (`revoke_device`), the reconciler (`delete_device`),
block sync (`block_device`), Wi-Fi approvals and adoption (`register`, which retires a device given to
another person). Each ends the affected sessions and transactions in the same transaction. Nothing comes
back after unblock, re-promotion, re-grant or application re-enable (tested). Approved credentials survive a
block or demotion by design. See L1 for the audience exception.

**Existing behaviour.** `/auth/verify` without `app=` behaves as before for every query: the new parser
rejects exactly what the old one rejected when `app` is absent. The session middleware change affects only
`/_guest_auth/*`; the access-log filter changes only the three new prefixes. `status_view` and
`/api/status` are unchanged; the snapshot gained an additive `passkeys` key; only the admin badge counts
passkey requests.

**Home Assistant.** No notification action, event, service or option can approve or deny a passkey; Wi-Fi
actions are untouched; the confirm code never reaches Home Assistant; `admin_url` is checked before use.

## 4. Residual risks (accepted or inherent)

- **Wi-Fi sign-in is the weakest link.** Phone number and birth date are guessable. Someone who passes the
  Wi-Fi sign-in as a person who has no passkey yet registers their own device to that person and can
  request a first passkey. Only the admin's review stops this: the "new device" warning and the
  "confirm over a channel you start" text are the controls. Admins must not approve on the confirm code
  alone.
- **Guest-chosen credential names** appear in the admin page and in the phone notification. They are
  escaped but can carry misleading text ("already approved, ignore"). Admins should read the structured
  fields, not the name.
- **Session theft** (no per-session device binding, by decision): a copied session cookie works from any
  registered device of the same person until it expires or is revoked. Keep lock dashboards on short
  lifetimes and re-authentication.
- **Open streams** are not cut when a session is revoked; only new requests are refused.
- **Sign-out** (`POST /_guest_auth/logout`) has no CSRF token; SameSite=Lax stops cross-site posts, but a
  sibling host on the same site can sign a guest out (nuisance only).
- **Person removal** (for example after MAC expiry) deletes the identity; a returning person's next passkey
  is a "first", not a "replacement" (no tombstone, by decision).
- **Traefik access logs** may record callback codes; codes are single-use, 60 seconds, and bound to the state
  cookie, but the log should stay private.
- **Configuration errors outside the portal** (a missing callback router, a second router for the same host,
  an allowlist that admits the trusted LAN, Traefik v2 middleware names) are covered by documentation and
  the manual checklist, not by code.

## 5. Coverage gaps against the acceptance lists (spec section 26)

Lines with neither an automated test nor an entry on `docs/verified-access/manual-test-checklist.md`:

- *Existing functionality*: "Existing deployments can upgrade without losing their data." No test opens a
  database created by the previous release (`623a532`) and checks that existing rows survive and the new
  tables appear; checklist item 58 covers backup and restore, not upgrade.
- *Middleware and redirect security*: "Authentication redirects work in supported Traefik versions." The
  checklist records one Traefik version; the generator emits v3-only names (`ipAllowList`) and nothing says
  whether v2 is supported or tests it.
- *Administrative usability*: "Docker label generation works where supported" and "Generated router and
  callback configurations pass relevant validation." The labels are only parsed as YAML and checked
  key-by-key in unit tests; no checklist item loads the generated labels (or the generated file-provider
  YAML, as opposed to a hand-written setup) into a real Traefik and checks that Traefik accepts them without
  errors.
- *Home Assistant notifications*: "The notification clears when the request is resolved" is tested only
  while Home Assistant stays running (see L6); there is no test or checklist item for a resolution during a
  Home Assistant restart.

No owner requirement in sections 5-23 was found unimplemented or contradicted apart from L5 (approving
administrator not kept on the credential after revocation) and the "consider recent administrator
authentication" item in section 10, which is implemented but weak for OIDC (M1).

## Status of the findings

Added after the review, by the developer. The review above is unchanged.

| Finding | Status | Commit |
|---|---|---|
| Medium: OIDC makes the recent-sign-in check before Reset a click-through | Fixed. OIDC sign-in sends `prompt=login` and `max_age`, and Reset checks the ID token's `auth_time`; a provider that reports no `auth_time` cannot be used for Reset. | `1da593f` |
| Medium: the image installs the WebAuthn library's dependencies unpinned | Fixed with exact pins in `requirements.txt` and a test that fails when one is missing (evaluated for Python 3.12 as well as the running interpreter). The image install is version-pinned, not hash-verified; indirect dependencies of other packages are pinned as before this feature. | `553a76f`, `11b4f8e` and the follow-up pin of `typing-extensions` |
| Low: switching an application's audience revives old sessions | Fixed: any audience change ends the application's sessions. | `5b88c9f` |
| Low: the admin sign-in `next` value accepts `..` segments | Fixed. | `79812e9` |
| Low: passkey sign-in options are not rate limited | Fixed: at most five open sign-in or step-up challenges per person; used and expired ones are deleted after an hour. | `cf8cece` |
| Low: a non-Latin-1 return path ends the callback in a 500 | Fixed: return paths are ASCII, and a failure while answering leaves no session. | `2e6b038` |
| Low: revoke and reset overwrite who approved the credential | Fixed: `revoked_by` is stored separately. | `b39f6d5` |
| Low: Home Assistant leaves stale notifications after a restart | Fixed in `ha-guest-wifi-portal`: notified requests are stored and reconciled on the first snapshot. | `2e09649` (that repository) |
| Gap: no upgrade test from the previous release | Added. | `3d3447d` |
| Gap: generated configuration never loaded into a real Traefik | Added: `tests/integration/test_traefik.py` (Traefik v3.6, file provider and Docker labels). Traefik v2 is declared unsupported. | `2c60af7` |

A second reviewer checked each fix against its finding and found them closed, apart from the missing
`typing-extensions` pin, which was then added.

Still open, by decision or because they need the real deployment:

- The image is built from version pins, not from a hash-locked file.
- Browser behaviour (real authenticators, the passkey script) and the real Traefik, Authelia, OPNsense
  and Home Assistant deployment are covered by `docs/verified-access/manual-test-checklist.md`, not by
  automated tests.
- A database created by an earlier build of this feature branch (before `revoked_by` was added) is not
  upgraded. A database from the previous release is.
