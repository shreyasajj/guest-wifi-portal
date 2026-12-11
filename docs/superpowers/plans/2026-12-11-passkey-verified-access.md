# Passkeys and Verified Elevated Access: implementation plan

Spec (binding): `docs/superpowers/specs/2026-12-11-passkey-verified-access-design.md` in this
repository, referred to below as "the design". Owner requirements:
`/Users/shre/Documents/projects/opnsense-login/passkey-verified-access-spec.md`.
Threat model: `docs/security/passkey-threat-model.md`.

## Global Constraints

- The design's section 12 (amendments from the threat model) overrides the design's earlier sections
  and anything in this plan that disagrees with it. Read it before starting any task.
- Work only in this worktree, on branch `feat/passkey-verified-access`. Never push, never merge.
- Follow `AGENTS.md`: conventional commits; never mention Claude, Anthropic or AI tools in commits,
  code, comments or docs; no `Co-Authored-By` or "Generated with" lines.
- Coverage gate: `pytest tests/unit --cov=app --cov-branch --cov-fail-under=100` must pass. Code that
  can never run is removed, not excluded. Component tests (`pytest tests/component`) must pass.
- Lint: `ruff check .` and `ruff format --check .` must pass with the repository's settings
  (line length 130).
- Dependencies are pinned. A new runtime dependency goes into `requirements.txt` with `==`, and
  `requirements-test.txt` is regenerated with pip-compile and hashes the way the README's Development
  section describes. No other new dependencies without a stated reason.
- Python 3.12 is the target (Dockerfile, CI). Create the virtualenv with Python 3.12 (`uv venv
  --python 3.12 .venv` or Docker `python:3.12`); `.venv/` is git-ignored.
- Existing behaviour must not change: every existing test passes unmodified unless the design
  explicitly changes that behaviour. `standard` and `elevated` ForwardAuth answers stay byte-for-byte
  what they are today.
- Fail closed: any exception on an authorization path denies (503 or 403), never allows.
- Never log or audit: session tokens, authorization codes, state cookie values, challenges, public
  keys, WebAuthn credential ids. Log handles (`PasskeyCredential.id`, `AppSession.id`) only.
- Every state transition named in the design's section 3 is one conditional `UPDATE` whose row count
  decides the winner; never read-then-write.
- The Content-Security-Policy in `app/main.py` does not change. No inline scripts, no remote scripts.
- Only `app/passkeys.py` imports the WebAuthn library.
- Templates reuse the existing guest and admin base templates, CSS classes and HTMX patterns; guest
  pages stay mobile-first.
- No API endpoint, Home Assistant path, auto-approve setting or guest action may approve, deny,
  revoke or reset a passkey. Only an authenticated admin session in `/admin` can.

## Task 1: Credential infrastructure

Design sections 3 (PasskeyIdentity, PasskeyCredential, WebAuthnChallenge), 4, 5.1, 5.3, 5.5, 5.6, 6, 7.

Files: `requirements.txt`, `requirements-test.in/.txt`, `app/config.py`, `app/models.py`,
`app/passkeys.py` (new), `app/services.py`, `app/events.py`, `.env.example`,
`tests/webauthn_fake.py` (new), `tests/unit/test_passkeys.py` (new), `tests/unit/test_config*.py` as needed.

- Choose the WebAuthn library: evaluate `webauthn` (py_webauthn) first: maintenance, last release,
  open security advisories, dependencies, Python 3.12 support. Record the evaluation (a short
  paragraph) in the task report; it goes into the docs later.
- Add all settings from design section 4 with the derived properties (`webauthn_rp_id_value`,
  `webauthn_origin_list`, `passkeys_enabled`). An origin that is not `https://` is ignored with an
  error log, except `http://localhost` forms, which are allowed only when `SESSION_COOKIE_SECURE` is
  false (development).
- Add the three tables exactly as in the design, plus a per-identity `user_handle` (32 random bytes,
  base64url, regenerated on reset).
- `PasskeyService` (constructed in `build_services`, exposed as `services.passkeys`) with, at least:
  - `identity(session, person_uid)` (get or create), `state(session, person_uid)` -> one of
    `none`, `pending`, `approved`, `locked` (established, no approved credential), plus the pending
    credential if any.
  - `registration_options(session, person, *, binding, kind_context)` and
    `finish_registration(session, person, *, challenge_id, binding, response, name, ip, mac, user_agent)`.
  - `assertion_options(session, person, *, binding, purpose, transaction_id=None)` and
    `finish_assertion(session, person, *, challenge_id, binding, response, purpose, transaction_id=None)`
    -> the verified `PasskeyCredential`.
  - `approve(session, credential_pk, *, actor)`, `deny(...)`, `cancel(session, credential_pk, person_uid)`,
    `revoke(session, credential_pk, *, actor, reason)`, `rename(...)`, `reset(session, person_uid, *, actor)`,
    `expire_due(session)`, `purge_person(session, person_uid)`, `on_person_disqualified(session, person_uid)`.
  - Enrollment rate limiting per person and per MAC, and assertion-failure rate limiting per MAC,
    persisted in the database (reuse `LoginAttempt` with distinct `reason` values, or a query over the
    new tables); not process memory.
  - `revoke`/`reset`/`purge_person`/`on_person_disqualified` call a session-revocation hook that Task 2
    provides (`services.protected`); define the hook as an optional callable attribute set in
    `build_services`, so Task 1 is testable alone.
- Events and audit per design section 7 (`passkey_*`, `passkeys_reset`), added to `EVENT_TYPES`.
- `tests/webauthn_fake.py`: a software authenticator that produces real `none`-attestation
  registration responses and real ES256 assertions in the JSON shape browsers send (clientDataJSON,
  attestationObject, authenticatorData, signature, userHandle), with knobs for origin, RP id, user
  verification flag, sign counter and backup flags. Built on `cryptography` and `cbor2` (both come
  with the library; if not, add them to the test requirements only).
- Unit tests, 100% line and branch for the new code, including: wrong origin, wrong RP id, UV
  missing, wrong challenge, expired challenge, challenge reuse, wrong binding, credential of another
  person, pending/denied/expired/revoked credential cannot assert, duplicate credential id, limits,
  rate limits, counter rule (0/0, increasing, regression -> rejected + needs_review audit), every
  lifecycle transition and every forbidden transition, approve-after-reset loses, approve-vs-deny
  (second loses), reset semantics (generation, established, user handle, pending and approved
  revoked, challenges consumed), `locked` state after revoking the last credential, `first` vs
  `replacement` vs `additional` kinds, `additional` refused without step-up context.

## Task 2: Protected applications, sessions and ForwardAuth

Design sections 2, 3 (ProtectedApp, AppGrant, AuthTransaction, AppSession), 5.2, 5.4, 6, 9.

Files: `app/models.py`, `app/protected.py` (new), `app/forwardauth.py`, `app/routes/forwardauth.py`,
`app/routes/appauth.py` (new), `app/routes/passkeys.py` (new; only the `/auth/passkey*` routes in this
task), `app/static/passkeys.js` (new), `app/templates/guest/passkey_*.html` (new), `app/main.py`,
`app/services.py`, `app/devices.py` and wherever people are blocked, demoted, removed and devices
revoked/blocked/reassigned (lifecycle hooks), `app/workers.py` (expiry and cleanup), tests.

- `parse_required_access` becomes a parser returning the level and the optional app id; accepts
  exactly `required_access` (existing values plus `verified_elevated`) and `app` (slug pattern), each
  at most once; `verified_elevated` without `app` is invalid; everything else stays rejected. The
  existing function's behaviour for existing inputs is unchanged (keep its tests untouched).
- `ProtectedAppService` with CRUD and validation for applications (slug, hostname, prefixes,
  networks, lifetimes), grants, `validate_return_path`, `start_transaction`, `stamp_authenticated`
  + `mint_code` (once per transaction), `redeem_code` (atomic), `create_session`, `check_session`,
  `revoke_session(s)` by id / person / app / credential / MAC, `bump_app_generation`, `cleanup`.
- The verified branch of `/auth/verify` exactly as the design's 5.4 list, in that order. Existing
  branches untouched. `app=` together with `standard`/`elevated` adds only the enabled, host,
  audience and network checks.
- `/_guest_auth/start`, `/_guest_auth/callback`, `/_guest_auth/logout` (GET + POST) as designed,
  including cookie attributes and headers. The session middleware must not set `gw_session` on these
  responses.
- `/auth/passkey` (GET), `/auth/passkey/options`, `/auth/passkey/verify` on the guest host only
  (requests whose host is a protected application's host get 404). The enrollment state of the page
  links to `/passkeys?tx=<id>` (built in Task 3); render a placeholder link now.
- `passkeys.js`: base64url <-> ArrayBuffer, JSON <-> `PublicKeyCredential` options, `create` and `get`
  helpers, POST with the CSRF header, friendly messages for `NotAllowedError`, missing WebAuthn
  support and insecure context. Driven by `data-` attributes; no inline script.
- Lifecycle hooks from the design's section 6 table, wired into the existing block, unblock, access
  level change, person removal, device revoke/block/reassign code paths, and the hook Task 1 left
  open.
- Workers: pending-credential expiry (Task 1's `expire_due`) and cleanup on
  `PASSKEY_EXPIRY_CHECK_SECONDS`.
- Tests (unit, 100%; plus component journeys in `tests/component/test_verified_access.py` driving
  the whole flow with the fake authenticator through the FastAPI test client, playing Traefik's part
  by calling `/auth/verify` with forwarded headers): every row of the spec's acceptance lists
  "Protected application authentication" and "Middleware and redirect security" that can be tested
  without a real Traefik, including: session cookie from application A refused for B; session used
  from a device of another person refused; code reuse refused; callback without or with a wrong
  state cookie refused; callback for another host refused; forged `rt` values; forged
  `X-Forwarded-For` from an untrusted peer; POST without session gets 401 and no redirect;
  outside-untrusted-networks client gets 403 for verified and still passes for elevated; database
  error and neighbor lookup error give 503; passkeys disabled gives 503; idle and absolute expiry;
  reauth window; every lifecycle hook kills sessions and nothing revives them after re-promotion,
  unblock or re-grant.

## Task 3: Guest enrollment and Manage Passkeys

Design sections 5.2, 5.3, 5.5; owner spec sections 6, 8, 9.

Files: `app/routes/passkeys.py`, `app/routes/guest.py` (prompt on the done/connected pages only),
`app/templates/guest/*.html`, `app/static/passkeys.js`, `app/static/portal.css` (only if a needed
class is missing), tests.

- Prompt for eligible elevated guests without an approved or pending passkey on the success page and
  the already-connected page: the sentence from the owner spec section 6, "Set up passkey" and
  "Maybe later" (dismissal remembered in `gw_session`; the Manage link stays visible). Standard
  guests see no passkey UI at all. Guests with a pending or approved passkey see the status and a
  "Manage passkeys" link instead of the prompt.
- `GET /passkeys` manage page (states: not available, none, pending with confirm code, approved,
  locked -> contact the administrator; denied/expired/cancelled shown as the last request's outcome
  with the option to try again when allowed).
- `POST /passkeys/register/options`, `/passkeys/register/verify`, `GET /passkeys/status`,
  `POST /passkeys/auth/options`, `/passkeys/auth/verify` (step-up), `POST /passkeys/<id>/cancel`.
  Details of existing credentials only with a valid step-up. With `?tx=` the pages carry the
  transaction through enrollment and approval back to `/auth/passkey?tx=`.
- Tests: the spec's acceptance lists "First-passkey enrollment" and "Additional-passkey enrollment"
  (unit 100% + component journeys), including: standard guest gets 403 on every passkey endpoint and
  no prompt; skipping keeps access; a person cannot see or cancel another person's credentials;
  auto-approve enabled does not approve a passkey; step-up from another person, an old generation or
  a revoked credential is refused.

## Task 4: Administration, API and Traefik generator

Design sections 7, 8, 9; owner spec sections 10, 11, 15, 16.

Files: `app/routes/admin.py` (and `app/routes/admin_apps.py` if cleaner), `app/routes/api.py`,
`app/traefik.py` (new), `app/views.py`, `app/templates/admin/*.html`, tests.

- Dashboard passkey requests with badge; `/admin/passkeys/<id>` deep link; approve / deny; People page
  passkeys, sessions, rename, revoke, reset (confirmation; recent admin login per
  `ADMIN_SENSITIVE_REAUTH_SECONDS`, which needs the login time stored in the admin session).
- `/admin/apps`: list, create, edit, delete, enable/disable, grants, sessions, revoke all sessions.
- Traefik generator: file-provider YAML and Docker labels per the design's section 9, with
  placeholders, an optional IP allowlist middleware from the app's networks, optional Authelia
  middleware name, and warnings (no networks configured, `PUBLIC_GUEST_URL` not https, passkeys
  disabled, hostname equals the portal's host, policy not verified but callback router emitted, etc.).
  Tests parse the YAML and assert routers, priorities, middleware order and the absence of auth
  middleware on the `/_guest_auth/` router.
- API: `GET /api/passkeys`, snapshot `passkeys.pending`. A test asserts that no `/api` route can
  change a passkey.
- Tests: the spec's acceptance lists "Recovery and revocation" and "Administrative usability".

## Task 5: Documentation and deployment guidance

Owner spec sections 17, 21, 22, 27 (phase 10), 28.

Files: `README.md`, `.env.example`, `docs/verified-access/*.md` (new), `docs/security/*.md`.

- README: a "Passkeys and verified elevated access" section (what it is, how to turn it on, link to
  the docs). Every new setting documented.
- `docs/verified-access/`: `protocol.md` (the protocol and trust boundaries, from the design),
  `traefik.md` (examples, router priority, middleware order, long-lived connections),
  `authelia.md`, `opnsense.md` (firewall rules, IPv4 and IPv6, blocking direct backend access),
  `ha-guest.md` (unmodified upstream HA Guest: verified paths, invitation links, alternate routes,
  what was and was not verified, the action-level limitation), `operations.md` (install, upgrade,
  backup, rollback, recovery of lost passkeys, troubleshooting), `manual-test-checklist.md`
  (browser + real Traefik + real Home Assistant checks that the automated tests do not cover).
- Verify upstream facts on the web before writing them (HA Guest's current repository and HTTP
  paths; Traefik ForwardAuth options). Mark anything not verified as not verified.
