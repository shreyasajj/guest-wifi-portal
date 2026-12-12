# Threat model: passkeys and Verified Elevated Access

Scope: the design in `docs/superpowers/specs/2026-12-11-passkey-verified-access-design.md` (the
"design"), built on the existing portal (`app/forwardauth.py`, `app/routes/forwardauth.py`,
`app/security.py`, `app/devices.py`, `app/routes/guest.py`). It was written before implementation.
Where the design needs to change to make an answer below true, the change is marked **[design change]**.
The list of these changes is in the review notes that go with this document.

The main application in mind is HA Guest with door locks behind a `verified_elevated` middleware, so
"what does an attacker get" usually means "can they open the door".

## 1. Assets

| Asset | Why it matters |
|---|---|
| Physical controls behind protected applications (locks, garage, alarm) | The point of the whole feature. Misuse is physical. |
| Application session cookie `__Host-gwa_session` | Bearer token for one application until it expires or is revoked. |
| Authorization codes and transactions (`AuthTransaction`) | One step away from a session. |
| Approved passkey credentials (public key, status, generation) | Decide who can mint sessions. Private keys never reach the portal. |
| Pending credentials and their confirm codes | The admin approves based on them. A wrongly approved credential is a permanent login. |
| `PasskeyIdentity.generation` / `established` | The revocation and recovery state. Losing it brings old things back to life or skips recovery. |
| `gw_session` (signed, client-side cookie, 12 h) | Holds the CSRF token, `pk_nonce` and the manage-page step-up. Also holds the admin login on the admin host. |
| `SECRET_KEY` | Signs `gw_session`. Whoever has it can write any `gw_session` they want. |
| Device registry and person access levels | The first factor. A device of an elevated person is half of what a verified session needs. |
| Admin session and admin UI | The only place passkeys are approved, revoked and reset. |
| OPNsense API key | Can change who is on the network; reads the ARP/NDP tables the identification rests on. |
| Audit log | The evidence after an incident. |

## 2. Actors

| Actor | Starting position |
|---|---|
| **Legitimate elevated guest** | Registered device(s), elevated, possibly a passkey. |
| **Other guest (standard or elevated)** | On the same guest SSID and VLAN with their own registered device. Knows the Wi-Fi password, can see other clients' MAC addresses over the air, can spoof a MAC, can run any website or app on their own device. |
| **Unregistered visitor on the guest SSID** | Has the Wi-Fi password, nothing else. Can still spoof a registered MAC. |
| **Someone who knows an elevated person's phone number and birthday** | Can register their own device as that person through the normal Wi-Fi login (the existing system treats phone + birthday as identity). |
| **Thief or borrower of a guest's phone or laptop** | Holds an unlocked or locked device, maybe with a live session cookie and a synced passkey. |
| **Malicious website** visited by a guest | Runs JavaScript in the guest's browser; can try cross-site requests, DNS rebinding, phishing. |
| **Sibling site on the same registrable domain** (`*.home.example`) that is compromised or less trusted | Same-site with every protected application, so SameSite cookies do not protect against it. |
| **Protected application backend** (HA Guest, i.e. Home Assistant itself) | Receives the session cookie on every request. Semi-trusted. |
| **Device on the trusted LAN** | Not a guest. Must get 403 on verified applications. |
| **Home Assistant / API token holder** | Has a portal API token (read access; an access-admin token can change access levels). |
| **Administrator** | Approves credentials. Can be tired, rushed or socially engineered. |
| **Supply chain** | The WebAuthn library, Python dependencies, the HA Guest integration, Traefik, container images. |

Out of scope: an attacker with root on the portal host, the Traefik host, OPNsense or Home Assistant.
Each of those already owns the outcome (they can change the database, the routes, the ARP table or the
lock directly).

## 3. Trust boundaries

```
 guest device ──(Wi-Fi, WPA2/3 PSK shared by all guests)── OPNsense ── Traefik ──┬── portal (guest host, /_guest_auth/*, /auth/verify)
                                                                                 └── HA Guest (HA:8123, path-restricted)
 admin LAN ── portal admin host
 portal ── OPNsense API (ARP/NDP, captive portal)      portal ── SQLite file      portal ── SSE ── Home Assistant integration
```

1. **Guest network to Traefik.** Everything the browser sends is attacker-controlled: paths, query,
   `Host`, cookies, `Sec-Fetch-*`, `Accept`, any `X-Forwarded-*`. The only thing a guest cannot forge
   through Traefik is the TCP source address Traefik sees (and that only if nothing NATs or proxies in
   front of Traefik).
2. **Traefik to portal `/auth/verify`.** With `trustForwardHeader: false`, Traefik deletes every
   client-supplied `X-Forwarded-*` header and sets `X-Forwarded-For` (its peer address),
   `X-Forwarded-Method`, `-Proto`, `-Host` (the request `Host`) and `-Uri` itself, after applying the
   `authRequestHeaders` filter, so they survive the filter. The portal accepts this only from
   `TRUSTED_PROXIES`.
3. **Traefik to portal `/_guest_auth/*`.** An ordinary router, not ForwardAuth. Traefik passes the
   original `Host` (the one the router matched) and appends the real client address on the right of
   `X-Forwarded-For`. `X-Forwarded-Host` here is only trustworthy if the entrypoint does not trust
   incoming forwarded headers, so it must not be used **[design change]**.
4. **IP to MAC.** OPNsense ARP/NDP on the guest interfaces. This is not authentication: anyone on the
   guest VLAN can claim any MAC and, once its owner is away (or by racing ARP), its IP.
5. **MAC to person.** Device registry. A device becomes a person's device through phone + birthday (or
   an approval, or auto-approve). That is a knowledge check, not proof of identity.
6. **Person to passkey.** WebAuthn assertion with user verification, against a credential an
   administrator approved. This is the only cryptographic step.
7. **Portal to application.** Traefik forwards the request including the `__Host-gwa_session` cookie;
   the backend sees it.
8. **Portal to Home Assistant.** Events and a read-only API. Nothing from Home Assistant can resolve a
   passkey request.
9. **Admin browser to admin UI.** Admin networks, admin login (password or OIDC), CSRF.

## 4. How verified access is decided (reference)

Every request to a verified application needs all of: client address inside the guest networks; IP ->
MAC through OPNsense; MAC -> a registered, unblocked, unrevoked device; device -> an existing, unblocked,
elevated person; the application enabled, its policy `verified_elevated`, the forwarded host equal to
its hostname, and the person in its audience; a session row matching the cookie whose application,
application generation, person, identity generation, credential status, absolute expiry, idle expiry
and re-auth age all still hold. A session is created only after a WebAuthn assertion with user
verification by an approved credential of that person, redeemed by the same browser that started the
transaction, from a device of that person.

## 5. Threats

Each entry: **Attack** (how it would work here), **Controls** (what stops or limits it), **Residual**.

### 5.1 MAC impersonation

**Attack.** A guest on the SSID sees an elevated person's MAC over the air (MACs are in clear in 802.11
headers even with WPA3), sets it on their own adapter, takes the victim's IP (or a new DHCP lease) and
is then, to the portal, the victim's device.

**Controls.** For `standard` and `elevated` applications this is an accepted limit of the existing
system. For `verified_elevated` the spoofer additionally needs a valid `__Host-gwa_session` for that
application issued to that person, or an assertion from one of the person's approved passkeys. Neither
can be obtained from the network position alone. The spoofer cannot enroll an `additional` passkey (that
needs a step-up with an existing passkey) and cannot reset anything.

The spoofer *can* start a `first` enrollment if the person has no established identity. See 5.5: the
admin sees a request that genuinely comes from the victim's MAC, so the MAC proves nothing and the
confirm code must reach the admin through the real person.

**Residual.** MAC spoofing plus a stolen session cookie is a working attack (5.9). MAC spoofing can also
be used to burn the victim's passkey failure budget (a per-MAC cool-off), which is a nuisance-level
denial of service.

### 5.2 IP impersonation

**Attack.** (a) Forge `X-Forwarded-For` from the guest network. (b) Talk to the portal directly,
bypassing Traefik. (c) Take over another guest's IP address.

**Controls.** (a) `/auth/verify`: Traefik with `trustForwardHeader: false` deletes the client's
`X-Forwarded-*` and sets `X-Forwarded-For` to its own peer address. Other routes: the portal uses the
rightmost untrusted hop of `X-Forwarded-For`, and only when the direct peer is in `TRUSTED_PROXIES`;
Traefik appends the real address on the right, so anything the client prepends is ignored.
(b) `/auth/verify` and `/_guest_auth/*` refuse peers outside `TRUSTED_PROXIES`; guest pages use the peer
address directly. (c) Taking an IP is the same as 5.1 and gives the same (lack of) result.

**Residual.** Anything that sits in front of Traefik and rewrites the source address (OPNsense NAT
reflection, an HAProxy or L4 balancer, a VPN concentrator) makes every guest look like that box. For
`verified_elevated` that fails closed (the box is outside the guest networks, so 403). For the existing
`standard`/`elevated` policies it fails *open* through the outside-untrusted-networks pass. Guests must
reach Traefik on its LAN address via split DNS, without NAT reflection. Traefik's `X-Forwarded-For` to
the auth server is its TCP peer, or the PROXY-protocol source if configured on the entrypoint.

### 5.3 Compromised elevated devices

**Attack.** Malware or a malicious browser extension on a guest's phone or laptop that is registered to
an elevated person with an approved passkey.

**Controls.** Session cookies are HttpOnly (page scripts cannot read them, extensions with cookie
permission can). WebAuthn needs user verification, so malware cannot silently create new sessions on a
platform authenticator. Sessions have absolute, idle and optional re-auth limits. The admin can revoke
sessions and credentials.

**Residual.** A compromised device that already holds a session can use it (and so the lock) for the
remaining lifetime, from that device or from any other device of the same person, or from a spoofed MAC.
A compromised device can also prompt the user for a passkey at a convenient moment. Keep door-lock
applications on short sessions.

### 5.4 Stolen or borrowed devices

**Attack.** Someone picks up a guest's unlocked phone that has a live HA Guest session, or a phone with
a synced passkey.

**Controls.** The device is identified only on the guest network, so a stolen phone carried away is
useless for verified access. A passkey needs user verification (biometric or device PIN); a borrower
who knows the PIN can pass it. The admin can revoke the device (its sessions are revoked through the
MAC hook), the person's sessions, or the credentials.

**Residual.** An unlocked phone inside the house with a live session opens the door until the session
ends. Someone who knows the device PIN can sign in. This is the same exposure as a house key left on the
table; short sessions and `reauth_seconds` are the only controls.

### 5.5 Unauthorized first-passkey enrollment

**Attack.** Get an attacker-held passkey approved for an elevated person who has none yet. Ways to be
"that person" to the portal: spoof their MAC (5.1); or register one's own device as them with their
phone number and birthday (or during a Wi-Fi auto-approve window), which makes it an elevated device of
theirs immediately because access level is per person.

Then:

1. Attacker opens Set up passkey, registers a credential, receives confirm code X.
2. The admin gets "Alex requested a passkey", kind `first`, from Alex's MAC (if spoofed) or from a
   device registered to Alex.
3. If the design shows the pending request's confirm code to *any* device of Alex (as the manage page
   and `/auth/passkey` waiting page do in the current draft, without step-up), then when the real Alex
   later opens the passkey page they see "pending, code X" and read X to the admin. The admin approves
   the attacker's credential.

**Controls.**
- Every credential needs admin approval in the admin UI; nothing else can approve.
- One pending credential per person (`PASSKEY_MAX_PENDING=1`).
- **[design change]** The confirm code is shown only in the browser that created the request (bound by
  `pk_nonce` in `gw_session`). Every other browser of the person sees only "a passkey request from
  another device is waiting for the administrator. If that was not you, tell the administrator", and no
  code. This is also what spec section 9 asks ("do not expose ... based solely on network
  identification").
- **[design change]** The admin's request view shows provenance, not just the MAC: the requesting
  device's label and type, when it was registered to this person and how (sign-in, birthday approval,
  auto-approve, adoption), whether it is the person's tracked phone, the user agent, and a warning when
  the device was registered recently (for example within 24 hours) or the person's devices changed
  recently.
- **[design change]** Approving a credential cancels the person's other pending `first` and
  `replacement` requests (they were created without proof of the now-approved identity).

**What the admin must do.** The confirm code proves only that the person talking to you sees the screen
that made the request. It does not prove who that person is. Confirm identity out of band: in person,
or by calling the number stored in the contact (never a number the requester gives) and asking them to
read the code. If the real person says "what code?", deny.

**Residual.** The admin's judgement is the control. An admin who approves on the notification alone,
without the out-of-band check, can be fooled.

### 5.6 Unauthorized additional-passkey enrollment

**Attack.** Add a second passkey to a person who already has one, without holding the first.

**Controls.** `additional` needs a step-up: a fresh assertion (user verification) by an approved
credential of the same person, younger than `PASSKEY_STEPUP_SECONDS`, of the current generation, from a
device of that person. Then the new credential is pending and the admin must still approve it. A person
whose identity is established but who has no approved credential cannot enroll at all (403, contact the
administrator).

The step-up lives in the signed `gw_session` cookie. It is checked against the database (person,
generation, credential still approved) and its age, so revocation and reset kill it. It is not single
use: within its five minutes it can be replayed, including from a copy of the cookie on another device
of the same person (or a MAC spoof of one). The pending limit caps that to one extra request.

**Residual.** Anyone who has the passkey (a family member with the phone PIN) can request additional
passkeys; the admin still approves each. If `SECRET_KEY` is weak or default, `gw_session` can be forged,
including a step-up (the credential handle it needs is published in Home Assistant events). The design
must refuse to enable passkeys with a default or short `SECRET_KEY` **[design change]**. Optionally store
the step-up server-side, bound to the MAC, and consume it on use.

### 5.7 Credential recovery abuse

**Attack.** (a) Lose (or pretend to lose) the passkey to get a fresh `first` enrollment. (b) Get the
identity wiped by side effects: revoke the person's devices (directly, through an API token, or by
letting MAC expiry or the reconciler remove them), which deletes the person, after which a recreated
person has no passkey history.

**Controls.** (a) Revoking the last approved credential leaves `established = true`, so the person
cannot self-enroll; only Reset Passkeys (admin, recent login) re-opens enrollment, and the replacement
is kind `replacement` and still needs approval. (b) A recreated person starts at `standard`, so they
cannot enroll at all until an admin elevates them again, and then every credential still needs approval.

**Residual.** After (b) the next request shows as `first`, not `replacement`, so the admin loses the
"this person had passkeys before" signal. Recommended: keep a tombstone of the identity (generation and
a "had passkeys" flag, no foreign key to `person`) so a recreated person's request shows as
`replacement`. The deletion itself must happen in the same transaction as the person delete, because
`PRAGMA foreign_keys=ON` is set and a missed child row would make the existing orphan cleanup fail with
an integrity error **[design change: state this]**.

### 5.8 Administrator approval abuse

**Attack.** (a) Social-engineer the admin ("it's me, approve it"). (b) Get an approval through another
channel: a Home Assistant action, an API token, auto-approve, a replayed or stale notification, a CSRF
on the admin UI. (c) Approve a credential that was revoked in the meantime.

**Controls.** (b) Approval exists only as an admin-UI POST with the admin's CSRF token from the admin
networks; there is no API, service, event or notification action that approves; the Home Assistant
notification only opens the admin page. Approval names the credential id and is a conditional update
`pending -> approved`, so a stale link cannot approve anything that is not still pending, and nothing
leaves `revoked`, `denied`, `expired` or `cancelled`. (c) Approval also requires the credential's
generation to equal the identity's current generation.

**Residual.** (a) is the 5.5 residual. Recommended: require a recent admin login for approvals too (the
design asks only for resets), since an approval is the most powerful single action in the feature.

### 5.9 Stolen authentication cookies

**Attack.** Obtain `__Host-gwa_session` from: the application backend (Home Assistant sees every
request header, as does any custom integration running in it); browser malware or an extension; a
shared or borrowed browser; access logs that record cookies; a backup of the guest's browser profile.
Replay it.

**Controls.** The cookie is HttpOnly, Secure, host-only (`__Host-`), only ever valid for one
application, and only accepted when the request comes from the guest networks, through Traefik, from a
registered, unblocked, elevated device of the *same person*, while the credential that created it is
still approved and the identity and application generations are unchanged. It expires (absolute and
idle) and can be revoked. Home Assistant itself is on the LAN, not the guest network, so a compromised
backend cannot replay the cookie from where it sits.

**Residual.** A thief who is on the guest network and either owns a device registered to the victim
(see 5.5 on registering as someone with phone + birthday) or spoofs the victim's MAC can use the cookie
until it expires or is revoked. For a door lock that means the door. See section 6.

### 5.10 Session fixation

**Attack.** Plant a session cookie in the victim's browser that the attacker also knows, so the
attacker shares the victim's session, or plant the attacker's session so the victim acts as the
attacker.

**Controls.** Sessions are created only by the callback, with a fresh random token, after the victim's
own ceremony; nothing accepts an externally supplied token as a new session. The `__Host-` prefix stops
a sibling subdomain from setting the cookie with a `Domain` attribute. A planted session of person A is
rejected from a device of person B (person must match the device's owner).

**Residual.** None of note. Recommended: when the callback creates a session and the browser presented
an older session cookie for the same application, revoke the older one (the spec asks for session
rotation).

### 5.11 Session replay

**Attack.** Re-send a captured request or cookie later.

**Controls.** The cookie is a bearer token, so replay of the cookie is 5.9. TLS stops capture on the
wire (WPA2-PSK lets other guests decrypt each other's Wi-Fi frames, but the application traffic is
HTTPS). Expiry, idle timeout, revocation and generation checks bound the window. The portal never
replays a request after authentication (navigations are redirected, everything else gets 401).

**Residual.** Within the session window, replay works as described in 5.9.

### 5.12 Authorization-code interception

**Attack.** The code travels in `https://app/_guest_auth/callback?tx=T&code=C`. It can leak to Traefik
or proxy access logs (which record request URIs), browser history, or a Referer header.

**Controls.** 32 random bytes; only its hash is stored; valid 60 seconds; single use; redeemable only
with the state cookie of the browser that started the transaction; redeemable only from a device of the
person who authenticated; the transaction is cancelled on any failed callback. `/_guest_auth/*`
responses use `Referrer-Policy: no-referrer`; the callback redirects away at once so the code leaves the
address bar.

**Residual.** Practically none: a code from a log is useless without the victim's state cookie and the
victim's device. Turn off query-string logging for `/_guest_auth/` if access logs are kept.

### 5.13 Authorization-code replay

**Attack.** Redeem the same code twice, in parallel or later.

**Controls.** Consumption is one conditional `UPDATE ... WHERE code_hash = ? AND code_consumed_at IS
NULL AND code_expires_at > now`; SQLite serializes writers, so exactly one request sees a row count of
one. A transaction mints at most one code.

**Residual.** None, provided the consume and the session insert are in one transaction and the
`UPDATE` also requires `status = 'authenticated'` (so a reset that cancelled the transaction a moment
earlier wins).

### 5.14 Login CSRF

**Attack.** Make the victim end up signed in as the attacker, or make the victim's ceremony complete the
attacker's transaction. Two attackers:

- *Not on the network.* Cannot reach the application, the callback or the guest host. Nothing to do.
- *Another elevated guest M on the same network, with their own passkey.*
  - M starts a transaction T on their own browser (gets the state cookie for T) and sends the victim V
    the link `https://wifi/auth/passkey?tx=T`. V's device is V's, so the page runs V's ceremony on T.
    The code is returned to V's browser only, which goes to the callback without T's state cookie: the
    binding check fails, the transaction is cancelled. If M later finds the code (logs), M's callback
    passes the binding check but fails "device's person == transaction person" (M's device, V's
    transaction).
  - M tries to put M's session into V's browser: it would have to pass through V's callback with M's
    code and V's state cookie (binding fails), and even if planted, M's session is rejected from V's
    device (person mismatch).

**Controls.** State cookie binding plus the device-person check, which are independent. Recommended: also
record the starting device's person on the transaction at `/_guest_auth/start` and refuse the ceremony
on `/auth/passkey` for any other person, so a stranger's transaction link does not even prompt V for a
passkey (removes the "authenticate for someone else's transaction" step).

**Residual.** None beyond nuisance.

### 5.15 Cross-application session substitution

**Attack.** Use a session for application A (say a media app with an 8-hour session) on application B
(the lock app with 15 minutes), or a code minted for A at B's callback.

**Controls.** Sessions carry `app_id` and `app_generation` and are checked against the application of
the middleware's `app=`, and `X-Forwarded-Host` must equal that application's hostname. Cookies are
host-only, so A's cookie is never sent to B. Transactions carry `app_id` and the callback only accepts
transactions of the application whose host it is on. A code is useless on another host.

The current draft lets a middleware with `required_access=elevated&app=<a verified app>` pass for that
app without a passkey. A copied or mistyped middleware on the lock router would silently downgrade it.
**[design change]** When `app=` is given, the middleware's `required_access` must equal the
application's stored policy; otherwise 403 and an error log.

**Residual.** None after that change.

### 5.16 Concurrent registration requests

**Attack.** Two browsers (the real person and an attacker, or two tabs) post registration responses at
the same moment, both passing the "no more than one pending" and "kind" checks, so two pending
credentials (or a `first` alongside an approved one) exist.

**Controls in the draft.** Read the counts, then insert. On SQLite with the Python driver, a `SELECT`
does not open a transaction (the driver issues `BEGIN` only before the first write), so the read and the
insert are not isolated, and two requests can both pass.

**[design change]** Run the registration insert, the approval, the reset and the callback in
`BEGIN IMMEDIATE` transactions (take the write lock before reading), or express each precondition in
the write statement itself (`INSERT ... SELECT ... WHERE (SELECT count(*) ...) < :max AND
(SELECT generation ...) = :challenge_generation`). With `busy_timeout=5000` a waiting writer blocks up to
five seconds and then fails closed. The inserted credential takes its generation from the consumed
challenge, never re-read afterwards, so a ceremony that straddles a reset produces nothing.

**Residual.** None once the above holds; a lost race is an error page.

### 5.17 Concurrent credential approvals

**Attack.** Approve and deny (or approve twice, or approve while the expiry worker or a guest cancel
runs) at the same time, hoping for an inconsistent state, for example an approved credential with a
"denied" event, or two approval events.

**Controls.** Every transition is a single `UPDATE ... WHERE id = :id AND status = :from`; the row
count decides the winner and only the winner audits and publishes. `established = true` is set in the
same transaction and only when the row count is one.

**Residual.** None, if the generation condition is inside the same statement:
`... AND generation = (SELECT generation FROM passkey_identity WHERE person_uid = :p)`.

### 5.18 Concurrent reset and approval requests

**Attack.** Approve a credential while Reset Passkeys runs; or let a reset land between a ceremony and
its callback, between code mint and redemption, or during an open session, and see whether anything
survives under the new generation.

**Walkthrough.**
- Approve vs reset: reset moves every pending credential to `revoked`. If the reset commits first, the
  approval's `WHERE status = 'pending'` matches nothing. If the approval commits first, the reset revokes
  the just-approved credential. Either way nothing approved survives the reset.
- Reset during a registration ceremony: the challenge is consumed by reset; if it was already consumed,
  the inserted credential carries the old generation and can never be approved.
- Reset between code mint and callback: the reset cancels open transactions (it must include
  `authenticated` ones, not only `started`); even if the callback slipped in first, the session carries
  the old identity generation and is dead on its first check.
- Reset during an open session: sessions are revoked, and every check compares generations anyway.

**Controls.** The generation number on every derived row plus per-request checks; conditional updates.

**Residual.** None, given 5.16's transaction rule. `expire_on_commit=False` in this code base means a
service must re-select the identity inside its transaction rather than trust an object loaded earlier.

### 5.19 Forged forwarded headers

**Attack.** Send `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Uri` or `X-Forwarded-Method` from
the browser to change the identified client, the application, the return path or navigation detection.

**Controls.** For `/auth/verify`, Traefik (`trustForwardHeader: false`) deletes all of them and sets its
own, after the `authRequestHeaders` filter (so listing headers does not drop them). The application id
comes from the middleware address, and its hostname must equal `X-Forwarded-Host`. For `/_guest_auth/*`
the portal must use `Host` (the header Traefik routed on and passes through by default), not
`X-Forwarded-Host`, because an entrypoint configured with `forwardedHeaders.insecure` or trusted IPs
would pass a client's `X-Forwarded-Host` through **[design change]**.

**Residual.** Depends on the Traefik configuration matching the generated one. `trustForwardHeader` is
deprecated in Traefik v3 and scheduled for removal in the next major version; re-check this boundary on
any Traefik major upgrade.

### 5.20 Unauthorized identity headers

**Attack.** Send `X-Guest-Access: verified_elevated` or `X-Guest-Name` to the application backend.

**Controls.** For every header listed in `authResponseHeaders`, Traefik deletes the client's copy before
forwarding, then copies the auth server's value. The portal sends neither header, so the backend receives
none. HA Guest does not read these headers anyway.

**Residual.** An application that does trust them must only be reachable through a router that has the
middleware (see 5.26).

### 5.21 DNS rebinding

**Attack.** A website the guest visits rebinds its own hostname to the portal's address. The guest's
browser then talks to the portal with `Host: evil.example`, same-origin with the attacker's script, and
the portal identifies the request as the guest's device. The script can read guest pages, get a CSRF
token for its own `gw_session`, read passkey status, start ceremonies (to burn rate limits) and the
like.

**Controls.** WebAuthn itself refuses: the browser will not run `create()`/`get()` for RP id
`wifi.home.example` from origin `evil.example`, and the portal checks origin and RP id, so no credential
or session can come out of it. Over HTTPS the certificate does not match the attacker's name.

**[design change]** The design has no `Host` allowlist. Add one for the whole portal: the guest host
and admin host for their pages, enabled application hosts only for `/_guest_auth/*`, the internal
address only for `/auth/verify`; everything else 404 (or 421). This closes rebinding against the plain
HTTP listener on the guest VLAN, if there is one.

**Residual.** None once the allowlist is in place.

### 5.22 Open redirects

**Attack.** Abuse `rt`, `return_to`, the callback URL or the `Location` header to send the guest to an
attacker site (phishing for the passkey page lookalike, or code leakage).

**Controls.** The origin is always `https://<app.hostname>` from the database; callback paths are fixed;
`rt` must be a relative path starting with a single `/`, without backslashes or control characters, not
under `/_guest_auth/`, under an allowed prefix; otherwise `/`. The callback URL returned to the browser
is built from the application row. Notes for implementation: percent-encode `rt` when building the
`start` URL; match prefixes on path-segment boundaries (`/guest` must not allow `/guestbook`); emit
absolute `Location` values (Traefik rewrites relative ones against the auth server's address unless
`preserveLocationHeader` is set).

**Residual.** None.

### 5.23 Redirect loops

**Attack / failure.** Authelia redirecting to its login, the verified middleware redirecting to start,
the callback being protected by either, or a session cookie that never sticks (HTTP entrypoint, blocked
cookies), each bouncing forever.

**Controls.** `/_guest_auth/*` has its own higher-priority router without Authelia or the verified
middleware. The loop is not automatic: the `/auth/passkey` page needs a click and a user-verified
ceremony each time, and pending/enrollment/denied pages are terminal. Recommended: `/auth/verify`
answers 403 ("misconfigured") instead of redirecting when `X-Forwarded-Proto` is not `https` (a
`__Host-` cookie can never be set there), and the generator emits only TLS entrypoints. Authelia must
bypass (or one-factor-with-network-bypass) the guest networks on these hosts, because guests have no
Authelia accounts.

**Residual.** Misconfiguration produces repeated prompts, not a bypass.

### 5.24 Cross-origin attacks

**Attack.** (a) A cross-site page makes the guest's browser send a state-changing request to the
application ("unlock"). (b) A *same-site* page, any other `*.home.example` host that is compromised,
does the same; SameSite cookies treat it as same-site and send `__Host-gwa_session` with a POST.
(c) Framing the passkey page (clickjacking). (d) CORS on portal JSON endpoints.

**Controls.** (a) `SameSite=Lax` stops the cookie on cross-site POST and subresource requests; cross-site
top-level GETs do carry it. (c) `frame-ancestors 'none'` and `X-Frame-Options: DENY` on the portal; HA
Guest's own framing headers are its own. (d) The portal sends no CORS headers; CSRF tokens on all
passkey POSTs.

**[design change]** For (b), and for any state-changing GET in an upstream application, forward
`Sec-Fetch-Site` and deny (403) a verified-elevated request whose method is not GET/HEAD/OPTIONS when
`Sec-Fetch-Site` is present and not `same-origin`, and a GET whose `Sec-Fetch-Site` is `cross-site` and
`Sec-Fetch-Mode` is not `navigate`. Browsers set this header and scripts cannot change it, so it only
ever narrows access; it never grants anything. Without it the application's only CSRF defence is
SameSite, which does not cover sibling subdomains.

**Residual.** Old browsers without Fetch Metadata fall back to SameSite only.

### 5.25 Alternative backend routes

**Attack.** Reach the protected application without the verified middleware: another Traefik router
for the same backend, the backend's IP and port, an IPv6 address, a different entrypoint, a path the
router rule does not cover, a percent-encoded path that Traefik and the backend parse differently.

**Controls (deployment).** The generator emits the application router with the middleware and warns
about missing pieces. OPNsense rules must block the guest VLAN (IPv4 and IPv6) from every LAN address
other than Traefik's HTTPS port and DNS. The guest host's application router should allow only the
upstream paths HA Guest needs.

**Residual.** This is configuration, not code. Test it from a guest device: the backend IP, the backend
over IPv6, the normal HA hostname, and encoded paths such as `/guest/..%2Fapi/` must all fail.

### 5.26 Direct Home Assistant access

**Attack.** Use the normal Home Assistant hostname or `http://<ha-ip>:8123` from the guest network, or
reach Home Assistant's own API (`/api/`, `/api/websocket`, `/auth/`) through the guest hostname, since
HA Guest is served by Home Assistant itself.

**Controls.** Firewall (guest VLAN cannot reach HA), the HA hostname not routable from guests (or behind
Authelia without a guest-network bypass), and a path allowlist on the guest hostname. HA Guest's actual
endpoint list must be verified against the installed version; this model did not verify it.

**Residual.** Upstream changes to HA Guest's paths can open or break things after an update (5.31).

### 5.27 Existing invitation-link bypasses

**Attack.** HA Guest (or Home Assistant) may issue its own guest links or tokens. If those are valid on
a route without the verified middleware, they bypass passkeys entirely.

**Controls.** Every route that serves HA Guest goes through the verified middleware, so an invitation
link only works for someone who also passes verified access. Links issued for other hostnames must not
be routable from the guest network.

**Residual.** Unverified until HA Guest's link mechanism is checked against the installed version.
Revoke any existing invitation links when moving to the verified setup.

### 5.28 Revocation during active connections

**Attack.** Keep a WebSocket or streaming connection open after the session, credential, device or
person is revoked.

**Controls.** ForwardAuth runs per HTTP request; a WebSocket is checked once, at the upgrade request.
Every new request is checked against the current database. Short sessions.

**Residual.** An open stream keeps receiving (and, if the application accepts commands over it, sending)
until it closes. The portal cannot cut it. The only levers are the application's own connection
lifetime, restarting the application, or blocking the device in OPNsense (which kills the guest's
network). Do not rely on revocation to stop a guest who is already in the dashboard.

### 5.29 Dependency compromise

**Attack.** A malicious release of the WebAuthn library or another Python dependency, or a compromised
container base image, could accept forged assertions or leak tokens.

**Controls.** One maintained library (only `app/passkeys.py` imports it); hash-pinned dependencies,
Dependabot with a 7-day cooldown, CI scanning; no remote scripts (the passkey script is served from
`'self'`, CSP unchanged); the software authenticator in tests exercises real signatures, so a library
that stopped verifying would fail tests that expect rejection (include negative tests: wrong signature,
wrong origin, wrong RP id, UV flag off, wrong challenge).

**Residual.** A compromised dependency in the portal can do anything the portal can, including minting
sessions.

### 5.30 Malicious upstream updates

**Attack.** An HA Guest, HACS or Home Assistant update adds endpoints (for example an unauthenticated
API under a new path) or changes behaviour.

**Controls.** Path allowlist on the guest hostname (new paths are not routed); update HA Guest manually
after reading the changelog, with HACS auto-update off for it; the verified middleware still sits in
front of whatever is routed.

**Residual.** A malicious upstream integration runs inside Home Assistant with full control of the
house; no portal design changes that.

### 5.31 OPNsense outages

**Attack / failure.** The ARP/NDP query fails or times out.

**Controls.** `/auth/verify` fails closed with 503 (the failure is cached for the neighbor TTL so checks
deny quickly). The callback and the passkey pages also need the MAC and must fail closed the same way.

**Residual.** Verified applications are unavailable while OPNsense's API is down. A stale ARP entry can
map a reused IP to the previous MAC for up to the ARP timeout; the device check still applies to that
MAC.

### 5.32 Database outages

**Attack / failure.** SQLite locked (busy longer than 5 s), disk full, file corrupt.

**Controls.** Any exception in the verified branch -> 503. Writes are conditional; a failed write leaves
the previous state. Recommended: a failure of the once-a-minute `last_seen_at` write after a positive
decision should not turn into a denial storm; either way it must never turn into an allow.

**Residual.** Unavailability, not bypass. Back up the database file; restoring an old backup brings old
credentials and sessions back (restore = also bump generations or reset affected people if the backup
predates a reset).

### 5.33 Portal outages

**Attack / failure.** The portal container is down or unreachable from Traefik.

**Controls.** Traefik's ForwardAuth answers 500 to the client when the auth server cannot be reached
(and 499 if the client went away). Nothing is forwarded to the application.

**Residual.** None for confidentiality; verified apps are down with the portal.

### 5.34 Reverse proxy misconfiguration

**Attack / failure.** Any of: `trustForwardHeader: true`; `authRequestHeaders` without `Cookie` (every
request looks unauthenticated, endless prompts); router priority letting the application router catch
`/_guest_auth/*`; the middleware attached to the wrong router; an application router without the
middleware; an HTTP entrypoint; `forwardedHeaders.insecure` on the entrypoint; NAT reflection in front
of Traefik; `TRUSTED_PROXIES` too wide (a guest subnet in it would let guests forge `X-Forwarded-For`).

**Controls.** `X-Forwarded-Host` must equal the application hostname (a middleware on the wrong router
fails closed); `required_access` must equal the stored policy (5.15); verified policy needs guest
networks configured (see below); the generator emits explicit router priorities and warns. Recommended
startup checks: refuse `TRUSTED_PROXIES` that overlap the guest networks.

**[design change]** Verified access must fail closed when no guest networks are configured (spec
section 5: a request outside the configured guest networks is 403). The draft says "with no networks
configured anywhere, the device requirement alone applies", and with `GUEST_INTERFACES` empty the
neighbor lookup covers every interface, so a trusted-LAN machine whose MAC is registered would pass.
Make `passkeys_enabled` require `FORWARD_AUTH_UNTRUSTED_NETWORKS`, and require each application's
`allowed_networks` to lie inside it.

**Residual.** The owner's Traefik and OPNsense configuration is part of the security boundary. Test the
negative cases listed in 5.25 after every change.

### 5.35 Identification on the guest host (consistency issue)

Not in the spec's list, but it affects several entries above. The design says the passkey pages
identify the subject "exactly as `/auth/verify` does", through the existing `_lookup_mac`. They do not
match: `_lookup_mac` (guest pages) searches the ARP table only, by exact string, while `/auth/verify`
uses `NeighborResolver` (ARP and NDP, IPv4-mapped addresses normalized, cached). A dual-stack phone that
reaches the guest host over IPv6 would be "not eligible" for enrollment but recognised by `/auth/verify`.
**[design change]** Use the `NeighborResolver` (and the guest-network check) for every passkey and
`/_guest_auth/*` identification.

## 6. Residual risks, stated plainly

1. **A stolen session cookie opens the door.** Whoever holds a valid `__Host-gwa_session` for the lock
   application and can send requests from the guest network as a device of that person (one registered
   to them, or a spoofed MAC of one) can operate the lock until the session expires or you revoke it.
   The passkey protects the sign-in, not the session that follows it. Keep the lock application's
   absolute lifetime short (minutes to an hour, not 8 hours), set a short idle timeout and
   `reauth_seconds`, and expose only the entities guests actually need. A per-session MAC binding
   (accept the session only from the device that created it) would shrink this further at the cost of
   cross-device use within one session; consider it for the lock app.
2. **MAC spoofing on the guest network is real and easy.** Anyone with the Wi-Fi password can become
   any guest device's MAC. For `standard` and `elevated` applications that is the whole check. For
   verified applications it is one of the two halves an attacker needs; the other half is a session
   cookie or the passkey itself. WPA3-SAE stops passive decryption between guests but not MAC spoofing.
3. **Phone number plus birthday makes you that person's device.** That is how the existing Wi-Fi login
   works. An attacker who knows them gets an elevated device of that person, can request a first
   passkey for them, and can use their stolen session cookie without spoofing. Only your out-of-band
   check before approving stops the first-passkey case.
4. **The application backend sees the session cookie.** Traefik forwards the whole `Cookie` header and
   cannot strip one cookie without a plugin. Home Assistant (and every integration in it) can read the
   token. A compromised Home Assistant could replay it, but only from the guest network as that person's
   device, and a compromised Home Assistant already controls the lock directly. The practical leak to
   avoid is logging: do not enable request-header logging in Home Assistant, Traefik or any proxy.
5. **Long-lived connections outlive revocation.** ForwardAuth checks each new request and the WebSocket
   upgrade only. A dashboard with an open WebSocket keeps working after you revoke the session, the
   credential or the person, until the connection drops. If you need to stop someone right now, block
   their device in OPNsense (or restart the application), then revoke.
6. **The administrator is the last line for enrollment.** Every passkey needs your approval, and the
   confirm code only proves the person you are talking to sees the requesting screen. Confirm identity
   in person or by calling the contact's stored number.
7. **Security depends on deployment configuration.** Firewall rules (IPv4 and IPv6), Traefik routers and
   priorities, no alternate routes to Home Assistant, no NAT reflection, correct `TRUSTED_PROXIES`.
   Code cannot verify these; test them from a guest device.
8. **Restoring an old database backup restores old credentials and sessions.** After a restore, reset
   passkeys for anyone whose access changed since the backup, and revoke all sessions per application.
