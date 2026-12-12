# Verified elevated access: how it works

This page explains what the portal checks, in which order, and what each party in the chain is allowed to trust. Read it when you want to understand a `403`, a redirect loop or a log line, or when you decide how much to expose behind the middleware. Setup is in [traefik.md](traefik.md); the reasoning behind the design is in [the threat model](../security/passkey-threat-model.md).

## The idea in four rules

1. **A passkey is a second factor, never a replacement for the device.** Every request to a verified website still needs the existing checks: the client is in the guest networks, its IP maps (through OPNsense ARP or NDP) to a registered, unblocked, unrevoked device, and the device's owner has `elevated` access. The passkey session must belong to that same person.
2. **You approve every passkey** in the admin page. Nothing else can: not Home Assistant, not an API token, not a passkey that already exists.
3. **Everything that decides access is read from the database on every request.** A cookie alone never grants anything, and nothing is cached except the IP-to-MAC lookup (`FORWARD_AUTH_NEIGHBOR_CACHE_SECONDS`).
4. **Any failure means no.** A database or OPNsense error is `503`; a misconfigured middleware is `403` plus an error in the log.

## The hosts

| Host | Served by | What it serves |
|---|---|---|
| guest host (`PUBLIC_GUEST_URL`, `wifi.home.example`) | the portal, through Traefik | the guest pages and `/passkeys*`, `/auth/passkey*`. This host is the WebAuthn origin and relying party id |
| admin host (`PUBLIC_ADMIN_URL`) | the portal | the admin pages. LAN only (`ADMIN_ALLOWED_NETWORKS`) |
| each protected website (`guest.home.example`) | Traefik | `/_guest_auth/*` goes to the portal; everything else goes through the verified middleware to the website |
| the portal's internal address | the portal | `/auth/verify`, called only by Traefik |

The passkey is created on the guest host, not on the website's host. Because of that, one passkey serves every protected website, and a website can't ask the guest for a passkey on its own origin.

## What `/auth/verify` checks for a verified website

The middleware address is `.../auth/verify?required_access=verified_elevated&app=<id>`. Both parameters must be present exactly once; any other parameter, a repeat, or an unknown value is `400`. The portal checks, in this order. The first failure ends it:

1. The caller is in `TRUSTED_PROXIES` and sent `X-Forwarded-For`; the client is the rightmost address that is not a trusted proxy. Otherwise `403`.
2. The application `<id>` exists; its policy equals `required_access` (a verified middleware can't be pointed at a weaker application, or the other way round); `X-Forwarded-Host` equals its host name. Any mismatch is `403` and an error in the log ("misconfigured middleware"), because the middleware is on the wrong router.
3. The application is enabled, else `403`.
4. `X-Forwarded-Proto` is `https`, else `403` (misconfigured).
5. Passkeys are enabled (see the README), else `503`.
6. Fetch metadata. If the browser sent `Sec-Fetch-Site`: a state-changing request (anything but GET, HEAD, OPTIONS) from other than `same-origin` or `none` is `403`, and a GET that is not a page navigation from `cross-site` is `403`. This only ever denies.
7. The client address is in the guest networks and, if you listed any, in the application's own networks. Otherwise `403`. **There is no outside-the-guest-networks pass for verified websites**: your trusted LAN gets `403` too.
8. Device and person, exactly as for elevated access: unknown device is `403` with a link to the portal; registered but not elevated, blocked or revoked is `403`.
9. If the application is for **selected** people, the person needs a grant, else `403`.
10. The session cookie `__Host-gwa_session` (from the forwarded `Cookie` header) must name a session that is not revoked, belongs to this application and the application's current generation, belongs to this device's person and the person's current passkey generation, is within its absolute and idle lifetime, was signed in with a passkey that is still approved, and (if the application sets `reauth_seconds`) was authenticated recently enough.
11. Valid: `200`, with nothing about the person (no level, no name). The session's `last_seen_at` is written at most once a minute (or twice per idle lifetime if that is shorter); a failed write is logged and does not deny.
12. No valid session: a page navigation (method GET and `Sec-Fetch-Mode: navigate`, or, when the browser forwarded no `Sec-Fetch-Mode`, an `Accept` that contains `text/html`) gets `302` to `https://<website>/_guest_auth/start?rt=<the original path>`. Anything else gets `401` with `Cache-Control: no-store`. **A request that changes something is never redirected and never replayed after sign-in.** The guest signs in, then repeats the action.

`Accept` and the `Sec-Fetch-*` headers only choose between a redirect and a `401`, or deny; they never grant anything.

For a `standard` or `elevated` website that you registered in the portal, `app=` adds only three checks to the existing behaviour: the application is enabled, its host matches, and (if you listed networks) the client is inside them. Clients outside the guest networks still pass without checks, as they always did, so **"selected people" restricts guests only**. If a LAN client or an internet visitor can reach such a website, the audience setting does not stop them; use the website's own login or an `ipAllowList`.

## The sign-in

```
browser                    Traefik                          portal
GET guest.home.example/x ─▶ forwardAuth ───────────────────▶ /auth/verify  (no session, navigation)
                  ◀─────── 302 https://guest.home.example/_guest_auth/start?rt=%2Fx
GET /_guest_auth/start ───(router straight to the portal)──▶ create sign-in attempt, remember
                  ◀─────── 302 https://wifi.home.example/auth/passkey?tx=T      Set-Cookie: __Host-gwa_state
GET wifi.home.example/auth/passkey?tx=T ─────────────────────▶ "Continue with passkey" page
POST /auth/passkey/options, then navigator.credentials.get(), then POST /auth/passkey/verify
                  ◀─────── {"redirect": "https://guest.home.example/_guest_auth/callback?tx=T&code=C"}
GET /_guest_auth/callback?tx=T&code=C ───────────────────────▶ one-time code + state cookie + full recheck
                  ◀─────── 303 /x      Set-Cookie: __Host-gwa_session=<token>
GET guest.home.example/x ──▶ forwardAuth ───────────────────▶ 200
```

Key properties:

- The passkey ceremony happens on the guest host. The device must be the one the portal identifies from its IP; the passkey must be an approved passkey of that device's owner.
- The one-time code (32 random bytes, only its hash is stored) lives `AUTH_CODE_SECONDS`, is usable once, and works only together with the state cookie that the same browser received at `/_guest_auth/start`. Someone who sees the callback URL elsewhere can't use it.
- The callback repeats every device and person check and then creates the session. A session that the browser presented for the same website is replaced (rotated).
- `__Host-gwa_session` and `__Host-gwa_state` are `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, with no `Domain`, so each belongs to exactly one website host. Only a hash of the session token is stored.
- `/_guest_auth/*` never reads or sets the portal's own guest cookie, sends `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and answers `404` unless the `Host` header (never `X-Forwarded-Host`) is the host of an enabled verified application and the caller is a trusted proxy.
- The return path after sign-in must be a plain relative path: it starts with `/`, not `//`, with no backslash, control characters, `.` or `..` segments or double encoding, at most 2000 characters, not under `/_guest_auth/`, and under one of the application's allowed return prefixes (default `/`, matched on path-segment boundaries). Anything else returns to `/`.
- Sign out: `GET /_guest_auth/logout` shows a button; `POST` revokes the session in that browser.

## Who is trusted with what

| Party | Trusted to | Not trusted to |
|---|---|---|
| Traefik (a `TRUSTED_PROXIES` peer) | report the client address (`X-Forwarded-For`), and on `/auth/verify` the `X-Forwarded-Host`, `-Uri`, `-Method`, `-Proto` and the forwarded cookie and fetch headers | nothing else; the application id comes only from the middleware address |
| the guest's browser | nothing | every header, cookie value and URL parameter is checked against the database; `Sec-Fetch-*` and `Accept` can only deny or choose redirect versus `401` |
| the guest's device identity | a MAC found in OPNsense ARP/NDP for the source IP identifies a registered device | **MAC spoofing on the guest Wi-Fi is possible**; that is why verified websites also need the passkey session |
| the application backend (Home Assistant, ...) | receives **the session cookie**; no name and no level | see below |

### What the backend sees

Traefik forwards the whole `Cookie` header to the backend; without a plugin it can't remove one cookie. So **the website's backend can read the session cookie**. That is limited in what it allows: the cookie is valid only for that one website, only from a device registered to that person on the guest network (the person and device are re-checked on every request), and only until it expires or you revoke it. It does not let anyone sign in to other websites or enroll a passkey. Two consequences:

- Don't log request headers or cookies in the backend, in Traefik, or in any proxy in between.
- **The backend must be reachable only through Traefik.** If a guest can reach the backend directly (an extra published port, another proxy, the normal Home Assistant host name) the middleware is skipped entirely. See [opnsense.md](opnsense.md).

The portal's answer carries no `X-Guest-Access` and no `X-Guest-Name`: the person's name and level never pass through Traefik (an app that needs them asks `/auth/lookup`). The middleware still lists both in `authResponseHeaders`: Traefik's documentation says headers listed there replace conflicting headers of the incoming request ([source](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/)), so a guest can't pre-set them and the backend receives neither. Keep both in the list, and don't read any `X-Guest-*` header as proof of anything.

## Lifecycle: what ends a session

| Event | Effect |
|---|---|
| session absolute or idle lifetime reached | the next request needs a sign-in |
| the guest signs out | that session is revoked |
| you revoke a session, or **Revoke all sessions** of an application | those sessions end |
| a passkey is revoked | the sessions it created end |
| **Reset passkeys** | every passkey, request and session of the person ends, and enrollment starts over |
| the person is blocked or lowered to standard | sessions end, pending requests are cancelled; approved passkeys are kept but unusable until the person is elevated again |
| a device is revoked or blocked | sessions created from that device end |
| the application is disabled, its policy, host or audience is changed, or a grant is removed | sessions end |
| the person disappears (last device removed) | their passkeys, grants and sessions are deleted |
| contact sync from Nextcloud | touches none of this |

Revocation is also enforced on every request, so nothing comes back to life later when a person is promoted, unblocked or re-granted.

**An open WebSocket or stream is the exception.** ForwardAuth runs when a request or an upgrade starts. A connection that is already open keeps working after the revocation. See [traefik.md](traefik.md#long-lived-connections).

## Passkey lifecycle in short

- Only an elevated, unblocked person on a registered device can ask for a passkey. The request is created `pending`, with a confirm code that only the requesting browser shows.
- You approve or deny it in the admin page. Approving a first or replacement passkey cancels the person's other pending first or replacement requests.
- A pending request expires after `PASSKEY_PENDING_TTL_SECONDS`.
- Adding a further passkey needs a passkey check by the guest first (the manage page "step-up", `PASSKEY_STEPUP_SECONDS`), and your approval again.
- A passkey whose signature counter goes backwards is refused and logged as `passkey_counter_regression` for you to judge. Counters that stay at 0 (synced passkeys) are accepted.
- If a person had passkeys and loses them all, they can't enroll again alone. Only **Reset passkeys** in the admin page reopens enrollment.
