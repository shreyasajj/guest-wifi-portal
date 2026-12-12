# Verified elevated access: manual test checklist

The automated tests run the portal against a software authenticator and mocked OPNsense and CardDAV. Section B is also partly automated against a real Traefik container (`tests/integration/test_traefik.py`; items marked below). They can't use a real browser, a real authenticator, your Traefik, your firewall or your Home Assistant. This list covers what is left. Run it once after setting up, and again after changing Traefik or OPNsense rules, updating Traefik, Authelia or HA Guest, or upgrading the portal.

**Never test against real door locks or garage doors.** For the Home Assistant section, build a guest dashboard with a test `input_boolean` and a light, and add the lock only after everything passes.

Set up first: an application `guest-home` (host `guest.home.example`, policy verified elevated, audience selected, session 15 minutes absolute, 5 minutes idle for testing), two test people ("Alice" elevated and granted, "Bob" elevated but not granted), and a third, standard person ("Carol"). Each has at least one registered device. Tick the box and note the date and what you saw.

## A. Passkeys in real browsers and authenticators

For each row: on a registered device of an elevated person, join the guest Wi-Fi, sign in to the portal, take the passkey prompt, approve it in the admin page, then open `https://guest.home.example/` and sign in with the passkey. Expected: the browser shows a native prompt for Face ID, a fingerprint, Windows Hello or a PIN; after it, the dashboard loads.

1. [ ] iPhone, Safari, Face ID. A passkey saved to iCloud Keychain. Name suggested from the device.
2. [ ] iPhone, a second browser (Chrome). Expected: it works, or the portal gives a clear message; note which.
3. [ ] Android phone, Chrome, fingerprint or screen lock.
4. [ ] Mac, Safari or Chrome, Touch ID.
5. [ ] Windows, Edge or Chrome, Windows Hello (PIN is enough).
6. [ ] A hardware security key (FIDO2, with a PIN), on a laptop. Expected: asks for the PIN (user verification is required) and works.
7. [ ] A password manager (Bitwarden, 1Password or similar) offering to save the passkey. Expected: works; the passkey then also works on another device **only if** that device is a registered device of the same person.
8. [ ] Phone as authenticator for a computer (cross-device, QR code and Bluetooth), where the computer is a **registered device** of the person. Expected: works.
9. [ ] The same cross-device flow where the computer is **not** registered to that person (or isn't on the guest Wi-Fi). Expected: the portal refuses (`403`/"can't sign in from this device"); the passkey itself is fine.
10. [ ] A passkey synced to a second phone of the same person that is registered: works there. A second phone of the same person that isn't registered: refused until it signs in to the Wi-Fi and registers.
11. [ ] Cancel the prompt in the browser. Expected: a calm message, no lockout; trying again works.
12. [ ] Request a passkey, approve it in another browser tab of the admin page while the guest page is open. Expected: the guest page notices (reloads within about 15 s) and continues.
13. [ ] The pending guest browser sees the six-digit confirm code. Open the guest manage page from another browser of the same person. Expected: it says a request from another device is waiting, with **no** code.
14. [ ] Enrolling a second passkey requires a passkey check first. Expected: "step-up" prompt, then the new request is pending and needs approval again.

## B. Real Traefik

15. [ ] **Redirect on navigation.** From a registered elevated device without a session, open `https://guest.home.example/` in a browser. Expected: it lands on `wifi.home.example/auth/passkey?tx=...`. With curl: `curl -sSI -H 'Accept: text/html' -H 'Sec-Fetch-Mode: navigate' https://guest.home.example/` gives `302` with `Location: https://guest.home.example/_guest_auth/start?rt=%2F`. *Also checked automatically (`tests/integration/test_traefik.py`, real Traefik 3.6.25 with a stand-in portal): Traefik returns the auth server's `302`, its absolute `Location` and `Set-Cookie` to the client unchanged. The portal's own decision to redirect is covered by the portal tests; your deployment still needs this manual check.*
16. [ ] **`401` on a background request.** `curl -sSI https://guest.home.example/api/ha_guest/states` from the same device: `401`, with `Cache-Control: no-store`, **no** redirect. *Also checked automatically (Traefik part only): a `401`/`403`/`503` from the auth server reaches the client as sent and the application is not called.*
17. [ ] **Callback router priority.** `curl -sSI https://guest.home.example/_guest_auth/logout` returns `200` (the sign-out page), not a redirect and not `401`. (If you had put the callback router at a lower priority, this would loop.) *Also checked automatically (Traefik part only): the generated callback router wins over the application's router, even with a long application path rule, and the request skips ForwardAuth.*
18. [ ] **No middleware on the callback.** In Traefik's dashboard, the router `...-guest-auth` has no verified or Authelia middleware. *Also checked automatically: the generated callback router loads enabled and a callback request makes no ForwardAuth call.*
19. [ ] **Forged headers.** From the guest device, repeat requests with forged `X-Forwarded-For: 192.168.1.5`, `X-Forwarded-Host: other.home.example`, `X-Forwarded-Uri: /_guest_auth/callback`, `X-Guest-Access: verified_elevated`, `X-Guest-Name: Admin` and `Cookie: __Host-gwa_session=<garbage>`. Expected: the same answer as without them (`401`/`302`), never `200`. In the backend's request headers (a test echo service), `X-Guest-Access` and `X-Guest-Name` are absent (the portal sends neither), not yours. *Also checked automatically (Traefik part): forged `X-Forwarded-Host`, `X-Forwarded-Uri`, `X-Forwarded-For` and `X-Guest-*` never reach the auth server or the application as sent; `X-Forwarded-For` is replaced by the real client address. Your own Traefik entry point settings (`forwardedHeaders.trustedIPs`) can change this, so keep the manual check.*
20. [ ] **Trusted LAN.** From a computer on your trusted LAN (not guest), open `https://guest.home.example/`. Expected: `403`, even for a registered device of an elevated person. A request that comes in through the internet or VPN: `403`.
21. [ ] **Unregistered guest.** A phone that joined the Wi-Fi but never signed in: `403` with the link to the portal.
22. [ ] **Standard person.** Carol (standard): `403`, "no permission". Bob (elevated, not granted): `403`.
23. [ ] **Redirect `Location` form.** In the browser's network tab the redirect from the verified middleware has an absolute `Location` and the browser follows it. (The setting `preserveLocationHeader` isn't needed; this confirms it.) *Also checked automatically against Traefik 3.6.25: the auth server's `Location` passes through unchanged.*
24. [ ] **Entrypoints.** `curl -sSI http://guest.home.example/` (port 80) fails or redirects to HTTPS; it never serves the website.
25. [ ] **Traefik down/portal down.** Stop the portal container. Expected: the website is not served (an error), never `200`. Start it again. *Also checked automatically: with the auth server refusing connections Traefik answers `500` and the application is not called.*
26. [ ] **OPNsense unreachable.** Block the portal's API access (or point `OPNSENSE_URL` at nothing) briefly. Expected: `503`; after fixing it, normal again within seconds.
27. [ ] **The access logs.** In the portal log and in Traefik's log, search for a callback `code=` and an invitation `t=` value. Portal: absent. Traefik: note whether it appears; if it does, keep that log private.

## C. Authelia (skip if you don't chain it)

28. [ ] With the chain `ipAllowList`, `authelia`, verified and the guest-network bypass rule: a guest without a session is redirected to the passkey sign-in, not to Authelia.
29. [ ] Remove the bypass rule: the guest is redirected to Authelia's login (the failure mode). Put it back.
30. [ ] Chain order check: swap Authelia after the verified middleware and observe the difference; put the correct order back.
31. [ ] `https://guest.home.example/_guest_auth/logout` is reachable without any Authelia involvement.
32. [ ] With the bypass in place and **no** passkey session, the website content is not served. The bypass doesn't pass the verified middleware.

## D. OPNsense rules, IPv4 and IPv6

Run the tests of [opnsense.md](opnsense.md#test-from-a-guest-device) from the guest device, once on IPv4 and once on IPv6 (a guest device that has a global IPv6 address; check with `ifconfig`/`ipconfig`).

33. [ ] The portal, every protected website through Traefik: reachable on 443 only.
34. [ ] Home Assistant `:8123` by IPv4 and IPv6: not reachable.
35. [ ] The portal's port 8080, backend container ports, Traefik port 80, Home Assistant's normal host name: not reachable or refused.
36. [ ] The admin host `wifi-admin.home.example/admin` from the guest network: `403`/`404`, not the login page.
37. [ ] A guest device that has only an IPv6 address on the guest VLAN is identified (NDP) and can sign in; one in an IPv6 prefix that is **not** in `FORWARD_AUTH_UNTRUSTED_NETWORKS` is not allowed through verified websites. (If your prefix changes, update the setting.)

## E. HA Guest behind the middleware

Use a test dashboard: an `input_boolean`, a light, nothing else. Details in [ha-guest.md](ha-guest.md).

38. [ ] Network tab check. Open the dashboard on a guest device with developer tools. Note every path. Expected: only `/guest`, `/api/ha_guest/...` and `/ha_guest_static/...` (and `/local/...` if you set a background). Write down any other.
39. [ ] Open `https://guest.home.example/guest?t=<token>` with an HA Guest invitation, with no session. Expected: passkey sign-in, then the dashboard loads **with** the invitation.
40. [ ] Open the same link without a passkey session on a device of a person who isn't granted: `403`. A valid invitation alone doesn't open it.
41. [ ] The dashboard updates live (toggle the `input_boolean` in Home Assistant; the dashboard changes within seconds). This uses the event stream; confirm it works through Traefik.
42. [ ] `https://guest.home.example/` (root), `/api/websocket`, `/auth/authorize`, `/api/`, `/lovelace`, `/config`: all `404` (Traefik) even with a valid session. Also `/guest/`, `/guest/..%2Fapi/`, `/api/ha_guest/../websocket`, `/%2e%2e/api/`: none show Home Assistant, only `404`/`401`/`403`. *Also checked automatically (Traefik part only, for the application router): `/_guest_auth/../x`, `//_guest_auth/x`, `/%2e%2e/_guest_auth/callback` and `/guest/..%2f_guest_auth/callback` never reach the application without a ForwardAuth call. The HA Guest path allow-list is not generated or tested here.*
43. [ ] The normal Home Assistant host name and `http://<HA ip>:8123` from the guest Wi-Fi: not reachable (see section D).
44. [ ] Toggle the `input_boolean` from the dashboard: it flips, and **no** second passkey prompt appears (this is the per-session, not per-action, limit).
45. [ ] An invitation created **before** the move (pointing at Home Assistant's own address): doesn't work from the guest network. After **Revoke all guest links**, a new link with the guest URL set to `https://guest.home.example` works.
46. [ ] Home Assistant's `http:` settings: with `use_x_forwarded_for` and `trusted_proxies` set to Traefik only, the dashboard loads from the guest Wi-Fi and its "allowed networks" check behaves as you configured it.
47. [ ] Version recorded: HA Guest ___ (reviewed: 0.9.2). After each HACS update, repeat 38 and 42.

## F. Sessions: expiry and revocation

48. [ ] **Idle expiry.** Wait past the idle time with the page closed; reload. Expected: redirected to sign in again.
49. [ ] **Absolute expiry.** Keep using the dashboard past the absolute lifetime. Expected: a background call returns `401` (the page shows an error), a reload prompts for sign-in.
50. [ ] **Sign out.** `https://guest.home.example/_guest_auth/logout` > Sign out. Expected: the next request needs a sign-in.
51. [ ] **Admin revokes a session.** Admin page > People > Alice's **Passkeys** chip > **Application sessions** > revoke (or the application's **Signed-in sessions** at `/admin/apps/<id>`). Expected: Alice's next request redirects/`401`s at once.
52. [ ] **Revoke all sessions** on the application: every signed-in guest needs to sign in again.
53. [ ] **Revoke a passkey** (the one that signed in): its sessions end at once.
54. [ ] **Reset passkeys** for Alice (on `/admin/people/<uid>/passkeys`; needs an admin sign-in at most `ADMIN_SENSITIVE_REAUTH_SECONDS` old: with an older one the page sends you to sign in again and changes nothing): passkeys and sessions end; Alice keeps her Wi-Fi and her standard and elevated websites; Alice can request a new passkey, shown as a replacement.
55. [ ] **Block Alice / lower her to standard**: the next verified request is `403`. Unblock/re-elevate: her old sessions do **not** come back; she signs in again.
56. [ ] **Remove her grant** or **disable the application**: `403` on the next request.
57. [ ] **Open stream.** With the dashboard open (the live stream running), revoke the session. Note how long until the dashboard stops updating (expected: up to about 5 minutes for HA Guest). The page must ask to sign in on the next reload, and a request made after the revoke is refused. This documents the open-connection limit; it is not a pass/fail.
58. [ ] **Backups.** Make a backup as in [operations.md](operations.md#back-up), restore it on a test copy, and check you can sign in.
59. [ ] **Upgrade keeps the data.** Before the first start of this version: stop the portal, copy the production database (`/data/portal.db` and its `-wal`/`-shm` files) to a test directory, and start the new image against the copy (a second container with the copy mounted at `/data`, on another port, with workers off: `WORKERS_ENABLED=false`). Expected: it starts without errors; the admin page lists the same people, devices, pending approvals, settings and audit log as before; `/auth/verify` gives the same answers for a few known devices (standard, elevated, blocked); the passkey and application pages are empty. Restart it once more: nothing changes. Only then start the new image on the real database. *Also checked automatically (`tests/unit/test_upgrade.py`) with a database in the previous release's schema.*

## G. Home Assistant notification opens the admin page

(Requires the Home Assistant integration for passkey notifications.)

60. [ ] A guest requests a passkey. Expected: a notification arrives on the configured phone with the person's name, the kind, and a single action that opens the admin page for that request.
61. [ ] Opening it (on the LAN or over your VPN) shows `/admin/passkeys/<id>`, after an admin sign-in if needed; it works only from `ADMIN_ALLOWED_NETWORKS`.
62. [ ] The notification has **no** Approve or Deny buttons; nothing in Home Assistant (a service, an event) approves or denies a passkey.
63. [ ] Approve or deny in the admin page: the notification disappears from the phone.
64. [ ] These events appear in Home Assistant (Developer tools > Events), for automations: `guest_wifi_passkey_requested`, `guest_wifi_passkey_approved`, `guest_wifi_passkey_denied`, `guest_wifi_passkey_expired`, `guest_wifi_passkey_cancelled`, `guest_wifi_passkey_revoked`, `guest_wifi_passkeys_reset`, `guest_wifi_app_session_started`, `guest_wifi_app_session_revoked`.

## Record

Date: ______  Portal version/image: ______  Traefik: ______  HA Guest: ______  OPNsense: ______
Failed or not applicable items and what you did about them: ______
