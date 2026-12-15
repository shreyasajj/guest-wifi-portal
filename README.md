# Guest Wi‑Fi Portal

A self-hosted login page for the guest Wi‑Fi. Guests sign in with their phone number and birth date, which are checked against your Nextcloud contacts. The portal then lets their device in through the OPNsense API and tracks who is home. Home Assistant gets live updates and actionable approval notifications.

<p align="center">
  <img src="docs/screenshots/guest-login.png" width="190" alt="Guest sign-in: phone number and birth date">
  <img src="docs/screenshots/guest-device.png" width="190" alt="Choosing the device type after sign-in">
  <img src="docs/screenshots/guest-waiting.png" width="190" alt="Waiting for the host to approve">
  <img src="docs/screenshots/guest-done.png" width="190" alt="Signed in and connected">
</p>

<p align="center">
  <img src="docs/screenshots/admin-dashboard.png" width="780" alt="Admin overview with a pending approval, counts and live activity">
</p>

<details>
<summary><b>More screenshots</b>: admin pages, the one-phone prompt, light mode</summary>

**People:** home/away from each person's tracked phone (★), with revoke and unblock.

<img src="docs/screenshots/admin-people.png" width="780" alt="People page">

**Devices:** every granted MAC with owner, IP, first/last seen and online status. `private` marks a randomized MAC.

<img src="docs/screenshots/admin-devices.png" width="780" alt="Devices page">

**Unidentified:** MACs allowed in OPNsense or holding a session that the portal doesn't know, with Adopt and Remove.

<img src="docs/screenshots/admin-unidentified.png" width="780" alt="Unidentified devices page">

**Audit log:** sign-ins, failures (phone numbers masked), approvals, revocations and CardDAV writes.

<img src="docs/screenshots/admin-audit.png" width="780" alt="Audit log page">

**Admin sign-in** and the guest page in **light mode** (it follows the device setting):

<p>
  <img src="docs/screenshots/admin-login.png" width="520" alt="Admin sign-in">
  <img src="docs/screenshots/guest-login-light.png" width="150" alt="Guest sign-in in light mode">
</p>

</details>

All names, numbers and addresses in the screenshots are made-up demo data.

```
app/             FastAPI app: guest pages, admin UI, REST + SSE API, background workers
tests/           unit/ (100% coverage), component/ and integration/ (Docker image) tests
deploy/          auto-update timer for the server
docs/            screenshots, verified-access guides, security notes, design and threat model
scripts/         demo server and screenshot generator
.github/         CI from the shared shreyasajj/ci workflows: lint, tests, coverage, image on GHCR per release
docker-compose.yml
.env.example
```

The Home Assistant integration lives in its own repo, [ha-guest-wifi-portal](https://github.com/shreyasajj/ha-guest-wifi-portal), because HACS needs `custom_components/` at a repo root.

## Contents

1. [How it works](#how-it-works)
   - [Guests who aren't in your contacts](#guests-who-arent-in-your-contacts)
   - [Auto-approve for a while](#auto-approve-for-a-while)
2. [Network design](#network-design)
3. [OPNsense setup](#opnsense-setup)
4. [UniFi SSID setup](#unifi-ssid-setup)
5. [Nextcloud app password](#nextcloud-app-password)
6. [Reverse proxy and client identification](#reverse-proxy-and-client-identification)
7. [Traefik ForwardAuth: standard and elevated access](#traefik-forwardauth-standard-and-elevated-access)
   - [Guest lookup for trusted apps](#guest-lookup-for-trusted-apps-authlookup)
8. [Passkeys and verified elevated access](#passkeys-and-verified-elevated-access)
9. [Run the portal](#run-the-portal)
   - [GitHub, CI and automatic deploys](#github-ci-and-automatic-deploys)
10. [Admin sign-in with Authelia](#admin-sign-in-with-authelia)
11. [Home Assistant](#home-assistant)
12. [MAC randomization: what to tell guests](#mac-randomization-what-to-tell-guests)
13. [OPNsense API endpoints used](#opnsense-api-endpoints-used)
14. [Portal API](#portal-api)
15. [Security notes](#security-notes)
16. [Development and tests](#development-and-tests)

---

## How it works

1. A guest joins the **HomeNet Guest** SSID (WPA2/WPA3 password). They get **internet only**.
2. They open `https://wifi.home.example`. Phones can offer this page automatically; see [DHCP option 114](#optional-sign-in-prompt-dhcp-option-114).
3. They enter a phone number and birth date. The portal looks up their MAC in the OPNsense ARP table and checks the details against your Nextcloud address book:

   | Contacts whose phone matches | Result |
   |---|---|
   | any of them has a matching birthday | signed in |
   | some have a birthday, none match | rejected (never offered approval) |
   | none of them has a birthday | **waiting for approval** (admin UI or phone notification) |
   | none | asked for their name, then **waiting for approval**; approving adds them to your contacts (see [Guests who aren't in your contacts](#guests-who-arent-in-your-contacts)) |

   Guests only ever see a generic message, never which case applied. The one exception is a number that isn't in your contacts: the guest is asked for their name, so they can tell the number is unknown. Set `UNKNOWN_NUMBER_REQUESTS=false` to reject such numbers with the generic message instead.

   A guest stays on the step they have to finish. While they are waiting for you, every guest page takes them back to the waiting page; while they are entering their name, back to the name page; after they are let in, back to the device page. A denial or an expired request ends this, and they can start again.
4. The page guesses the device from the browser and preselects it: phones get **Phone**; iPads, other tablets and computers get **Other**. It also prefills the device name as first name and device, such as "Maya iPhone" or "Maya iPad". The guest can change either before continuing. Each person has **one** tracked phone, and it drives their home/away status. Registering a new phone makes it the tracked one automatically; the old phone becomes **Other** and keeps its access.
5. The MAC goes into the captive portal zone's allowed MACs and/or the `GUEST_AUTH_MACS` alias. Your firewall rules give that alias the extra access you choose.
6. Background workers track presence, reconcile OPNsense with the database, expire approvals, and push events to Home Assistant.

### Guests who aren't in your contacts

When someone enters a phone number that isn't in your address book (and `UNKNOWN_NUMBER_REQUESTS` is `true`, the default):

1. The portal asks for their first and last name. A **Wrong number? Start over** link takes them back if they mistyped it.
2. You get an approval request, on the dashboard and as a phone notification through Home Assistant. It shows a **Not in contacts** label, the name, the phone number, the birth date they entered and the device.
3. **Approve and add to contacts** creates a contact in Nextcloud with their name, the phone number (mobile), the birthday and the note "Added by the guest Wi‑Fi portal". The guest then picks the device type as usual. Next time they sign in with their number and birthday directly. **Deny** shows them "Couldn't connect, try again later."
4. If someone added that number to your contacts before you approved, no second contact is created: the guest is linked to the existing one, and the audit log flags it for review so you can check it is the right person.
5. If Nextcloud can't create the contact, the guest keeps waiting and you see an error reference. Try again once Nextcloud is reachable.

An unknown number counts as a failed attempt for the sign-in rate limit, so nobody can try numbers one after another to find out who is in your contacts. "Approve without saving birthday" isn't offered for these requests: the guest needs a contact to be let in.

### Auto-approve for a while

Expecting a party? In the **Pending approvals** panel of the dashboard, turn on auto-approve for 1 hour, 1 day, 1 week or any number of hours, days or weeks (at most `AUTO_APPROVE_MAX_HOURS`, 30 days by default). Choose who it covers:

- **Everyone waiting** (default): contacts without a birthday and numbers that aren't in your contacts.
- **Unknown numbers only.**
- **Contacts without a birthday only.**

While it is on, the panel shows until when and for whom, with a **Turn off** button. Choosing another length or scope replaces the current setting. Turning it on also approves everyone already waiting who is covered.

Covered guests skip the waiting page: the request is approved at once, exactly as if you had pressed Approve (birthday saved, or contact created; with several matching contacts the birthday goes to the first one and the audit log flags it for review). You get no "someone is waiting" notification for these, but the activity feed and Home Assistant see the decision, marked `auto_approve`. If an automatic approval fails (for example Nextcloud is down), the guest waits for you as usual and you are notified.

Auto-approve still never lets in a wrong birthday for a known contact, a blocked person or a blocked device. The setting is kept in the database, so it survives a restart, and it ends on its own when the time is up. Every change is in the audit log.

---

## Network design

The spec asks for two tiers on the same SSID:

| | Internet | Portal | LAN, other VLANs, Nextcloud, reverse proxy, TV | Extra resources you grant |
|---|---|---|---|---|
| Not signed in | ✅ | ✅ | ❌ | ❌ |
| Signed in | ✅ | ✅ | ❌ | ✅ |

The OPNsense captive portal can't do this out of the box. Its automatic rules (see `captiveportal_auto_rules()` in `src/etc/inc/plugins.inc.d/captiveportal.inc`) redirect and **block all traffic** from clients not in the zone. That would take internet away from guests who haven't signed in. So the recommended setup is **`ACCESS_MODE=both`**:

- The **captive portal zone** stays on the guest interface with **Disable firewall rules** ticked. OPNsense still tracks allowed MACs and sessions (the portal uses them for disconnecting and reconciling), but it no longer blocks anything.
- A **MAC-type firewall alias `GUEST_AUTH_MACS`** holds every authorized device. Your own guest-interface rules use it as the source for "extra access" rules.

Other modes:

- `ACCESS_MODE=alias` uses only the alias and leaves the captive portal out entirely.
- `ACCESS_MODE=zone` is the classic captive portal: no internet until sign-in. Leave **Disable firewall rules** unticked and use a [custom template](#if-you-use-access_modezone-with-blocking) that redirects to the portal.

Example addressing used below: guest VLAN 20 = `10.0.20.0/24` on interface **GUEST** (`vlan0.20`), LAN `192.168.1.0/24`, reverse proxy `192.168.1.20`, portal container on `192.168.1.20:8080`.

---

## OPNsense setup

### 1. Guest interface and DHCP

1. **Interfaces > Devices > VLAN**: create VLAN 20 on the trunk port to your UniFi APs. Assign it as **GUEST** with `10.0.20.1/24`.
2. DHCP on GUEST. Any of the three servers works; set `DHCP_BACKEND` to match:
   - **Kea**: `DHCP_BACKEND=kea` (Services > Kea DHCP > Kea DHCPv4, subnet `10.0.20.0/24`)
   - **Dnsmasq**: `DHCP_BACKEND=dnsmasq` (Services > Dnsmasq DNS & DHCP, a DHCP range on GUEST)
   - **ISC** (os-isc-dhcp plugin): `DHCP_BACKEND=isc`

   Short leases (1 hour) make the DHCP presence signal more useful.
3. Find the interface's device name (e.g. `vlan0.20`) in **Interfaces > Diagnostics > ARP Table**, "Interface" column. Put it in `GUEST_INTERFACES`.

### 2. Aliases (Firewall > Aliases)

| Name | Type | Content |
|---|---|---|
| `GUEST_AUTH_MACS` | **MAC address** | leave empty; the portal manages it |
| `PRIVATE_NETS` | Network(s) | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fd00::/8` |
| `GUEST_EXTRA` | Host(s)/Network(s) | whatever signed-in guests may reach, e.g. the TV `192.168.1.50`, a Chromecast, a printer |
| `PORTAL_PROXY` | Host(s) | `192.168.1.20` (your reverse proxy) |

OPNsense resolves MAC aliases to IPs through the ARP/NDP tables. The portal calls `firewall/alias/reconfigure` after every change. To pick up IP changes faster, lower **Firewall > Settings > Advanced > Aliases Resolve Interval** to `60`.

### 3. Captive portal zone (Services > Captive Portal > Administration)

Add a zone:

- **Enabled**: ✓
- **Interfaces**: GUEST
- **Disable firewall rules**: ✓ (required for "internet before sign-in"; see [Network design](#network-design))
- **Authenticate using**: leave empty (the portal does the authentication)
- **Idle timeout / Hard timeout**: `0`
- **Allowed MAC addresses**: leave empty; the portal manages it
- Note the **Zone ID** in the zone list (normally `0`) and set `OPNSENSE_ZONE_ID`.

### 4. Firewall rules on GUEST (Firewall > Rules > GUEST), top to bottom

| # | Action | Proto | Source | Destination | Port | Purpose |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | GUEST net | GUEST address | 53 | DNS |
| 2 | Pass | TCP | GUEST net | `PORTAL_PROXY` | 443 | reach the portal through the reverse proxy |
| 3 | Pass | any | `GUEST_AUTH_MACS` | `GUEST_EXTRA` | any | extra access for signed-in devices |
| 4 | Block | any | GUEST net | This Firewall | any | no GUI/SSH on the router |
| 5 | Block | any | GUEST net | `PRIVATE_NETS` | any | no LAN, other VLANs, Nextcloud, other proxy vhosts |
| 6 | Pass | any | GUEST net | any | any | internet |

Rule 2 makes the reverse proxy reachable, but only on 443. Rule 5 blocks every other internal target. On the proxy, only route the guest hostname (`wifi.home.example`) to the portal. Guests can reach your other vhosts' TCP port, so make sure those vhosts don't answer requests coming from `10.0.20.0/24` (see [Reverse proxy](#reverse-proxy-and-client-identification)).

**DNS:** guests must resolve `wifi.home.example` to `192.168.1.20`. Add a host override in **Services > Unbound DNS > Overrides**, or use public DNS if the name already points there.

### 5. API user and key

1. **System > Access > Groups**: create the group `guest-portal-api` with these privileges. Search for the exact names below in the privilege list:

   | Privilege | Needed for |
   |---|---|
   | **Services: Captive Portal** | zone settings, sessions, service reconfigure (always) |
   | **Diagnostics: ARP Table** | IP → MAC at sign-in, presence (always) |
   | **Services: DHCP: Kea(v4)** | `DHCP_BACKEND=kea` |
   | **Services: Dnsmasq DNS/DHCP: Settings** | `DHCP_BACKEND=dnsmasq` |
   | **Services: ISC DHCPv4: Leases** | `DHCP_BACKEND=isc` |
   | **Firewall: Alias: Edit** | `ACCESS_MODE=alias` or `both`, or a configured blocked-MAC alias |
2. **System > Access > Users**: create the user `guest-portal` with a random password and the group above. Under **API keys**, click **+** and save the downloaded `key`/`secret` as `OPNSENSE_KEY`/`OPNSENSE_SECRET`.
3. If the portal logs `HTTP 403 Forbidden` for an endpoint, the API user is missing the privilege for it. Find the endpoint in the table above or the [endpoint table](#opnsense-api-endpoints-used) and add the matching privilege. The OPNsense log (**System > Log Files > General**) names the refused URL and user.

   OPNsense checks privileges against the literal URL. In 25.7 the privilege patterns changed from camelCase to snake_case (e.g. `getArp*` became `get_arp*`). The portal calls the snake_case names and retries the old camelCase name once on a 403, so it works on both. Portal versions up to 0.1.3 called `getArp` and got a 403 on 25.7+ even with **Diagnostics: ARP Table** granted.

### Optional: sign-in prompt (DHCP option 114)

Guests have internet before signing in, so phones won't detect a captive portal by themselves. The portal implements the RFC 8908 Captive Portal API at `https://wifi.home.example/captive-portal`. It returns `{"captive": true}` until the device is registered. Hand that URL out as **DHCP option 114**:

- **Kea**: Services > Kea DHCP > Kea DHCPv4 > subnet > Options: add `v4-captive-portal` (option 114) = `https://wifi.home.example/captive-portal`
- **Dnsmasq**: Services > Dnsmasq > DHCP options: option `114`, value `https://wifi.home.example/captive-portal`
- **ISC**: Services > ISC DHCPv4 > GUEST > Additional options: number `114`, type `string`, same value

iOS 14+ and Android 11+ then show "Sign in to network" until the device is registered. The URL must be HTTPS with a valid certificate. Otherwise, print a QR code with the URL next to the Wi‑Fi password.

### If you use `ACCESS_MODE=zone` with blocking

Leave **Disable firewall rules** unticked and put the portal server's IP in the zone's **Allowed addresses**, so unauthenticated clients can reach it. Then upload a template whose `index.html` just redirects:

```html
<!doctype html><meta http-equiv="refresh" content="0;url=https://wifi.home.example/">
```

---

## UniFi SSID setup

1. **Settings > Networks > New virtual network**: name it `Guest`, router **Third-party gateway**, VLAN ID **20**.
2. **Settings > WiFi > Create New**:
   - Name: `HomeNet Guest`
   - Network: **Guest** (VLAN 20)
   - Security: **WPA2/WPA3** with a password
   - **Client Device Isolation**: on (guests can't reach each other)
   - **Don't** enable UniFi's *Hotspot / Guest portal*. OPNsense and this app do that job.
3. Optional: in **Hotspot > Landing page**, leave everything off.

---

## Nextcloud app password

1. In Nextcloud, go to **Personal settings > Security > Devices & sessions**, enter `guest-wifi-portal` and click **Create new app password**.
2. Put the username in `CARDDAV_USER` and the generated password in `CARDDAV_PASSWORD`.
3. Copy the address book URL from **Contacts > Settings (bottom left) > ⋯ next to the address book > Copy link**. It looks like `https://cloud.example.com/remote.php/dav/addressbooks/users/alice/contacts/`. Put it in `CARDDAV_URL`.

The portal reads the whole book with one CardDAV `REPORT`, caches it for `CONTACT_CACHE_SECONDS`, and refetches on a cache miss, at most every `CONTACT_MIN_REFRESH_SECONDS`. Phone numbers are compared in E.164 format. Numbers without a country code are read with `PHONE_DEFAULT_REGION`. Birthdays in `YYYY-MM-DD`, `YYYYMMDD` and year-less `--MMDD` (including Apple's `1604-MM-DD`) are understood.

Approving a guest who isn't in your contacts creates a vCard 3.0 contact (name, mobile number, birthday and a note) with a `PUT` to `<address book>/<new uuid>.vcf` and `If-None-Match: *`, so an existing card is never overwritten. The app password therefore needs write access to the address book, which a normal app password has.

Approving a request **with** "save birthday" writes `BDAY:YYYY-MM-DD` with `If-Match: <etag>`. If someone edited the card in between, the portal refetches it and retries once. If that fails too, the guest still gets in and the admin UI shows the error.

---

## Reverse proxy and client identification

**Chosen setup: your reverse proxy in front, with X-Forwarded-For trusted only from the proxy's IP.**

The portal needs each guest's real IP to find their MAC in the ARP table. Guest-to-proxy traffic is **routed** by OPNsense, not NAT'd: inter-VLAN traffic isn't masqueraded by default. So the proxy sees the guest's `10.0.20.x` address and passes it on in `X-Forwarded-For`. The portal:

- runs uvicorn with `--no-proxy-headers`, so it does its own header handling
- reads `X-Forwarded-For` **only** when the TCP peer is in `TRUSTED_PROXIES`
- walks the header right to left and skips trusted hops. A guest who sends a fake `X-Forwarded-For` only adds entries to the left, and those are ignored.

This keeps TLS, certificates and hostnames in one place (your proxy), and it doesn't require putting a container on the guest VLAN. If you ever drop the proxy, leave `TRUSTED_PROXIES` empty. The portal then uses the socket address directly, which works as long as nothing NATs between the VLANs.

Static asset URLs use same-origin paths, so fonts, stylesheets and scripts load over HTTPS when TLS terminates at Traefik or another reverse proxy, even though the proxy connects to the app over HTTP. Keep the existing Content Security Policy; no extra HTTP origins need to be allowed.

Use **two hostnames**:

| Hostname | Who | Proxy to |
|---|---|---|
| `wifi.home.example` | guests | `http://192.168.1.20:8080` (block `/admin` and `/api` here) |
| `wifi-admin.home.example` | LAN only | `http://192.168.1.20:8080` |

The app also refuses `/admin` and `/api` unless the client IP is in `ADMIN_ALLOWED_NETWORKS`.

<details><summary>nginx</summary>

```nginx
server {
  server_name wifi.home.example;
  listen 443 ssl http2;
  location ~ ^/(admin|api)(/|$) { return 404; }
  location / {
    proxy_pass http://192.168.1.20:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, don't append
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
server {
  server_name wifi-admin.home.example;
  listen 443 ssl http2;
  allow 192.168.1.0/24; deny all;
  location / {
    proxy_pass http://192.168.1.20:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_buffering off;                             # live updates (SSE)
    proxy_read_timeout 1h;
  }
}
```
</details>

<details><summary>Caddy</summary>

```caddy
wifi.home.example {
  @private path /admin* /api*
  respond @private 404
  reverse_proxy 192.168.1.20:8080
}
wifi-admin.home.example {
  @lan remote_ip 192.168.1.0/24
  handle @lan {
    reverse_proxy 192.168.1.20:8080 { flush_interval -1 }
  }
  respond 403
}
```
Caddy sets `X-Forwarded-For` itself. Don't add the guest network to Caddy's `trusted_proxies`.
</details>

<details><summary>Traefik</summary>

Use two routers with a `Host()` rule each. Add an `ipAllowList` middleware (`192.168.1.0/24`) to the admin router, and a `PathPrefix(/admin, /api)` router that returns 404 on the guest host. Keep `forwardedHeaders.insecure=false` on the entrypoint.
</details>

---

## Traefik ForwardAuth: standard and elevated access

The portal can also decide which of your **websites** a guest device may open. Only clients from the networks in `FORWARD_AUTH_UNTRUSTED_NETWORKS` (your guest VLAN) are checked; everyone else passes. Traefik asks `GET /auth/verify` before every request to a protected router; the portal finds the device from its IP (ARP for IPv4, NDP for IPv6, guest interfaces only) and answers `200` with the body `ok` (let it through) or `403` (Traefik shows the portal's answer to the guest).

> **Breaking change:** `/auth/verify` no longer sends `X-Guest-Access` or `X-Guest-Name` on any answer. You may keep them in Traefik's `authResponseHeaders` (the generated configuration for protected applications does): Traefik then deletes any copy a client sends, and passes none on. If an app needs the guest's name or level, use [`/auth/lookup`](#guest-lookup-for-trusted-apps-authlookup) instead.

### Three kinds of access

| | Who | What it gives |
|---|---|---|
| **Standard** | every signed-in person (the default) | sites behind the `guest-wifi-auth` middleware |
| **Elevated** | people you pick in the dashboard | standard sites **and** sites behind `guest-wifi-elevated-auth` |
| **Administrative** | you, through the admin sign-in, OIDC or LAN rules | the portal's `/admin`, OPNsense, Traefik and so on. **Elevated never grants this.** |

Elevated access belongs to a **person**, not a device: all their registered devices have it, including ones they register later, and it is taken away from all of them together. A device with no owner is never more than standard.

| Client | `required_access=standard` | `required_access=elevated` |
|---|---|---|
| Unknown or not signed in | 403 | 403 |
| Registered, standard | 200 | 403 |
| Registered, elevated | 200 | 200 |
| Revoked device | 403 | 403 |
| Blocked device (dashboard or blocked alias) | 403 | 403 |
| Device of a blocked person (even if elevated) | 403 | 403 |
| Client **outside** `FORWARD_AUTH_UNTRUSTED_NETWORKS` (LAN, internet, ...) | 200 | 200 |

A registered guest without elevated access gets `403` with *"Your device is registered, but you do not have permission to access this service. Contact the network administrator if you need additional access."* and no link to the portal, since signing in again changes nothing. An unknown device gets a `403` that links to `PUBLIC_GUEST_URL` (a link, never a redirect, so there is no redirect loop and nothing to abuse as an open redirect). If OPNsense or the database can't be reached, the answer is `503`: access is denied, never assumed.

### Granting and revoking elevated access

**People** in the dashboard shows a **Standard** or **Elevated** badge per person (and on their devices under **Devices**). **Grant elevated** and **Revoke elevated** ask for confirmation first; the filter above the table shows only elevated (or only standard) people. Every change is in the audit log as `access_level_changed`, with the admin, the person, the old and the new level, and the time, and it is pushed as a `person_access_changed` event, so open dashboards refresh.

Revoking elevated access leaves standard access in place. Blocking a person keeps their level on record but denies everything until you unblock them. If a person is removed (their last device was revoked or expired), they start at standard when they sign in again. Guests can't raise their own level: the sign-in forms and guest pages have no such field, and contact sync and reconciliation never change it.

Over the API, `GET /api/people` and `GET /api/devices` include `access_level`; changing it (`PUT /api/people/{uid}/access`) needs a token from `API_ACCESS_ADMIN_TOKENS`. The Home Assistant tokens in `API_TOKENS` can read the level but get `403` on a change.

### Changes apply on the next request

The level, blocks and revocations are read from the database on **every** check, and nothing caches a decision. A grant or revoke works on the guest's next request: no new sign-in, reconnect, browser restart, or Traefik or portal restart. Only the IP → MAC neighbor table is reused, for `FORWARD_AUTH_NEIGHBOR_CACHE_SECONDS` (5 s by default), so a page with fifty assets costs one OPNsense call. If OPNsense can't be reached, checks from untrusted networks are denied (`503`) for the same window without asking again, so an outage doesn't stall every page load.

Limits: ForwardAuth runs once per HTTP request. A WebSocket, a stream or a long download that was already allowed keeps going until it closes; a phone app holding a long-lived connection may keep working until it reconnects. If that matters, restart the service or have it end sessions on its own. Changing someone's level doesn't touch OPNsense, so their firewall states and internet access are unaffected. Blocks are different: they also clear firewall states (see [Internet blocking](#internet-blocking-when-guests-have-internet-before-sign-in)).

### Guest lookup for trusted apps (`/auth/lookup`)

Some apps on your network want to know who a guest is, for example a TV app that greets the guest by name. `GET /auth/lookup?ip=<address>` tells a trusted app the name and access level of the guest behind an address. It decides exactly as a standard `/auth/verify` check for that address does, and it grants nothing: the name is display text.

It is **off by default** (`404`). It turns on only when both settings are set:

- `GUEST_LOOKUP_TOKENS`: comma list of bearer tokens, plain or `sha256:<hex>`. Make one the same way as for `API_TOKENS`: `python -m app.hashtoken` (see [API tokens](#api-tokens-keep-only-the-hash-in-env)), keep the `sha256:...` line in `.env` and give the app the token.
- `GUEST_LOOKUP_NETWORKS`: comma list of networks the caller must connect from, for example the app's own address `192.168.1.50/32`. This is the TCP peer address; forwarding headers are never read. If the app reaches the portal through a reverse proxy, the portal sees the proxy's address, so have the app call the portal directly.

The request is `GET /auth/lookup?ip=<address>` with `Authorization: Bearer <token>`. `ip` must be the only parameter, given once, as an IPv4 or IPv6 address. All answers are JSON with `Cache-Control: no-store`.

| Answer | Meaning |
|---|---|
| `200 {"allowed": true, "access": "standard" or "elevated", "name": "Maya Chen"}` | A registered device with an owner |
| `200 {"allowed": true, "access": "standard", "name": null}` | A registered device without an owner, or whose owner's name is blank |
| `200 {"allowed": true, "access": "outside-untrusted-networks", "name": null}` | The address is outside `FORWARD_AUTH_UNTRUSTED_NETWORKS`; no device is looked up |
| `200 {"allowed": false}` | An unknown, revoked or blocked device; no reason is given |
| `400` | `ip` is missing, repeated, not an IPv4 or IPv6 address, or any other parameter is present |
| `401` | The token is missing or wrong |
| `403` | The caller is not in `GUEST_LOOKUP_NETWORKS` |
| `404` | The endpoint is off |
| `503` | The neighbour lookup or the database failed |

The name is the owner's display name (as it comes from your address book), whitespace collapsed, at most 100 characters, as plain UTF-8 JSON text. It is never written to a log. The device's own nickname and DHCP host name are never sent: the guest or the device chooses those. The answer is read from the database on every call, so a revoked or blocked device stops being allowed at once.

The token lists are separate. A lookup token gets `401` on `/api/*`, and tokens from `API_TOKENS` or `API_ACCESS_ADMIN_TOKENS` get `401` on `/auth/lookup`.

```sh
curl -H "Authorization: Bearer $LOOKUP_TOKEN" \
  "http://192.168.1.20:8080/auth/lookup?ip=10.0.20.57"
# {"allowed":true,"access":"standard","name":"Maya Chen"}
```

### Traefik configuration

The level comes **only** from the query string in the middleware's `address`. Traefik calls that URL as-is: the original request's path and query only arrive in `X-Forwarded-Uri`, which the portal ignores, as it ignores cookies, sessions and every other client header. A missing, repeated, misspelled or unknown parameter (`required_access=admin`, `required_acess=elevated`, `required_access=elevated&x=1`) is rejected with `400`. It never falls back to standard. No parameter at all (`/auth/verify`) means standard.

The portal only answers checks that come from `TRUSTED_PROXIES` **with** an `X-Forwarded-For` header, and takes the right-most untrusted hop as the client, so a guest's own `X-Forwarded-For` entries are ignored. Set `trustForwardHeader: false`: Traefik then drops incoming `X-Forwarded-*` and sends only the address it sees. Keep the entrypoint's `forwardedHeaders.insecure` false and never list the guest network in `forwardedHeaders.trustedIPs`. `authRequestHeaders` limits what Traefik copies to the portal; the `X-Forwarded-*` headers are always added.

File provider (`dynamic.yml`):

```yaml
http:
  middlewares:
    guest-wifi-auth:
      forwardAuth:
        address: "http://guest-wifi-portal:8080/auth/verify?required_access=standard"
        trustForwardHeader: false
        authRequestHeaders: ["User-Agent"]   # keep the guest's cookies and tokens away from the portal
    guest-wifi-elevated-auth:
      forwardAuth:
        address: "http://guest-wifi-portal:8080/auth/verify?required_access=elevated"
        trustForwardHeader: false
        authRequestHeaders: ["User-Agent"]

  routers:
    cloud:
      rule: "Host(`cloud.example.com`)"
      entryPoints: ["websecure"]
      middlewares: ["guest-wifi-auth"]
      service: nextcloud
      tls: {}
    immich:
      rule: "Host(`immich.example.com`)"
      entryPoints: ["websecure"]
      middlewares: ["guest-wifi-auth"]
      service: immich
      tls: {}
    private:
      rule: "Host(`private.example.com`)"
      entryPoints: ["websecure"]
      middlewares: ["guest-wifi-elevated-auth"]
      service: private
      tls: {}
    media-admin:                            # elevated AND the app's own login
      rule: "Host(`media-admin.example.com`)"
      entryPoints: ["websecure"]
      middlewares: ["guest-wifi-elevated-auth"]
      service: media-admin
      tls: {}
    login:                                  # the guest portal itself: no guest ForwardAuth
      rule: "Host(`login.example.com`)"
      entryPoints: ["websecure"]
      service: guest-wifi-portal
      tls: {}

  services:
    guest-wifi-portal:
      loadBalancer:
        servers: [{url: "http://guest-wifi-portal:8080"}]
    # nextcloud, immich, private and media-admin: your own services, defined the same way
```

Docker labels (on the protected container; the middlewares can be declared once on any container, e.g. the portal):

```yaml
services:
  portal:
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.guest-login.rule=Host(`login.example.com`)"
      - "traefik.http.routers.guest-login.entrypoints=websecure"
      - "traefik.http.routers.guest-login.tls=true"
      - "traefik.http.services.guest-wifi-portal.loadbalancer.server.port=8080"
      - "traefik.http.middlewares.guest-wifi-auth.forwardauth.address=http://guest-wifi-portal:8080/auth/verify?required_access=standard"
      - "traefik.http.middlewares.guest-wifi-auth.forwardauth.trustForwardHeader=false"
      - "traefik.http.middlewares.guest-wifi-auth.forwardauth.authRequestHeaders=User-Agent"
      - "traefik.http.middlewares.guest-wifi-elevated-auth.forwardauth.address=http://guest-wifi-portal:8080/auth/verify?required_access=elevated"
      - "traefik.http.middlewares.guest-wifi-elevated-auth.forwardauth.trustForwardHeader=false"
      - "traefik.http.middlewares.guest-wifi-elevated-auth.forwardauth.authRequestHeaders=User-Agent"
  private-app:
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.private.rule=Host(`private.example.com`)"
      - "traefik.http.routers.private.entrypoints=websecure"
      - "traefik.http.routers.private.tls=true"
      - "traefik.http.routers.private.middlewares=guest-wifi-elevated-auth@docker"
```

With the portal and Traefik on the same Docker network, `TRUSTED_PROXIES` must list the address Traefik connects **from** (its container IP or that network's subnet, e.g. `172.30.0.0/24`). Guests still need to reach Traefik on their real IP: OPNsense routes the guest VLAN to the proxy without NAT, so Traefik sees `10.0.20.x`. Administrative tools (`/admin`, OPNsense, the Traefik dashboard) stay behind `ipAllowList` for your LAN and their own logins, not behind these middlewares.

### Don't leave a way around it

A middleware only protects the router it is attached to. For every protected site:

- **One router per hostname, with the middleware.** Don't add a second router (another host, a `HostRegexp`/wildcard, a `PathPrefix` catch-all, or a higher `priority`) that matches the same site without it. With the Docker provider, set `exposedByDefault=false`, so containers don't get automatic routers.
- **Every entrypoint.** Attach the middleware on `web` as well, or redirect `web` to `websecure` at the entrypoint level.
- **No published backend ports.** Remove `ports:` from protected containers and keep them on an internal Docker network. Otherwise `http://server:port` skips Traefik entirely, and with it ForwardAuth. Block guest access to those ports in OPNsense as well.
- **Elevated is not a login.** It says "this device belongs to someone you picked", identified by MAC address. A MAC can be spoofed by someone on the guest Wi-Fi who learns an elevated device's address, and a phone lent to someone else carries its owner's access. Keep each application's own authentication on anything sensitive (`media-admin.example.com` above).

### How this fits with the OPNsense rules

Nothing changes in OPNsense for elevated access: no new alias, no new rule, no API writes when a level changes. Both levels use the existing aliases:

```ini
ACCESS_MODE=both
OPNSENSE_ALIAS_NAME=GUEST_AUTH_MACS
OPNSENSE_BLOCKED_ALIAS_NAME=GUEST_BLOCKED_MACS
```

OPNsense decides **network** access: who reaches the internet and the reverse proxy, and who is blocked. Traefik decides **website** access: which hostnames a device may open, standard or elevated. Unknown guests usually can reach Traefik (they need it for the sign-in page), so ForwardAuth is what keeps them out of every other site on that proxy.

### Which clients are checked: `FORWARD_AUTH_UNTRUSTED_NETWORKS`

List the networks whose clients must have a registered device (and elevated access on elevated sites). Every other client passes both middlewares without a check:

```ini
FORWARD_AUTH_UNTRUSTED_NETWORKS=10.0.20.0/24,2001:db8:20::/64
```

- **List every prefix the guest VLAN uses, IPv4 and IPv6.** A guest whose IPv6 address isn't listed reaches every protected site, elevated ones included. If the guest VLAN gets a delegated or changing IPv6 prefix, list the whole delegation, or turn IPv6 off on the guest VLAN.
- **Everything not listed passes**, including **requests from the internet** when a protected host is reachable from outside. Then the middleware does nothing for those visitors, so the application's own login is what protects them.
- **Empty (the default) checks every client**: LAN and internet clients need a registered guest device too. A missing setting therefore never opens everything.
- Fail-safe rules still apply to everyone: a check must come from `TRUSTED_PROXIES` with `X-Forwarded-For`, a check about a proxy address itself is refused, and a client address that can't be read counts as untrusted.

---

## Passkeys and verified elevated access

Elevated access says "this device belongs to someone you picked". It rests on a MAC address, and anyone on the guest Wi-Fi can copy a MAC address. For a website that matters more than that, such as a Home Assistant dashboard with door locks, the portal can ask for more: a **passkey** that you approved, used from a device that is registered to the same person. A website that needs this has the access level **verified elevated**. Standard and elevated access work exactly as before; nothing here changes them.

What a guest sees: after signing in to the Wi-Fi, an elevated guest is offered a passkey (they can say "Maybe later"). The passkey request waits for you. When you approve it in the admin page, the guest can open a verified website: the first request is redirected to the portal, the guest confirms with Face ID, a fingerprint or a PIN, and lands back on the site. That sign-in lasts for the **session lifetime** you set for the website.

What it does **not** do (read this before you protect door locks with it):

- **Authentication is per website session, not per action.** After the sign-in a guest can use every control the website offers until the session ends. There is no fresh passkey prompt per door unlock, and no different permissions per person inside one Home Assistant Guest dashboard. Choose the dashboard's entities, and short session lifetimes, with that in mind.
- **Guest network only.** A verified website answers `403` to every client outside `FORWARD_AUTH_UNTRUSTED_NETWORKS`, including your own computers on the trusted LAN. There is no remote access. (Standard and elevated websites keep letting clients outside the guest networks through without checks, as before.)
- **A passkey works only from a registered device of the same person.** Synced passkeys (iCloud Keychain, Google Password Manager, a password manager) and a phone used as the authenticator for a computer (hybrid, QR code) work as far as the browser supports them, but the computer making the request must still be a registered device of that person.
- **Revoking stops new requests.** A connection that is already open (a WebSocket or a stream) is not cut by the portal.

### Turn it on

1. Make sure these are set; passkeys switch themselves off, and the portal logs why at startup, if any is missing:

   | Condition | Setting |
   |---|---|
   | a relying party id and at least one `https://` origin | `PUBLIC_GUEST_URL=https://wifi.home.example` (or `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGINS`) |
   | the guest networks are listed | `FORWARD_AUTH_UNTRUSTED_NETWORKS` (IPv4 **and** IPv6, see [above](#which-clients-are-checked-forward_auth_untrusted_networks)) |
   | a strong secret | `SECRET_KEY` of at least 32 characters, not `change-me` |
   | no proxy inside the guest networks | no `TRUSTED_PROXIES` entry that overlaps the guest networks (logged at ERROR) |

   While passkeys are off, passkey pages say "not available", no guest is offered a passkey, and every verified website answers `503`. Nothing is let through.
2. Restart the portal. The new tables are created at startup; nothing existing changes.
3. In the admin page open **Applications** (`/admin/apps`, also called Protected applications), add the website (a host name such as `guest.home.example`, policy **verified elevated**, who may use it, session lifetimes) and copy its **Traefik configuration** into Traefik. Follow [docs/verified-access/traefik.md](docs/verified-access/traefik.md). The generated configuration targets Traefik v3; Traefik v2 is not supported or tested.
4. Close every other way to the backend: [docs/verified-access/opnsense.md](docs/verified-access/opnsense.md).
5. Run [docs/verified-access/manual-test-checklist.md](docs/verified-access/manual-test-checklist.md) from a guest device before you trust it. Code can't see your firewall or your Traefik; only a test from the guest network can.

### Approving a passkey

Every passkey is approved by you, in the portal's admin page, and nowhere else. A pending request shows on the dashboard under **Passkey requests** (and the badge in the navigation counts it together with the waiting Wi-Fi approvals), with **Review and decide** and **Deny**. **Approve** is on the request page at `/admin/passkeys/<id>`, where the confirm code, the requesting device and the warnings are shown. Home Assistant only sends a notification that opens that page; there is no approve or deny action in the notification, in a service or in the API.

The six-digit **confirm code** the guest sees only ties the request to the screen it came from. It proves nothing about who is holding that screen. Before you approve, confirm with the person over a channel **you** start: in person, or a call to the number stored in their contact. A request from a device that registered less than `PASSKEY_NEW_DEVICE_WARNING_SECONDS` earlier is flagged.

A guest who loses every passkey cannot enroll again by themselves. Use **Reset passkeys** on their passkeys page (**People** > the person's **Passkeys** chip, `/admin/people/<uid>/passkeys`, which also lists their passkeys, application sessions and history); it asks for a confirmation and for an admin sign-in at most `ADMIN_SENSITIVE_REAUTH_SECONDS` old, and redirects you to sign in again if yours is older. They keep their Wi-Fi and ordinary elevated access meanwhile. More in [docs/verified-access/operations.md](docs/verified-access/operations.md).

### Guides

| Guide | Contents |
|---|---|
| [protocol](docs/verified-access/protocol.md) | what happens on each request and sign-in, cookies, trust boundaries, what each part is allowed to trust |
| [traefik](docs/verified-access/traefik.md) | middleware and router examples, priority, order, long-lived connections |
| [authelia](docs/verified-access/authelia.md) | chaining with Authelia without a loop, and why an Authelia bypass is not a passkey check |
| [opnsense](docs/verified-access/opnsense.md) | firewall rules for IPv4 and IPv6 and how to test them |
| [ha-guest](docs/verified-access/ha-guest.md) | the unmodified HA Guest dashboard behind the verified middleware |
| [operations](docs/verified-access/operations.md) | install, upgrade, backup, rollback, lost passkeys, troubleshooting |
| [manual test checklist](docs/verified-access/manual-test-checklist.md) | the checks that need real browsers, Traefik, OPNsense and Home Assistant |
| [threat model](docs/security/passkey-threat-model.md) | what was considered and what remains |

### Settings

All are optional; the defaults are in [.env.example](.env.example).

| Setting | Default | What it does |
|---|---|---|
| `WEBAUTHN_RP_ID` | host of `PUBLIC_GUEST_URL` | relying party id. A passkey is bound to it for good: changing it makes every existing passkey useless |
| `WEBAUTHN_RP_NAME` | `SITE_NAME` | name the authenticator shows |
| `WEBAUTHN_ORIGINS` | origin of `PUBLIC_GUEST_URL` | comma list of exact `https://host[:port]` origins; each host must be the RP id or below it. Anything else is ignored with an error in the log |
| `PASSKEY_CHALLENGE_SECONDS` | `120` | how long a passkey prompt stays valid |
| `PASSKEY_PENDING_TTL_SECONDS` | `259200` | how long a request waits for you (3 days), then it expires |
| `PASSKEY_MAX_PER_PERSON` | `5` | approved plus pending passkeys per person |
| `PASSKEY_MAX_PENDING` | `1` | pending requests per person |
| `PASSKEY_ENROLL_MAX_PER_HOUR` | `5` | registration attempts per hour, per person and per device |
| `PASSKEY_AUTH_MAX_FAILURES`, `PASSKEY_AUTH_WINDOW_SECONDS` | `10`, `600` | failed passkey ceremonies per device within the window before a cool-off |
| `PASSKEY_STEPUP_SECONDS` | `300` | how long a passkey check on the guest's manage page lasts (needed to add another passkey) |
| `PASSKEY_NEW_DEVICE_WARNING_SECONDS` | `86400` | warn when the requesting device registered less than this long before the request |
| `PASSKEY_EXPIRY_CHECK_SECONDS` | `60` | how often pending requests and old sign-in records are cleaned up |
| `AUTH_TRANSACTION_SECONDS` | `600` | how long one website sign-in attempt may take |
| `AUTH_CODE_SECONDS` | `60` | lifetime of the one-time code that carries the guest back to the website |
| `APP_SESSION_ABSOLUTE_SECONDS` | `28800` | default for new websites: a session ends this long after sign-in (8 hours) |
| `APP_SESSION_IDLE_SECONDS` | `1800` | default for new websites: a session ends after this long without a request (30 minutes) |
| `ADMIN_SENSITIVE_REAUTH_SECONDS` | `900` | **Reset passkeys** needs an admin sign-in at most this old; `0` = off |

Each website can override both session lifetimes and add a re-authentication interval (`reauth_seconds`, `0` = off) on its page under **Applications** (`/admin/apps/<id>`, which also has **Who may use it**, **Signed-in sessions** and **Traefik configuration**). The bounds are enforced there: idle at least 120 s, absolute from the idle time up to 30 days, re-authentication `0` or 60 s up to the absolute lifetime. A lock deserves a lifetime of minutes to an hour, not eight hours.

The portal keeps `?tx=`, `?code=` and similar sign-in values out of its own web server access log for `/_guest_auth/`, `/auth/passkey` and `/passkeys`. Your proxies' access logs are yours to check; see [operations](docs/verified-access/operations.md#logs).

---

## Run the portal

```bash
cp .env.example .env
# fill in OPNsense, CardDAV, TRUSTED_PROXIES, ADMIN_ALLOWED_NETWORKS, API_TOKENS ...
python3 -c "import secrets; print(secrets.token_urlsafe(48))"      # SECRET_KEY
docker compose pull                                                # image built by GitHub Actions (see below)
docker compose run --rm portal python -m app.hashtoken             # API_TOKENS or GUEST_LOOKUP_TOKENS: token for the app, sha256:... line for .env
docker compose run --rm portal python -m app.hashpw                # paste the hash into ADMIN_PASSWORD_HASH in single quotes
docker compose up -d
docker compose logs -f
```

### API tokens: keep only the hash in `.env`

`python -m app.hashtoken` prints a new random token and its hash (`python -m app.hashtoken <token>` hashes one you already have):

```
token (for the client): pV0c...           <- paste into Home Assistant, then forget it
hash  (for .env):       sha256:9f2b...    <- API_TOKENS, API_ACCESS_ADMIN_TOKENS or GUEST_LOOKUP_TOKENS
```

`API_TOKENS`, `API_ACCESS_ADMIN_TOKENS` and `GUEST_LOOKUP_TOKENS` are comma lists; each entry is either a `sha256:<hex>` hash or a plain token, and both kinds can be mixed. With a hash, someone who reads `.env` can't call the API or the lookup: the hash itself is not accepted as a token. The tokens are hashed, not encrypted, because the portal only has to check them and never needs them back; encryption would need a key stored next to the file. Plain SHA-256 is safe here because the token is long and random (the command refuses anything under 32 characters); it would not be for a password, which is why `ADMIN_PASSWORD_HASH` uses argon2. Home Assistant keeps its own copy of the token in its configuration storage.

### Logs

`LOG_LEVEL` (`DEBUG`, `INFO`, `WARNING`, `ERROR`) applies to the portal **and** to the web server's request lines. At `INFO` every request is printed, including each `/auth/verify` check Traefik makes; at `WARNING` those lines are gone and you see only problems.

A refused ForwardAuth check is logged as a warning, an allowed one is not logged at all:

```
WARNING app.routes.forwardauth: forward auth: denied elevated access to private.example.com for 10.0.20.50 (mac aa:bb:cc:00:00:01): insufficient_access
```

The reasons are `unknown_device`, `insufficient_access`, `blocked`, `revoked`, `owner_missing`, `not_through_trusted_proxy` (something other than Traefik called the endpoint) and `no_client_address`. The site name comes from the guest's request and is for reading only. Set `FORWARD_AUTH_LOG_DENIALS=false` to stop these lines; an unreachable OPNsense or database and a misconfigured middleware are still logged.

The SQLite database lives in the `portal-data` volume. The container runs one worker on purpose: the live-event bus and the OPNsense write locks are in-process.

If you use a bind mount instead (e.g. `./data:/data`), that's fine: the container starts as root just long enough to make the folder writable by its app user (uid 10001), then drops privileges. If you also set `user:` in compose, it can't do that, so it stops with a clear message instead. Run `sudo chown -R 10001:10001 ./data` on the host. Without this fix you'd see `sqlite3.OperationalError: unable to open database file`.

To build from your checkout instead of pulling: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build`.

### GitHub, CI and automatic deploys

```
pull request ──> CI: lint · unit (100% coverage) · component · integration (Docker image) ──> "report / CI passed" (required to merge)
merge to main ─> CI again ──> image :latest, :X.Y.Z, :sha-xxxxxxx on GHCR + release vX.Y.Z
server ────────> deploy/update.sh every 5 min: pull, restart only if the image changed
```

CI uses the shared workflows from [shreyasajj/ci](https://github.com/shreyasajj/ci) at `@latest` ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). Each run's summary page has a lint table, a test table and a coverage table. The coverage gates live in the `report` job: the unit level alone and all levels combined must each cover 100% of the lines in `app/`.

**Dependency updates and releases (already set up):**

- **Dependabot** (`.github/dependabot.yml`) opens grouped PRs weekly for Python packages, GitHub Actions and the Docker base image, after a 7-day cooldown. Security updates are not delayed.
- **Auto-merge:** `.github/workflows/automerge.yml` turns on auto-merge for every Dependabot PR; GitHub merges it once **report / CI passed** is green. A Dependabot PR that fails CI stays open for you to look at.
- **Releases:** every push to `main` that passes CI is released. The version comes from the commit messages since the last tag (conventional commits): `feat:` bumps the minor, `feat!:` or a `BREAKING CHANGE:` footer the major, anything else the patch. The image is pushed as `:latest`, `:X.Y.Z` and `:sha-xxxxxxx`, then the GitHub release `vX.Y.Z` is created.
- **CodeQL fix PRs:** once a day, `.github/workflows/codeql-fix-prs.yml` opens a PR with GitHub's Autofix patch for each open CodeQL alert. These are never auto-merged.
- The Python version in the Docker image stays on 3.12 until you change it. Dependabot ignores Python minor-version bumps of the base image because the tests run on 3.12.

The server's timer pulls `:latest`, so a merged Dependabot PR is live within about 10 minutes.

**1. Create the repo and push** (from this folder):

```bash
git init -b main && git add . && git commit -m "Initial commit"
gh repo create guest-wifi-portal --private --source . --push
```

`.env` is in `.gitignore`. Check `git status` before the first commit anyway.

**2. Block merges unless CI passes:** from a clone of [shreyasajj/ci](https://github.com/shreyasajj/ci), run `python3 scripts/setup_repo.py shreyasajj/guest-wifi-portal` (dry run), then again with `--apply`. It turns on auto-merge, secret scanning and CodeQL, sets the `CI_APP_ID`/`CI_APP_PRIVATE_KEY` secrets used by auto-merge, and creates the `default branch` ruleset: changes go through a pull request with **report / CI passed** green.

> Rulesets on a **private** repo need GitHub Pro (or a Team/Enterprise org). On GitHub Free, make the repo public or the ruleset is saved but not enforced. The code contains no secrets; they all live in `.env`.

The `report` job runs last and its check **report / CI passed** fails if any job failed, so it's the only check the ruleset needs. If you add jobs to `ci.yml`, add them to its `needs:` list.

**3. Let the server pull the image.** GHCR packages from a private repo are private. On the server, log in once with a classic personal access token that has only `read:packages`:

```bash
echo <token> | docker login ghcr.io -u <you> --password-stdin
```

(Or make the package public: GitHub > your profile > **Packages** > guest-wifi-portal > **Package settings**.)

Set `PORTAL_IMAGE` in `.env` if your GitHub user isn't the default in `docker-compose.yml`.

**4. Auto-update on the server.** Clone the repo to `/opt/guest-wifi-portal` (only `docker-compose.yml`, `.env` and `deploy/` are used there; the server doesn't build anything), then:

```bash
sudo cp deploy/guest-wifi-update.service deploy/guest-wifi-update.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now guest-wifi-update.timer
journalctl -u guest-wifi-update -f        # "portal updated: ..." after each new image
```

Without systemd, use cron: `*/5 * * * * /opt/guest-wifi-portal/deploy/update.sh >> /var/log/guest-wifi-update.log 2>&1`.

The server polls rather than GitHub pushing to it, so nothing on your LAN has to be reachable from the internet. A new image is live within about 5 minutes of the merge. The container restarts in a few seconds; guests already signed in keep their access because it lives in OPNsense, not in the container.

To roll back, set `PORTAL_IMAGE=ghcr.io/<you>/guest-wifi-portal:sha-<previous>` in `.env` and run `deploy/update.sh`. Each build's tag is listed on the package page and in the **Publish image** job log.

Changes to `docker-compose.yml` itself aren't picked up by the timer. After editing it, `git pull` on the server.

### Background workers

| Worker | Interval | What it does |
|---|---|---|
| Presence | `PRESENCE_POLL_SECONDS` (30 s) | ARP on the guest interface plus recently renewed DHCP leases, or the local UniFi client list when enabled. A device is online immediately and offline after `AWAY_GRACE_SECONDS` (5 min). A person is home while their phone is online. |
| Reconciler | `RECONCILE_SECONDS` (60 s) | Deletes registered devices whose MAC you removed from OPNsense (see below), removes revoked ones, disconnects sessions of revoked devices, lists unknown MACs/sessions as **Unidentified**, and syncs the blocked-MAC alias both ways (see [Internet blocking](#internet-blocking-when-guests-have-internet-before-sign-in)). |
| Approval expiry | 5 s | Marks pending requests past `expires_at` as expired. The guest sees "Couldn't connect, try again later." |
| Housekeeping | 1 h | Prunes old events. If `MAC_EXPIRY_DAYS` is above 0, also revokes devices not seen for that many days (off by default). |

**Removing a MAC in OPNsense deletes the device from the portal.** If you delete a registered device's MAC from the zone's **Allowed MAC addresses** (or from `GUEST_AUTH_MACS`), the next reconciler run (within `RECONCILE_SECONDS`, 60 seconds by default) disconnects its sessions, removes any remaining access in the other configured source, and deletes its local device record. The person stays while they have another active device; deleting their last device also removes their portal person record (and their Home Assistant presence entry). Their Nextcloud contact is unchanged. Clearing the whole allowed-MAC list applies the same cleanup to every removed device. A failed OPNsense API read stops reconciliation and is recorded under **Errors**; it is not treated as an empty list. The audit log keeps the history, and signing in again recreates the device and person from CardDAV.

- **Blocked people, blocked devices, and their ownership records are kept.** Removing a blocked MAC from OPNsense is the expected result of the block, so the reconciler neither deletes these records nor puts the MAC back in an allowed list. Removing a person's other devices also preserves any blocked device and its person record.

**Block person** applies to every device they have and denies future portal authorization for that person. **Block device** applies to one MAC only and cannot be bypassed by signing in with another person's details. Both remove MACs from the authorized OPNsense lists and disconnect captive portal sessions. Until you unblock them:

- They can't sign in, from any device.
- None of their devices can get back on, even with someone else's phone number and birthday. The login page shows the usual generic message and never opens an approval request, so you don't get notified.
- An admin can't adopt one of their MACs for someone else. The admin page tells you who it belongs to.
- If one of their MACs is added back by hand in OPNsense, the reconciler removes it again.

**Unblock person** leaves any independent **Block device** decision in place. **Unblock device** does not override a blocked owner. Unblocking permits a new sign-in; it does not automatically restore access. Blocked people/devices remain visible as **Blocked** in the portal, but are excluded from Home Assistant snapshots and presence counts, so the existing integration removes their live tracking entities. Block/unblock decisions are saved before OPNsense calls and retained through failures; the reconciler retries enforcement. Existing databases gain the device-block flag automatically at startup.
- Set `MISSING_MAC_ACTION=readd` for the old behaviour, where OPNsense is treated as out of sync and missing MACs are put back.

### Internet blocking when guests have internet before sign-in

Removing an authorized MAC alone does **not** cut internet in the recommended `alias`/`both` setup: the guest internet allow rule still matches. Configure the deny path once:

1. In **Firewall > Aliases**, create an empty **MAC address** alias named `GUEST_BLOCKED_MACS`. Use a dedicated alias: the portal keeps it in sync with the dashboard (see below).
2. On **Firewall > Rules > GUEST**, add a **Block** rule for **IPv4+IPv6**, any protocol, source `GUEST_BLOCKED_MACS`, destination **any**. Place it below the DNS and portal-access passes, but above every extra-access and internet allow rule. Apply the rule. Blocked guests can still reach DNS and this portal, but not the internet through those later rules.
3. Set `OPNSENSE_BLOCKED_ALIAS_NAME=GUEST_BLOCKED_MACS` in `.env` and recreate the container. This alias must differ from `OPNSENSE_ALIAS_NAME`.
4. Grant the portal API user access to alias editing/reconfiguration, `diagnostics/interface/get_arp`, `diagnostics/interface/get_ndp`, and `diagnostics/firewall/kill_states`.

The portal adds restricted devices to the deny alias, removes their authorized access, and clears firewall states for their current IPv4/IPv6 neighbor addresses. Reconciliation removes blocked MACs re-added to an allowed list.

**The deny alias works both ways.** You can block and unblock in OPNsense as well as in the dashboard. The reconciler (every `RECONCILE_SECONDS`) compares the alias with its own last write (block, unblock or sync), so only your edits in OPNsense count as hand edits:

| You do this in OPNsense | The dashboard does this |
|---|---|
| Add a MAC the portal knows | Blocks that device (audit actor `opnsense`) and removes it from `GUEST_AUTH_MACS`. The device stays in the dashboard as **Blocked**; it is never deleted because it left the allowed alias. |
| Add a MAC the portal doesn't know | Lists it under **Unidentified** as **Blocked in OPNsense**; a guest can't sign in on it. **Adopt** keeps it blocked; **Remove** lifts the block. |
| Remove a blocked device's MAC | Unblocks the device. Like an unblock in the dashboard, it does not grant access back; the guest signs in again. |
| Remove a MAC whose **person** is blocked | Puts it back (a person block covers all their devices) and logs `person_block_reapplied`. Unblock the person instead. |
| Remove most of the alias at once (at least 2 MACs and more than half of it) | Treats it as an accident: restores the alias and flags `block_alias_restored` for review in the audit log, once per wipe. |

To block a device by hand, only add its MAC to the deny alias: the portal takes it out of `GUEST_AUTH_MACS` for you. If you take it out of `GUEST_AUTH_MACS` first and a reconcile runs before you add it to the deny alias, that is an ordinary removal and `MISSING_MAC_ACTION=revoke` forgets the device.

On the first run after an upgrade there is no earlier write to compare with: MACs you added by hand are kept and blocked, and nothing is unblocked. A hand-typed entry that is not a MAC address (in this alias or in `GUEST_AUTH_MACS`) is skipped rather than stopping the reconciler, and is flagged once as `alias_entry_invalid` in the audit log. An alias with no valid MAC at all still stops the reconciler, so a garbled alias is never read as empty. If the deny alias is unconfigured in `alias`/`both` mode, the admin UI shows a setup banner and block requests report that network enforcement is incomplete; the local block is still retained. In a classic enforced captive portal (`ACCESS_MODE=zone`), removing allowed MACs and disconnecting sessions denies internet without this extra alias.

MAC aliases are resolved through neighbor tables, and existing states matter when changing rules; see the [OPNsense alias documentation](https://docs.opnsense.org/manual/aliases.html) and the [documented diagnostics API](https://docs.opnsense.org/development/api/core/diagnostics.html). This is a block on known device MACs. A device on an internet-before-sign-in network cannot be associated with a person until it identifies itself; use an enforced captive portal if every unknown/new MAC must be denied internet until sign-in. Blocked devices can still appear in OPNsense ARP/DHCP discovery while connected to Wi-Fi; they are removed from the authorized lists and active captive portal sessions.

**ARP caveat:** A cached ARP entry can keep a departed phone marked home. To use the
controller’s connected-client list for presence, enable UniFi below.

### Home Assistant arrival timing

To manage arrival timing from the portal, set `ARRIVAL_MINIMUM_AWAY_SECONDS` in its
`.env` and recreate the container. The portal sends this optional setting in its
existing Home Assistant snapshot. A Home Assistant integration that supports the
field uses it in place of its own **Minimum continuous away duration** option.
If the portal setting is omitted, the integration keeps its local option (300 seconds
by default).

`AWAY_GRACE_SECONDS` controls when the portal reports a device away.
`ARRIVAL_MINIMUM_AWAY_SECONDS` controls how long the Home Assistant integration must
observe the guest away before a verified return creates a new arrival. For a quick
test, set the former to `0` and the latter to `10`, wait for the guest tracker to
show away, then leave it away for at least 10 seconds before reconnecting. Restore
your ordinary settings afterward. The portal accepts 0 to 86,400 seconds.

### UniFi client presence (optional)

The portal can use your self-hosted UniFi Network controller to decide whether a guest
device is still connected. It reads the connected-client list for one UniFi site on
each existing presence tick. The registered MAC identifies the device, and its current
UniFi IP must be on a configured guest subnet. A changed guest IP follows the same
device. Another client that acquires its old IP cannot mark it home.

1. Open **UniFi Network → Integrations**, generate a local API key, and copy the local
   v1 API base URL shown in the documentation for your installation.
2. Set the following in the portal’s `.env`, substituting your controller values.

   ```dotenv
   UNIFI_PRESENCE_ENABLED=true
   UNIFI_API_URL=https://unifi.example.lan:8443/integration/v1
   UNIFI_API_KEY=<local-api-key>
   UNIFI_GUEST_NETWORKS=10.0.20.0/24
   AWAY_GRACE_SECONDS=300
   ```

   The example uses the standalone application URL. A UniFi OS deployment may use
   `/proxy/network/integration/v1` instead. Use the base shown by your controller.
   With a private CA, mount its PEM bundle into the portal container and set
   `UNIFI_CA_FILE` to that container path. Certificate verification is enabled by
   default. To accept a self-signed certificate without a CA bundle, set
   `UNIFI_VERIFY_TLS=false`. This skips certificate and hostname verification for
   UniFi and ignores `UNIFI_CA_FILE`. Use it only on a trusted local network because
   the portal cannot authenticate the controller before sending the API key.
3. Recreate the portal with `docker compose up -d --force-recreate portal`.
   Test by turning a registered guest phone’s Wi-Fi off, then on again, and watch its
   online status in the portal.

The portal discovers a single site with `GET <base>/sites` on the first presence poll
and keeps its UUID in memory until restart. If your controller has multiple sites,
check the portal logs or the **Errors** page for the site names and UUIDs. Set
`UNIFI_SITE_ID` to the site that manages your guest APs, then recreate the container.
An explicit UUID skips discovery. Failed discovery is retried on subsequent polls.

When enabled, UniFi replaces ARP and DHCP **for presence only**. OPNsense still handles
guest access and IP-to-MAC lookup for login. A device missing from a successful UniFi
snapshot goes offline once `AWAY_GRACE_SECONDS` have elapsed since the last sighting.
It drops out of the online guest count but stays registered and keeps its network
authorization. Reconnecting within the grace period leaves it online. A failed controller
request leaves the last known presence unchanged until a successful poll. UniFi’s own
client reporting delay and `PRESENCE_POLL_SECONDS` also affect when the status changes.

[UniFi local API setup](https://help.ui.com/hc/en-us/articles/30076656117655-Getting-Started-with-the-Official-UniFi-API) · [List local sites](https://developer.ui.com/network/v10.6.102/getsiteoverviewpage) · [List connected clients](https://developer.ui.com/network/v10.6.102/getconnectedclientoverviewpage)

---

## Admin sign-in with Authelia

The admin UI supports **Authelia OIDC**, with the local password (`ADMIN_PASSWORD_HASH`) as a fallback. Leave either side unset to disable it.

Authelia `configuration.yml` (4.38+):

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: guest-wifi
        client_name: Guest Wi-Fi Admin
        # authelia crypto hash generate pbkdf2 --variant sha512 --random --random.length 72
        client_secret: '$pbkdf2-sha512$310000$...'
        public: false
        authorization_policy: two_factor
        require_pkce: true
        pkce_challenge_method: S256
        redirect_uris:
          - https://wifi-admin.home.example/admin/oidc/callback
        scopes: [openid, profile, email, groups]
        token_endpoint_auth_method: client_secret_basic
        userinfo_signed_response_alg: none
```

Portal `.env`:

```env
PUBLIC_ADMIN_URL=https://wifi-admin.home.example
OIDC_ISSUER=https://auth.example.com
OIDC_CLIENT_ID=guest-wifi
OIDC_CLIENT_SECRET=<the plain-text secret, not the hash>
OIDC_ALLOWED_GROUPS=admins
```

Group membership is read from the ID token and the userinfo endpoint. Users outside `OIDC_ALLOWED_GROUPS` are refused.

Every OIDC sign-in asks the identity provider for a fresh login (`prompt=login`, plus `max_age=ADMIN_SENSITIVE_REAUTH_SECONDS` unless that is `0`), and the portal takes your sign-in time from the ID token's `auth_time` claim, so an existing Authelia session does not count as a recent sign-in for **Reset passkeys**. The identity provider must honour `prompt`/`max_age` and send `auth_time` (Authelia 4.38 and later do); if `auth_time` is missing, Reset is refused with a message saying so, and the password sign-in still works.

---

## Home Assistant

The integration is a separate repo: [ha-guest-wifi-portal](https://github.com/shreyasajj/ha-guest-wifi-portal). Its README covers install steps (HACS or manual), entities, events, services, approval notifications and example automations.

HACS expects `custom_components/` at the **root of a git repository**, which is why it isn't in this repo. HACS can't install from a private repo, so that one should be public.

---

## MAC randomization: what to tell guests

Modern phones use a private ("randomized") MAC for each network. This portal identifies devices by MAC, so a MAC that changes means a new sign-in.

| Platform | Setting | Behavior | Tell guests |
|---|---|---|---|
| iOS / iPadOS 18+ | Wi‑Fi > ⓘ > **Private Wi‑Fi Address**: Off / **Fixed** / Rotating | **Fixed** keeps one address for this network. **Rotating** changes it about every two weeks, and also when you forget the network. | Use **Fixed** |
| iOS 14–17 | **Private Address** on/off | On = stable for this SSID, but iOS may rotate it if you forget the network or (iOS 17) haven't joined for ~6 weeks | Leave on (default) |
| macOS 15+ | Wi‑Fi > Details > **Private Wi‑Fi address**: Off / Fixed / Rotating | Same as iOS | Use **Fixed** |
| Android 10+ | Wi‑Fi > network > **Privacy**: Use randomized MAC (default) / Use device MAC | Randomized is **stable for this network** on most devices. Android 12+ can use "non-persistent" randomization (a new MAC per connection) on some builds or via developer options. | Leave the default. If they keep getting signed out, choose "Use device MAC". |
| Windows 10/11 | Wi‑Fi > network > **Random hardware addresses**: Off / On / **Change daily** | On = stable for this SSID. Change daily = new MAC every day. | On, not "Change daily" |
| ChromeOS, Linux | usually stable per network | | |

The admin page tags locally-administered (randomized) addresses as **private**. By default devices are never removed for being away: they keep access until you revoke them. If old MACs start piling up, set `MAC_EXPIRY_DAYS` (e.g. `30`) and devices not seen for that long are removed from OPNsense and marked **Expired**.

---

## OPNsense API endpoints used

All calls live in [app/opnsense.py](app/opnsense.py). They were checked against the `opnsense/core` and `opnsense/plugins` source (controllers `CaptivePortal/Api/SettingsController`, `SessionController`, `ServiceController`, `Diagnostics/Api/InterfaceController`, `Kea/Api/Leases4Controller`, `Dnsmasq/Api/LeasesController`, `DHCPv4/Api/LeasesController` in `net/isc-dhcp`, and `Firewall/Api/AliasController`).

Paths use snake_case, which is what OPNsense 25.7+ uses in its privilege patterns. On a 403 the client retries once with the pre-25.7 camelCase spelling (`getArp`, `searchZones`, ...).

| Method | Endpoint | Used for |
|---|---|---|
| GET | `/api/captiveportal/settings/search_zones` | find the zone UUID for `OPNSENSE_ZONE_ID` |
| GET | `/api/captiveportal/settings/get_zone/{uuid}` | read `allowedMACAddresses` |
| POST | `/api/captiveportal/settings/set_zone/{uuid}` | write `{"zone": {"allowedMACAddresses": "mac1,mac2"}}` |
| POST | `/api/captiveportal/service/reconfigure` | apply zone changes |
| GET | `/api/captiveportal/session/list/{zoneid}` | active sessions (reconciler, revoke) |
| POST | `/api/captiveportal/session/disconnect/{zoneid}` | body `{"sessionId": "..."}`: kick a revoked device |
| GET | `/api/diagnostics/interface/get_arp` | IP → MAC at sign-in and for ForwardAuth; presence |
| GET | `/api/diagnostics/interface/get_ndp` | IPv6 → MAC for ForwardAuth; IPv6 addresses of blocked devices |
| GET | `/api/kea/leases4/search` | Kea leases (presence) |
| GET | `/api/dnsmasq/leases/search` | Dnsmasq leases (presence) |
| GET | `/api/dhcpv4/leases/search_lease` | ISC leases (os-isc-dhcp plugin) |
| GET | `/api/firewall/alias/get_alias_uuid/{name}` | find `GUEST_AUTH_MACS` |
| GET | `/api/firewall/alias/get_item/{uuid}` | read alias content |
| POST | `/api/firewall/alias/set_item/{uuid}` | write `{"alias": {"content": "mac1\nmac2"}}` |
| POST | `/api/firewall/alias/reconfigure` | apply the alias |

Zone and alias writes are read-modify-write under a lock, so concurrent sign-ins can't overwrite each other's changes.

---

Internet-block enforcement also uses `GET /api/diagnostics/interface/get_ndp` to find IPv6 neighbors and `POST /api/diagnostics/firewall/kill_states` with `{"filter": "<exact IP>"}` to terminate their existing connections. These paths and the request field were checked against the [OPNsense API reference](https://docs.opnsense.org/development/api/core/diagnostics.html) and its [controller source](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/controllers/OPNsense/Diagnostics/Api/FirewallController.php).

## Portal API

Bearer-token auth (`API_TOKENS`, entries plain or [hashed](#api-tokens-keep-only-the-hash-in-env)), only from `ADMIN_ALLOWED_NETWORKS`.

| Method | Path | |
|---|---|---|
| GET | `/api/status` | counts |
| GET | `/api/token` | `{"can_change_access": true \| false}`: whether the caller's token is in `API_ACCESS_ADMIN_TOKENS` |
| GET | `/api/snapshot` | live status, people and devices (blocked entries omitted), unidentified and pending approvals, `auto_approve` (same as below), and `passkeys`: `{"pending": [...]}` with the pending passkey requests in the shape of `/api/passkeys` |
| GET | `/api/people`, `/api/devices`, `/api/unidentified`, `/api/approvals?status=pending`, `/api/audit` | lists |
| POST | `/api/approvals/{id}/approve` | body `{"save_birthday": true, "contact_uid": "optional"}`; `409` if already resolved. For a `new_contact` request `save_birthday` must be true (`422` otherwise); `502` with an error reference if the contact couldn't be created (the request stays pending) |
| POST | `/api/approvals/{id}/deny` | |
| GET | `/api/auto-approve` | `{"active": true \| false, "until": "2026-12-12T18:00:00Z" \| null, "kinds": ["birthday", "new_contact"]}` |
| PUT | `/api/auto-approve` | body `{"seconds": 3600, "kinds": ["birthday", "new_contact"]}` (`kinds` optional, default both); turns auto-approve on, approves waiting requests it covers, returns the state. `422` for a duration outside 1 s to `AUTO_APPROVE_MAX_HOURS` |
| DELETE | `/api/auto-approve` | turn auto-approve off; returns the state |
| POST | `/api/devices/{id-or-mac}/revoke` | remove current authorization; guest can sign in again |
| POST | `/api/devices/{id-or-mac}/block`, `/api/devices/{id-or-mac}/unblock` | persistent device block / lift device-specific block |
| POST | `/api/people/{uid}/block`, `/api/people/{uid}/unblock` | persistent person block / lift person block; `/revoke` remains an alias for `/block` |
| GET | `/api/people?access_level=elevated`, `/api/people/{uid}/access` | access level of people (also in every person and device payload) |
| PUT | `/api/people/{uid}/access` | body `{"access_level": "standard" \| "elevated"}`. Needs a token from `API_ACCESS_ADMIN_TOKENS` (`403` for `API_TOKENS`) |
| GET | `/api/passkeys?status=pending` | passkey requests, read-only. `status` is `pending` (default; only requests not past their deadline, oldest first), `approved`, `denied`, `expired`, `cancelled` or `revoked` (the latest 200; anything else is `422`). Each entry: `id`, `person_uid`, `person_name`, `credential_name`, `kind` (`first`, `additional`, `replacement`), `status`, `created_at`, `expires_at`, `admin_url` (`PUBLIC_ADMIN_URL/admin/passkeys/<id>`, or empty when `PUBLIC_ADMIN_URL` is unset). Never the confirm code, the credential id or the key |
| GET | `/api/events` | Server-Sent Events. Send `Last-Event-ID` (or `?since=`) to replay missed events. |

Approval payloads (`/api/approvals`, `approval_requested`, `approval_resolved`) carry `kind`: `birthday` (a contact without a birthday) or `new_contact` (a number that isn't in your contacts), plus `entered_phone` and `entered_name` for `new_contact` (null otherwise). `decided_by` is `admin_ui`, `home_assistant`, `system` (expired) or `auto_approve`.

**Passkeys have no write route in the API.** No API route can approve, deny, revoke or reset a passkey, or change an application, a grant or a session; that happens only in the admin page, and Home Assistant only gets notified. (Blocking a person through `POST /api/people/{uid}/block`, or lowering their level, does cancel their pending passkey requests and end their application sessions, because a blocked or standard person is not eligible; the same applies in the admin page.)

Event types: `approval_requested`, `approval_resolved`, `auto_approve_changed` (payload: the auto-approve state), `new_device`, `device_online`, `device_offline`, `device_updated`, `device_revoked`, `person_home`, `person_away`, `person_revoked`, `person_unblocked`, `person_removed`, `person_access_changed`, `unidentified_device`, and for passkeys and protected applications:

| Event | Data |
|---|---|
| `passkey_requested` | `id`, `person_uid`, `person_name`, `credential_name`, `kind`, `created_at`, `expires_at`, `device_hint`, `admin_url` |
| `passkey_approved`, `passkey_denied`, `passkey_expired`, `passkey_cancelled`, `passkey_revoked` | `id`, `person_uid`, `person_name`, `credential_name`, `kind`, `status`, `decided_by` (an admin name, or `system` for expiry) |
| `passkeys_reset` | `person_uid`, `person_name`, `revoked` (number of passkeys), `decided_by` |
| `app_session_started`, `app_session_revoked` | `id` (the session handle), `app_id`, `person_uid`, `person_name`, `reason` (`signed_in` when started; when revoked: `signed_out`, `rotated`, `revoked`, `revoke_all`, `grant_removed`, `app_deleted`, `device_changed`, `passkey_revoked`, `passkeys_reset`, `person_disqualified` or `person_removed`) |

Passkey events never carry the confirm code, and a reset also sends one `passkey_revoked` per revoked passkey so a notification can be cleared. These events are for notifications and automations only; none of them resolves anything.

Traefik only (from `TRUSTED_PROXIES`): `/auth/verify[?required_access=standard|elevated]`. See [Traefik ForwardAuth](#traefik-forwardauth-standard-and-elevated-access).

Guest side (no auth): `/`, `/login`, `/name`, `/start-over`, `/waiting`, `/waiting/status`, `/device`, `/failed`, `/error`, `/captive-portal` (RFC 8908), `/healthz`.

---

## Security notes

- **Guessable credentials.** A phone number plus a birth date isn't a secret, so wrong attempts are rate-limited per IP **and** per MAC. After `LOGIN_MAX_FAILURES` (5) within 15 minutes, the lockout starts at 60 s and doubles with every further failure, up to 1 hour. Approval requests and cooldowns don't count as failures.
- **No bypass through approval.** If any matching contact has a birthday, a wrong birthday is always rejected and never becomes an approval request.
- **Approvals.** No caps and no lockout after a denial. A 20-second cooldown per MAC applies between requests (`APPROVAL_COOLDOWN_SECONDS`). A repeat submission while a request is pending reuses it, so you get one notification. The first decision wins: the state change is an atomic `UPDATE ... WHERE status='pending'`.
- **Generic messages.** Guests never learn whether the phone or the birthday was wrong, or whether a person is blocked. The exception you accept with `UNKNOWN_NUMBER_REQUESTS=true`: a number that isn't in your contacts gets the name page, so a guest can tell it is unknown. Each such attempt counts toward the rate limit above, so numbers can't be scanned quickly. A known number with a wrong birthday is still rejected generically and never reaches the name page.
- **Auto-approve** lets in anyone who would otherwise wait for you, for as long as you set (capped by `AUTO_APPROVE_MAX_HOURS`). Keep it short and scoped.
- **Website access (ForwardAuth).** Decided per request from the database, never cached; a block or revocation always beats an elevated level. Elevated access is an admin-only setting, is not an admin role anywhere, and rests on MAC identification, so it is no substitute for an application's own login.
- **Other protections:** CSRF tokens on every form and htmx request, a strict CSP (`script-src 'self'`), `X-Frame-Options: DENY`, and argon2 admin password hashes. Every attempt, decision, revocation, adoption and CardDAV write goes to the audit log. Entries that need a human check (for example a Home Assistant approval that matched several contacts) are flagged **review**.

---

## Error pages and troubleshooting

Operational failures show guests a dedicated error page with a **Try again** button and an error reference. Guests never see backend exceptions. Incorrect sign-in details and rate limits keep their normal messages, and a backend outage does not count as a wrong phone/birthday attempt.

In the admin UI, open **Errors** (`/admin/errors`) and search for the guest's reference. Each entry shows the time, operation, failed step, backend request when available, and error reason. For example, a failure can identify **Grant network access in OPNsense** and the exact OPNsense API request that failed. More details show the exception type, route, and client IP.

Every error is sorted by how much it needs you:

| State | Meaning | What to do |
| --- | --- | --- |
| **Needs attention now** | A background worker (presence, reconciler, approval expiry, housekeeping) failed and hasn't succeeded since. | Something is still broken. Fix the cause. The worker retries on its own, and the error moves to **Fixed itself** after its next successful run. |
| **Review later** | A guest, admin or API request failed once. Nothing retries it. | Look at it when you have time, then press **Mark reviewed**. |
| **Fixed itself** | The worker that failed succeeded again. The entry shows how long that took. | Nothing, unless the same error keeps coming back. |
| **Reviewed** | You marked it reviewed. | Nothing. |

Errors while OPNsense is starting or rebooting are the typical **Fixed itself** case. The API briefly answers `404 Not Found` or refuses the connection, and the next presence poll succeeds. A step the worker tolerates, such as the DHCP leases, only counts as fixed once that step itself succeeds. The dashboard shows the counts, plus the newest errors that need attention now or a review later. It refreshes every 15 seconds. The **Errors** page filters by state.

Errors also cover background workers, admin device actions, API revocations, and failures saving an approved birthday to Nextcloud. A recoverable fallback (such as using a stored contact while Nextcloud is unavailable) is recorded without interrupting the guest. Error records use the existing database audit log and appear under **Needs review**, so no database migration is needed. Configured secrets are redacted, SQL parameters are excluded, and exception messages stay out of container logs.

If the database itself cannot save the diagnostic, the guest still sees an error page; the container log reports the reference and exception type. Failures that occur before a request reaches the portal, such as a Traefik outage, cannot be recorded by the app.

---

## Development and tests

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements-test.txt
pytest -q                     # everything; the Docker tests skip themselves without an image

# what CI runs, level by level
pytest tests/unit --cov=app --cov-branch --cov-fail-under=100
pytest tests/component
docker build -t guest-wifi-portal:test . && CI_IMAGE=guest-wifi-portal:test pytest tests/integration
```

There are three levels, one folder each, and each a job in CI (see [GitHub, CI and automatic deploys](#github-ci-and-automatic-deploys)). `tests/conftest.py` (fixtures) and `tests/fakes.py` (the stateful OPNsense and CardDAV fakes) are shared by all of them.

| Level | Folder | What it checks |
|---|---|---|
| unit | `tests/unit/` | each module against mocked OPNsense and CardDAV. **Must cover 100% of the lines and branches in `app/`**, or CI fails. |
| component | `tests/component/` | whole guest lifecycles (sign-in, approval, presence, block and unblock, hand edits in OPNsense) through the guest pages, admin pages, API and workers together |
| integration | `tests/integration/` | the Docker image: it starts, answers `/healthz` with the security headers, runs as uid 10001, ships its assets, refuses admin access from outside, and fails cleanly without OPNsense |

Coverage is enforced in two places. The unit job runs with `--cov-fail-under=100`, which counts lines and branches. The shared `report` job (the **report / CI passed** check) gates line coverage of `app/` with `unit=100` and `combined=100` (all levels together), set by `gates:` in [`ci.yml`](.github/workflows/ci.yml).

New code needs unit tests that cover every line and branch. Code that can never run should be removed, not excluded from coverage.

The tests cover phone and birthday matching (several contacts with one phone, mixed BDAY/no BDAY, mismatch never creating an approval, year-less BDAY), the one-phone rule, the approval state machine (20-second cooldown, reuse of pending requests, expiry, double and concurrent resolution), CardDAV ETag conflicts, the reconciler, presence, the rate limiter, trusted-proxy handling, the OPNsense client (exact request bodies, all three DHCP backends, alias mode) and full HTTP flows.

### Screenshots

The README images in `docs/screenshots/` are generated, not hand-made. After a UI change:

```bash
pip install -r scripts/requirements-screenshots.txt && playwright install chromium
python scripts/screenshots.py
```

This starts `scripts/demo_server.py` (the portal against the test fakes, with made-up people and devices), clicks through the guest flow and admin pages in headless Chromium, and overwrites the PNGs. To explore the demo yourself: `python scripts/demo_server.py /tmp/demo.db 8765`, then open `http://127.0.0.1:8765/` or `/admin` (user `admin`, password `demo`).

Fonts: Oswald and Raleway (SIL Open Font License), self-hosted in `app/static/fonts`.
