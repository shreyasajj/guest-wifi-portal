# Verified elevated access: HA Guest behind the middleware

This page describes how to put the upstream **HA Guest** integration behind the verified middleware, **without modifying it**. A guest then needs a passkey that you approved before the dashboard loads, and no Home Assistant account. You keep configuring the guest dashboard in Home Assistant as before.

Read "What this does not give you" before you put door locks on the dashboard.

## What was checked, and what was not

Checked on 2026-12-11 by reading the repository's README and source files (not by running it):

| Fact | Source | Status |
|---|---|---|
| HA Guest is a Home Assistant custom integration in `custom_components/ha_guest`, MIT licensed, "lets guests control only the entities you choose, and only while they are on your network" | [repository](https://github.com/jlfernandezo/HA-Guest), its README | verified |
| Repository identity. The owner's link, `jlfernandezo/HA-Guest`, still resolves. The README's install steps, the manifest's `documentation` URL and `codeowners` name `Ctuna89/HA-Guest`, and GitHub's API answers a request for `Ctuna89/HA-Guest` with the repository `jlfernandezo/HA-Guest` (consistent with a rename or move). Its default branch is a working branch with a generated name, not `main`, so pin a release or a commit rather than following the default branch | [API for Ctuna89/HA-Guest](https://api.github.com/repos/Ctuna89/HA-Guest), [manifest](https://raw.githubusercontent.com/jlfernandezo/HA-Guest/69854523133d7d8c502daac897ba4521ff0b2ab8/custom_components/ha_guest/manifest.json) | verified as stated; **which account is canonical: not verified**, confirm on GitHub before installing |
| Version reviewed: `0.9.2` (manifest), commit `69854523133d7d8c502daac897ba4521ff0b2ab8` | the same manifest | verified |
| Install: Home Assistant 2026.11+ "Add from link" in the Marketplace with `Ctuna89/HA-Guest`; earlier versions as a custom repository of type Integration in HACS with `https://github.com/Ctuna89/HA-Guest`; requires Home Assistant 2025.3 or later | README | verified (as written there); the Marketplace route not tried |
| HTTP views and paths (all registered without Home Assistant authentication, `requires_auth = False`, and protected by HA Guest's own tokens): `GET /guest`, `GET /api/ha_guest/states`, `POST /api/ha_guest/action`, `POST /api/ha_guest/redeem`, `POST /api/ha_guest/claim`, `GET /api/ha_guest/stream`, `GET /api/ha_guest/manifest.json`; static files under `/ha_guest_static/` (`invite-panel.js`, `icon-<size>.png`) | `panel.py` and `const.py` at the commit above | verified from source |
| Live updates use server-sent events (`/api/ha_guest/stream`, `text/event-stream`): a heartbeat every 25 s, an `end` event when access is lost, **each stream lasts at most 300 seconds**. No WebSocket and no long-poll endpoint in these views | `panel.py` | verified from source |
| Tokens travel in the request header `X-Guest-Token`. HA Guest sets and reads **no cookies** | `const.py`, `panel.py`, `invite.py` | verified from source |
| Links: `https://<guest URL>/guest?t=<token>` (quick link) or `?k=<code>` (permanent QR code). The base address is the "guest URL" option when set, otherwise Home Assistant's internal URL, otherwise `http(s)://<local ip>:<port>` | `invite.py` | verified from source |
| Link kinds: a signed link with a lifetime; a named invitation (2 hours to 30 days, can be bound to the first phone that opens it, extended, revoked, scheduled); a permanent QR code with a session length in days that "never expires" itself; **link duration 0 means no link is needed at all** | README, `invite.py` | verified |
| HA Guest limits actions to the entities you list, 30 actions per minute per guest | README | verified (README); not tried |
| Camera support: none in the views reviewed; the README names no camera feature (only a QR-code `image` entity) | README, `panel.py` | verified from source for that version; **not verified** for any other |
| Reverse proxy guidance: forward only `/guest`, `/api/ha_guest/`, `/ha_guest_static/` (and `/local/` for a background photo) and answer 404 for the rest; set `use_x_forwarded_for` and list only the proxy in `trusted_proxies` | README | verified (README) |
| How HA Guest decides a client is "on the network" and refuses Home Assistant Cloud, and what it does with `X-Forwarded-For` | README states it; the source files read here don't contain the check | **not verified**; see check 1 below |

Anything not in the first table is not verified. Two checks you must do yourself, because source reading can't settle them:

1. **Browser developer tools.** Open the guest dashboard on a guest device with the network tab visible and note every request path and host. Anything other than the paths above (for example `/api/websocket`, `/auth/`, `/api/camera_proxy/...`) means your version changed, and the router below needs adjusting before you rely on it.
2. **The network check behind the proxy.** With the router in place, open the dashboard from a guest device and from the LAN. Both should behave the way you configured HA Guest's allowed networks. If the guest can't load it, the cause is usually that Home Assistant sees Traefik's address (set `use_x_forwarded_for` and `trusted_proxies`, below).

## The deployment

```
guest browser ──▶ guest.home.example (Traefik, 443)
                    ├─ /_guest_auth/*                          ──▶ the portal (no auth middleware)
                    ├─ /guest, /api/ha_guest/*, /ha_guest_static/*
                    │       ──▶ [ip allow list] ──▶ [verified middleware] ──▶ Home Assistant :8123
                    └─ everything else on this host            ──▶ no router: Traefik answers 404
```

A dedicated host name (`guest.home.example`) is the whole trick: Traefik forwards only HA Guest's own paths to Home Assistant, and nothing else of Home Assistant is reachable through this host. The "everything else is 404" part needs no router at all: a request that matches no router gets Traefik's own `404`.

Register the application in the portal (**Applications**, `/admin/apps`): host `guest.home.example`, policy **verified elevated**, audience **selected** (grant it to the people you choose), a short session lifetime, and a return prefix of `/guest` so that after signing in a guest lands on the dashboard. Open its **Traefik configuration**, fill in the options (see [traefik.md](traefik.md#generator-options)) and copy the output. Then change **one thing**: the website router's rule, which the generator writes as `Host(...)` only. Replace it with the three HA Guest paths. Everything else (the sign-in router `guest-home-guest-auth` at priority 10000, the middleware `guest-home-verified-auth`, the allow list `guest-home-guest-allowlist`) stays as generated:

```yaml
http:
  routers:
    "guest-home":
      rule: >-
        Host(`guest.home.example`) &&
        (Path(`/guest`) || PathPrefix(`/api/ha_guest/`) || PathPrefix(`/ha_guest_static/`))
      entryPoints: ["websecure"]
      middlewares: ["guest-home-guest-allowlist", "guest-home-verified-auth"]
      service: "guest-home-backend"          # Home Assistant, e.g. http://192.168.1.30:8123
      tls:
        certResolver: "letsencrypt"
    # "guest-home-guest-auth": the generated sign-in router, unchanged
```

(The generator's own `path_prefix` option takes a single prefix, which is not enough for HA Guest; that is why the rule is edited by hand.)

Notes:

- `Path(/guest)` matches `/guest` only; `PathPrefix(/guest)` would also match `/guest-anything`. The two prefixes end in `/`. If you use the optional background photo, add `PathPrefix(/local/)`, and understand that `/local/` is Home Assistant's whole `www` folder: put nothing private in it.
- Do not add the `/api/websocket`, `/auth/`, `/api/` or `/` paths, and no `PathPrefix(/)`: Home Assistant's own API and login would then sit behind your passkey and nothing else, and they are not meant to be reachable by guests.
- **Do not add `/guest` URLs to a router without the middleware**, whatever the reason.
- Set HA Guest's **guest URL** option to `https://guest.home.example`. Otherwise the QR codes and invitation links it creates point to Home Assistant's own address, which bypasses Traefik (and, with the OPNsense rules in [opnsense.md](opnsense.md), is unreachable from the guest Wi-Fi, so the links would simply not work).
- Home Assistant's `configuration.yaml` must trust Traefik for the client address, and only Traefik:

  ```yaml
  http:
    use_x_forwarded_for: true
    trusted_proxies:
      - 192.168.1.20        # Traefik's address, as Home Assistant sees it. No ranges that include guests.
      - 2001:db8:1::20
  ```

## Invitation links behind the middleware

An HA Guest link adds **a second gate in front of the dashboard**, not instead of the passkey. For a guest opening `https://guest.home.example/guest?t=<token>`:

1. Traefik asks the portal first. Without a session the browser is redirected through the passkey sign-in, and after it returns to `/guest?t=<token>`, query included. The query string travels through the portal in the `rt` parameter and the sign-in attempt's stored return path (about ten minutes), and through Traefik's access log if you have one. **The invitation token is therefore seen by the portal and by your proxy logs.** That's a property of passing it in a URL; keep both logs private. The portal's own access log drops the query.
2. Only then does HA Guest see the request and check its token.

What this means in practice:

- **Link duration 0** (no link needed) is acceptable here only because the verified middleware is the gate. HA Guest itself would let in anyone on its allowed networks.
- **Permanent QR codes** never expire by themselves. Behind the middleware they are useful only to someone who also has an approved passkey and an elevated registered device, but they remain valid until you delete them. For a dashboard with locks, prefer named invitations with a short lifetime.
- **Existing links** created before you moved to this setup point at Home Assistant's own address. They stop working from the guest network once the firewall rules are in place, and they might work from elsewhere. Use **Revoke all guest links** (HA Guest) once, then issue new ones with the guest URL set to the new host.
- The passkey session (`__Host-gwa_session`, on `guest.home.example`) and the HA Guest token are independent. Revoking one doesn't revoke the other; to cut someone off completely, revoke the portal session or person, and revoke or let expire their invitation.

## Alternate routes that must be closed

Guests must have no way to reach the dashboard that skips the middleware, and no way to reach the rest of Home Assistant. Check each and test it from a guest device ([manual checklist](manual-test-checklist.md)).

| Route | How it is closed |
|---|---|
| Home Assistant's normal host name (`ha.home.example`) | not resolvable from the guest VLAN, or Traefik refuses it (an `ipAllowList` for the LAN); never added to a guest-reachable router |
| Direct address `http://192.168.1.30:8123` (IPv4 and IPv6) | OPNsense rule 7 in [opnsense.md](opnsense.md) |
| Any other reverse proxy that reaches Home Assistant | not reachable from the guest VLAN; only Traefik is |
| The portal's port 8080 | OPNsense rule 7 |
| Another Traefik router for the same host or the same backend | none: check the file provider and the Docker labels together; `exposedByDefault=false` |
| `/guest` on another host name that Traefik serves | no router for it |
| Encoded or dotted paths such as `/guest/..%2Fapi/` or `/api/ha_guest/../websocket` | **not verified** how your Traefik and Home Assistant treat them; test (checklist) and expect `404`/`401`/`403`, never a Home Assistant response |
| HA Cloud / Nabu Casa remote access | HA Guest's README says it refuses Cloud; verified-elevated access is local-only anyway. Do not enable remote access for this dashboard |

## HACS and upstream updates

HA Guest is third-party code that decides what guests can do inside Home Assistant, and the document above is true for the version reviewed (0.9.2, commit above). An update can change its paths, add endpoints (a camera feed, say), or change how links work.

- Turn off automatic updates for HA Guest in HACS, or pin it to the version you tested.
- Before you update, read its changelog. After you update, repeat the "HA Guest behind the middleware" section of the [manual checklist](manual-test-checklist.md) and look at the network tab again (check 1 above).
- Keep the path list in the Traefik router exact. If an update adds a path the dashboard needs, add it deliberately and don't switch to a prefix like `/api/`.
- Do not take a "move" or "rename" of the repository as a reason to switch the source of an installed copy without reading its code: the repository's default branch is currently a working branch, which suggests it is still changing quickly.

## What this does not give you

- **Authentication is per dashboard session, not per action.** After the passkey sign-in, a guest can operate every control on that dashboard until the session ends, door lock and garage included, with no fresh passkey prompt for each unlock. There is no way, in this setup, to give two signed-in guests different entities on the same HA Guest dashboard. If some people may open the door and others only the lights, use two dashboards on two hosts (two applications, each with its own audience), or leave the lock off.
- **Physical entry controls are a risk of their own.** A stolen valid session (cookie plus a device registered to that person on your guest Wi-Fi) opens the lock until the session ends or you revoke it. Use a short absolute and idle lifetime for this application, add `reauth_seconds`, and think about whether a lock belongs on a guest dashboard at all.
- **Revoking doesn't cut an open stream.** HA Guest's stream ends by itself after at most 300 seconds and HA Guest re-checks access on its heartbeats (verified from its source for 0.9.2). After revoking in the portal, the dashboard is gone within about that time, and the next request needs a sign-in. If the guest must be stopped immediately, block their device in OPNsense. See [traefik.md](traefik.md#long-lived-connections).
- **Cameras.** The source reviewed has no camera endpoint. Don't expect HA Guest to provide camera access, and don't route `/api/camera_proxy/` or any other Home Assistant path through the guest host.
- **The backend sees the session cookie.** See [protocol.md](protocol.md#what-the-backend-sees): Home Assistant can read it, and the cookie is only useful from that person's registered device on the guest network, for this one application. Do not enable request logging of headers in Home Assistant.
