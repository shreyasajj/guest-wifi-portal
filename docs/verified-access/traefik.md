# Verified elevated access: Traefik

Traefik is the only way a guest reaches a verified website, so this page is the part of the setup you can get wrong most easily. In the admin page, **Applications** (`/admin/apps`) lists your protected applications; each application's page (`/admin/apps/<id>`) has a **Traefik configuration** section that writes the configuration below for that application, as file-provider YAML and as Docker labels, with its own host name and settings, and shows its warnings. Use it, and use this page to understand and check what it wrote. The examples below are the generator's actual output for the example applications, with the options filled in as shown. The portal never applies the configuration; you copy it into your own Traefik setup.

Examples use `guest.home.example` for the protected website (HA Guest, see [ha-guest.md](ha-guest.md)), `wifi.home.example` for the portal's guest host, `guest-wifi-portal:8080` as the portal's address in Traefik's network, and `10.0.20.0/24` and `2001:db8:20::/64` as the guest networks (`FORWARD_AUTH_UNTRUSTED_NETWORKS`). Replace all of them.

Versions: the generated configuration targets **Traefik v3** only. Traefik v2 is not supported and not tested: it does not know some of the names the generator writes (for example `ipAllowList`, which v2 calls `ipWhiteList`), and its ForwardAuth behaviour was not checked. The option names were checked against the [v3 ForwardAuth reference](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/). Where the Traefik documentation could not settle something, the text says "not verified".

## What you need

For each verified website, three things (the generator writes all of them):

1. A **middleware** that asks the portal (`forwardAuth`): `<app>-verified-auth`.
2. A **sign-in router** `<app>-guest-auth` for `Host(guest.home.example) && PathPrefix(/_guest_auth/)`, pointing at the portal, with the explicit priority 10000 and **no sign-in middleware**.
3. The **website router** `<app>` for the host, with the middlewares in this order: IP allow list `<app>-guest-allowlist`, then your Authelia middleware if you name one, then `<app>-verified-auth`.

For a `standard` or `elevated` application the generator writes only the website router and the middleware, named `<app>-guest-access` (there is no sign-in router; those policies have no sign-in).

## File provider: a verified application

Output of the generator for application `guest-home` (policy verified elevated, no networks of its own, so the guest networks are used), options `entrypoint=websecure`, `cert_resolver=letsencrypt`, `portal_url=http://guest-wifi-portal:8080`, `backend_url=http://192.168.1.30:8123`:

```yaml
http:
  routers:
    # Sign-in callback and start pages. Higher priority than the application's router, no sign-in middleware
    # (it would loop), and it may sit behind the IP allowlist only.
    "guest-home-guest-auth":
      rule: "Host(`guest.home.example`) && PathPrefix(`/_guest_auth/`)"
      priority: 10000
      entryPoints:
        - "websecure"
      middlewares:
        - "guest-home-guest-allowlist"
      service: "guest-home-guest-portal"
      tls:
        certResolver: "letsencrypt"
    "guest-home":
      rule: "Host(`guest.home.example`)"
      entryPoints:
        - "websecure"
      middlewares:
        - "guest-home-guest-allowlist"
        - "guest-home-verified-auth"
      service: "guest-home-backend"
      tls:
        certResolver: "letsencrypt"
  middlewares:
    "guest-home-verified-auth":
      forwardAuth:
        address: "http://guest-wifi-portal:8080/auth/verify?required_access=verified_elevated&app=guest-home"
        trustForwardHeader: false
        authRequestHeaders:
          - "Cookie"
          - "Accept"
          - "User-Agent"
          - "Sec-Fetch-Mode"
          - "Sec-Fetch-Dest"
          - "Sec-Fetch-Site"
        authResponseHeaders:
          - "X-Guest-Access"
          - "X-Guest-Name"
    "guest-home-guest-allowlist":
      ipAllowList:
        sourceRange:
          - "10.0.20.0/24"
          - "2001:db8:20::/64"
  services:
    "guest-home-guest-portal":
      loadBalancer:
        servers:
          - url: "http://guest-wifi-portal:8080"
    "guest-home-backend":
      loadBalancer:
        servers:
          - url: "http://192.168.1.30:8123"
```

(The generator's output also begins with two comment lines naming the application. Every value is written as a double-quoted string.) Two things the generator can't know and you adjust by hand:

- The `guest-home-backend` service and the website router's rule. For HA Guest the router rule is narrowed to its three paths, see [ha-guest.md](ha-guest.md); the generator does that with the `path_prefix` option only for one prefix.
- The website router's `entryPoints` is the HTTPS entry point only. Do not add a port-80 router for the same host, or redirect port 80 to HTTPS at the entry point.

## File provider: an elevated application

For application `media` (policy elevated, its own network `10.0.20.0/24`, backend `http://192.168.1.40:8096`) the output is:

```yaml
http:
  routers:
    "media":
      rule: "Host(`media.home.example`)"
      entryPoints:
        - "websecure"
      middlewares:
        - "media-guest-allowlist"
        - "media-guest-access"
      service: "media-backend"
      tls:
        certResolver: "letsencrypt"
  middlewares:
    "media-guest-access":
      forwardAuth:
        address: "http://guest-wifi-portal:8080/auth/verify?required_access=elevated&app=media"
        trustForwardHeader: false
        authRequestHeaders:
          - "Cookie"
          - "Accept"
          - "User-Agent"
          - "Sec-Fetch-Mode"
          - "Sec-Fetch-Dest"
          - "Sec-Fetch-Site"
        authResponseHeaders:
          - "X-Guest-Access"
          - "X-Guest-Name"
    "media-guest-allowlist":
      ipAllowList:
        sourceRange:
          - "10.0.20.0/24"
  services:
    "media-backend":
      loadBalancer:
        servers:
          - url: "http://192.168.1.40:8096"
```

For standard and elevated applications the IP allow list is written only if the application lists networks of its own, and then it **restricts the website to those networks** (the LAN gets nothing). Without networks of its own, such an application has no allow list and clients outside the guest networks still pass without checks, as for any standard or elevated site.

## Docker labels

The same, as labels for the application's container (guest-home):

```yaml
labels:
  - "traefik.enable=true"
  - "traefik.http.routers.guest-home-guest-auth.rule=Host(`guest.home.example`) && PathPrefix(`/_guest_auth/`)"
  - "traefik.http.routers.guest-home-guest-auth.priority=10000"
  - "traefik.http.routers.guest-home-guest-auth.entrypoints=websecure"
  - "traefik.http.routers.guest-home-guest-auth.middlewares=guest-home-guest-allowlist"
  - "traefik.http.routers.guest-home-guest-auth.service=guest-wifi-portal"
  - "traefik.http.routers.guest-home-guest-auth.tls=true"
  - "traefik.http.routers.guest-home-guest-auth.tls.certresolver=letsencrypt"
  - "traefik.http.routers.guest-home.rule=Host(`guest.home.example`)"
  - "traefik.http.routers.guest-home.entrypoints=websecure"
  - "traefik.http.routers.guest-home.middlewares=guest-home-guest-allowlist,guest-home-verified-auth"
  - "traefik.http.routers.guest-home.tls=true"
  - "traefik.http.routers.guest-home.tls.certresolver=letsencrypt"
  - "traefik.http.middlewares.guest-home-verified-auth.forwardauth.address=http://guest-wifi-portal:8080/auth/verify?required_access=verified_elevated&app=guest-home"
  - "traefik.http.middlewares.guest-home-verified-auth.forwardauth.trustforwardheader=false"
  - "traefik.http.middlewares.guest-home-verified-auth.forwardauth.authrequestheaders=Cookie,Accept,User-Agent,Sec-Fetch-Mode,Sec-Fetch-Dest,Sec-Fetch-Site"
  - "traefik.http.middlewares.guest-home-verified-auth.forwardauth.authresponseheaders=X-Guest-Access,X-Guest-Name"
  - "traefik.http.middlewares.guest-home-guest-allowlist.ipallowlist.sourcerange=10.0.20.0/24,2001:db8:20::/64"
```

Here the sign-in router's service is `guest-wifi-portal`, the **name of the portal's existing Traefik service** (the `portal_service` option), which you declare once, for example on the portal's own container (`traefik.http.services.guest-wifi-portal.loadbalancer.server.port=8080`). The website router has no `service` label: Traefik uses the container the labels are on, so put these labels on the application's container. The labels carry no `@docker` suffix; if you mix providers, add it to names that live in another provider. With the Docker provider keep `exposedByDefault=false`, so no container gets an automatic router that skips the middleware.

## Generator options

The **Traefik configuration** view has these fields (as query or form parameters of the same names). Blank means the placeholder in the second column appears in the output, and the view lists the placeholders still in place.

| Option | Placeholder if blank | What it is |
|---|---|---|
| `entrypoint` | `<entrypoint>` | name of your HTTPS entry point (`websecure`) |
| `cert_resolver` | `<cert-resolver>` | your certificate resolver (`letsencrypt`) |
| `portal_url` | `http://<portal-host>:<port>` | where Traefik reaches the portal: used in the middleware `address`, and as the portal service in the file provider |
| `backend_url` | `http://<backend-host>:<port>` | the application's own backend, for the file provider's service |
| `portal_service` | `<portal-service>` | name of the portal's existing Traefik service, used only by the Docker labels' sign-in router of a verified application |
| `authelia_middleware` | none | name of your Authelia middleware, inserted after the allow list and before the portal check |
| `allowlist_middleware` | none | name of an existing IP allow list middleware to use instead of the generated `<app>-guest-allowlist`; then none is generated, and it is also used on the sign-in router |
| `path_prefix` | none | restricts the website router to `Host(...) && PathPrefix(<prefix>)`; not under `/_guest_auth/` |

Names must be letters, digits, `_ . @ -`; URLs must be `http(s)://host[:port]` without a path; the prefix must be a path. A value that doesn't fit is refused with an error, not written into the output.

## Warnings the generator can show

| Warning (in short) | What to do |
|---|---|
| the application is disabled | the portal denies every request for it until you enable it |
| the host name is the portal's own guest or admin host | use a separate host name; the portal refuses it as an application host anyway |
| ignored networks that are not valid CIDRs | fix the application's network list |
| (verified) no guest networks configured, `FORWARD_AUTH_UNTRUSTED_NETWORKS` empty | set it; verified access is denied for everyone, and no allow list can be generated |
| (verified) `PUBLIC_GUEST_URL` is not https | browsers only offer passkeys on https pages; fix the URL |
| (verified) passkeys are disabled, with the reasons | fix them (README, "Turn it on") |
| (verified) make the entry point HTTPS and forward `X-Forwarded-Proto` | always shown: the portal answers `403` "misconfigured" if the request did not arrive over https |
| (standard or elevated) clients outside the guest networks pass without any check, so "Selected people" restricts guests only | add an `ipAllowList` if the website must stay LAN-only |
| `TRUSTED_PROXIES` is empty | the portal can't trust Traefik's headers and every check fails; set it |
| `path_prefix` given: only paths under it are routed through the check | other paths on the host are not protected by this router |
| `authelia_middleware` given | Authelia runs before the portal check; the sign-in router is deliberately not behind Authelia |
| `allowlist_middleware` given | it is used on the sign-in router too; make sure it admits the guest networks |
| placeholders still in place | replace them (the list is shown) |

## Why each option is set that way

| Option | Value | Why |
|---|---|---|
| `address` | `...?required_access=verified_elevated&app=<id>` | Traefik calls this URL as written. The portal takes the level and the application only from here, never from the client. A misspelled or extra parameter is `400`. |
| `trustForwardHeader` | `false` | The portal wants only the address Traefik itself saw. Traefik's reference marks this option deprecated and recommends configuring trusted IPs on the entrypoint instead ([source](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/)). Both mean the same for you: keep `forwardedHeaders.insecure` **false** on the entrypoint and never list the guest network in `forwardedHeaders.trustedIPs` ([entrypoint reference](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/)). The portal logs a startup error and disables passkeys if `TRUSTED_PROXIES` overlaps the guest networks. |
| `authRequestHeaders` | the six listed | Per the reference, headers not listed are not sent to the portal, and an empty list sends **all** headers. `Cookie` is required: without it every request looks signed out and the guest is sent to sign in forever. `Accept`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` decide redirect versus `401`; `Sec-Fetch-Site` lets the portal refuse cross-site state changes; `User-Agent` is for the admin's session list. Traefik always adds `X-Forwarded-For`, `-Host`, `-Uri`, `-Method`, `-Proto`. |
| `authResponseHeaders` | `X-Guest-Access`, `X-Guest-Name` | The portal sends neither, so the backend receives none; listing them makes Traefik delete any copy the guest sent. |
| `preserveLocationHeader` | not set | The portal's redirect `Location` is always an absolute URL (`https://guest.home.example/_guest_auth/start?...`). The reference says that with the default (`false`) a relative `Location` gets the auth server's domain; an absolute one isn't affected. Setting it to `true` is harmless. **Not verified** against a running Traefik; test 12 of the [checklist](manual-test-checklist.md) covers it. |
| `forwardBody` | not set | The portal never needs a request body, and the reference warns that reading it breaks streaming. |

How the guest sees a refusal: for a non-2xx answer the reference says "the response from the authentication server is returned" to the client. That is how the portal's `302` (to sign in), `401`, `403` pages and `503` reach the browser as they are.

If Traefik can't reach the portal at all, Traefik answers 500 and the website is not served.

These behaviours are checked by `tests/integration/test_traefik.py`, which loads the generator's output into a real Traefik v3.6 container: the generated routers and middlewares load without errors (file provider and Docker labels); the `/_guest_auth/` router wins over the website router and skips ForwardAuth; a 302 from the portal reaches the browser with its `Location` and `Set-Cookie`; 401, 403 and 503 reach the browser and the website is not called; a client's own `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Uri`, `X-Guest-Access` and `X-Guest-Name` are replaced, not passed on; and dotted or encoded variants of the `/_guest_auth/` path never reach the website without a ForwardAuth call. The header results hold for an entrypoint without `forwardedHeaders.trustedIPs` or `insecure`; if your entrypoint sets either, run the manual checklist items for forged headers on your own Traefik.

## Router priority

Traefik sorts routers by priority. Without an explicit priority a router's priority is the length of its rule; a router with an explicit priority overrides that, and `0` is ignored ([routing rules and priority](https://doc.traefik.io/traefik/reference/routing-configuration/http/routing/rules-and-priority/)).

The sign-in router (`PathPrefix(/_guest_auth/)`) must win over the website router for the same host. By default its longer rule would already win, but the generator and the examples set an **explicit high priority (10000)**, so an added path rule or a long website rule can't take it over. If the website router ever catches `/_guest_auth/*`, the sign-in request goes through the verified middleware, is refused, redirected to `/_guest_auth/start`, and loops.

Rules about priorities:

- The callback router's priority is higher than any router for the same host.
- Any router for the same host name that does not carry the verified middleware is a hole, whatever its priority. A `HostRegexp` catch-all, a wildcard, a second router in another provider (Docker plus file), a `web` entrypoint router: check all of them.
- `PathPrefix` is a plain prefix match, so `PathPrefix(/guest)` also matches `/guest-admin`. In [ha-guest.md](ha-guest.md) the allowed paths are anchored accordingly.

## Order of middlewares

Traefik runs a router's middlewares in the listed order. Use: **IP allow list, Authelia (optional), verified**.

- The allow list first, so a request from outside the guest networks never reaches the portal or Authelia. This is in addition to the portal's own network check, which would answer `403` anyway.
- Authelia second, if you use it. See [authelia.md](authelia.md): for a guest host the Authelia rule must let the guest networks through, and passing Authelia does not count as a passkey.
- The verified middleware last. It is the one that decides.

The callback router may carry the allow list but never Authelia and never the verified middleware.

`ipAllowList` uses the remote address Traefik sees (no `ipStrategy` set), which for guest traffic that OPNsense routes without NAT is the guest's own address ([ipAllowList reference](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/ipallowlist/)). Don't set `ipStrategy.depth` or `excludedIPs` here unless another proxy sits in front of Traefik. (In Traefik v2 the middleware is named `ipWhiteList`.)

## Redirects, fetch and API calls

The same middleware serves page loads and background requests.

- A guest opens `https://guest.home.example/guest` and has no session: the browser asks for a page, the portal answers `302` to `/_guest_auth/start?rt=%2Fguest`, and the guest signs in and returns to `/guest`.
- A request the page's script makes (`fetch`, an event stream, a POST) with an expired session gets `401`, never a redirect, and is never replayed after signing in again. The page shows whatever the application shows for a failed call. The guest reloads the page, signs in, and repeats the action.
- A request with a tampered or foreign `X-Forwarded-*` header from the guest can't change this: Traefik overwrites those for the portal, and the portal ignores them unless a trusted proxy sent them.

## Long-lived connections

ForwardAuth runs when a request is received, which for a WebSocket is the upgrade request only. The reference does not describe re-checking an open connection, and the portal can't cut one. After you revoke a session, a person or a passkey, **new requests fail at once, but a stream that is already open continues** until it closes.

What you can do, without promising more than that:

- **Short session lifetimes** for websites that matter (minutes to an hour for door controls), and a short idle lifetime. A stream that ends and reconnects must pass the check again.
- **A connection limit in the application.** HA Guest's live-update stream is server-sent events that ends by itself after at most 300 seconds, and HA Guest re-checks the guest's access on each of its heartbeats (this is what its source shows; see [ha-guest.md](ha-guest.md)). Whether your version behaves the same: verify.
- **Timeouts in Traefik.** The entrypoint's `transport.respondingTimeouts` (`readTimeout` 60 s, `writeTimeout` 0 = none, `idleTimeout` 180 s by default) bound connections, but the reference does not say how they act on streams and WebSockets. A non-zero `writeTimeout` may cut long streams. **Not verified**: measure it before relying on it, and only on the entrypoint that serves guests.
- **Block the device** in OPNsense (this ends the guest's network access, and with it any open connection), then revoke.
- **Restart the backend**, the blunt option.

## Logs

The portal removes sign-in query strings (`tx`, `code`) from its own access log. Traefik's access log, if you enable it, records the request path, and may include the query string; the callback URL contains a one-time code that is already useless after one use or `AUTH_CODE_SECONDS`, but keep the log private. Whether Traefik can drop the query from logged paths is **not verified**. Never turn on request-header logging for these routers: it would record the session cookie.
