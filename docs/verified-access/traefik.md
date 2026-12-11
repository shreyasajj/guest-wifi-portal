# Verified elevated access: Traefik

Traefik is the only way a guest reaches a verified website, so this page is the part of the setup you can get wrong most easily. The admin page's **Protected applications** > **Traefik configuration** generator writes the configuration below for each application you register, with its own host name and settings filled in. Use it, and use this page to understand what it wrote and to check it. The examples here were written by hand from the same design; if you find a difference between them and the generator's output, trust the generator for your version and report the difference.

Examples use `guest.home.example` for the protected website (HA Guest, see [ha-guest.md](ha-guest.md)), `wifi.home.example` for the portal's guest host and `guest-wifi-portal:8080` as the portal's address inside Traefik's Docker network. The application id is `guest-home`. Replace all of them.

Versions: Traefik v3. The option names below were checked against the [v3 ForwardAuth reference](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/). Where the Traefik documentation and this page could not be reconciled, the text says "not verified".

## What you need

For each verified website, three things:

1. A **middleware** that asks the portal (`forwardAuth`).
2. A **callback router** for `Host(guest.home.example) && PathPrefix(/_guest_auth/)`, pointing at the portal, with an explicit higher priority and **no authentication middleware**.
3. The **website router** for the host, with the middlewares in this order: IP allow list, Authelia (only if you use it), then the verified middleware.

## File provider

```yaml
http:
  middlewares:
    # Only the guest networks (and nothing else) may even reach the website.
    guest-home-guest-net-only:
      ipAllowList:
        sourceRange:
          - "10.0.20.0/24"
          - "2001:db8:20::/64"

    guest-home-verified-auth:
      forwardAuth:
        address: "http://guest-wifi-portal:8080/auth/verify?required_access=verified_elevated&app=guest-home"
        trustForwardHeader: false
        authRequestHeaders:
          - Cookie
          - Accept
          - User-Agent
          - Sec-Fetch-Mode
          - Sec-Fetch-Dest
          - Sec-Fetch-Site
        authResponseHeaders:
          - X-Guest-Access
          - X-Guest-Name

  routers:
    # 1. The sign-in endpoints on the website's own host: straight to the portal, no auth middleware.
    guest-home-guest-auth:
      rule: "Host(`guest.home.example`) && PathPrefix(`/_guest_auth/`)"
      entryPoints: ["websecure"]
      priority: 10000
      middlewares: ["guest-home-guest-net-only"]   # an allow list is fine here; the verified middleware is not
      service: guest-wifi-portal
      tls: {}

    # 2. The website. Path rules, if you add any, must keep a priority below the router above.
    guest-home:
      rule: "Host(`guest.home.example`)"
      entryPoints: ["websecure"]
      middlewares:
        - guest-home-guest-net-only
        # - authelia                      # only if you chain Authelia, see authelia.md
        - guest-home-verified-auth
      service: home-assistant
      tls: {}

  services:
    guest-wifi-portal:
      loadBalancer:
        servers: [{ url: "http://guest-wifi-portal:8080" }]
    home-assistant:
      loadBalancer:
        servers: [{ url: "http://192.168.1.30:8123" }]
```

The same websites' routers listen only on `websecure`. Do not add a `web` (port 80) router for them, or redirect `web` to `websecure` at the entrypoint.

## Docker labels

Equivalent labels (declare the middleware once; attach it to the website's container):

```yaml
services:
  portal:
    labels:
      - "traefik.enable=true"
      - "traefik.http.middlewares.guest-home-guest-net-only.ipallowlist.sourcerange=10.0.20.0/24,2001:db8:20::/64"
      - "traefik.http.middlewares.guest-home-verified-auth.forwardauth.address=http://guest-wifi-portal:8080/auth/verify?required_access=verified_elevated&app=guest-home"
      - "traefik.http.middlewares.guest-home-verified-auth.forwardauth.trustForwardHeader=false"
      - "traefik.http.middlewares.guest-home-verified-auth.forwardauth.authRequestHeaders=Cookie,Accept,User-Agent,Sec-Fetch-Mode,Sec-Fetch-Dest,Sec-Fetch-Site"
      - "traefik.http.middlewares.guest-home-verified-auth.forwardauth.authResponseHeaders=X-Guest-Access,X-Guest-Name"
      - "traefik.http.routers.guest-home-guest-auth.rule=Host(`guest.home.example`) && PathPrefix(`/_guest_auth/`)"
      - "traefik.http.routers.guest-home-guest-auth.entrypoints=websecure"
      - "traefik.http.routers.guest-home-guest-auth.priority=10000"
      - "traefik.http.routers.guest-home-guest-auth.middlewares=guest-home-guest-net-only@docker"
      - "traefik.http.routers.guest-home-guest-auth.tls=true"
      - "traefik.http.routers.guest-home-guest-auth.service=guest-wifi-portal"
      - "traefik.http.services.guest-wifi-portal.loadbalancer.server.port=8080"
```

and on the backend's container (or a file-provider router, as above):

```yaml
      - "traefik.http.routers.guest-home.rule=Host(`guest.home.example`)"
      - "traefik.http.routers.guest-home.entrypoints=websecure"
      - "traefik.http.routers.guest-home.tls=true"
      - "traefik.http.routers.guest-home.middlewares=guest-home-guest-net-only@docker,guest-home-verified-auth@docker"
```

With the Docker provider keep `exposedByDefault=false`, so no container gets an automatic router that skips the middleware.

## Why each option is set that way

| Option | Value | Why |
|---|---|---|
| `address` | `...?required_access=verified_elevated&app=<id>` | Traefik calls this URL as written. The portal takes the level and the application only from here, never from the client. A misspelled or extra parameter is `400`. |
| `trustForwardHeader` | `false` | The portal wants only the address Traefik itself saw. Traefik's reference marks this option deprecated and recommends configuring trusted IPs on the entrypoint instead ([source](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/)). Both mean the same for you: keep `forwardedHeaders.insecure` **false** on the entrypoint and never list the guest network in `forwardedHeaders.trustedIPs` ([entrypoint reference](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/)). The portal logs a startup error and disables passkeys if `TRUSTED_PROXIES` overlaps the guest networks. |
| `authRequestHeaders` | the six listed | Per the reference, headers not listed are not sent to the portal, and an empty list sends **all** headers. `Cookie` is required: without it every request looks signed out and the guest is sent to sign in forever. `Accept`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` decide redirect versus `401`; `Sec-Fetch-Site` lets the portal refuse cross-site state changes; `User-Agent` is for the admin's session list. Traefik always adds `X-Forwarded-For`, `-Host`, `-Uri`, `-Method`, `-Proto`. |
| `authResponseHeaders` | `X-Guest-Access`, `X-Guest-Name` | The backend learns who and what; listed headers replace any the guest sent. |
| `preserveLocationHeader` | not set | The portal's redirect `Location` is always an absolute URL (`https://guest.home.example/_guest_auth/start?...`). The reference says that with the default (`false`) a relative `Location` gets the auth server's domain; an absolute one isn't affected. Setting it to `true` is harmless. **Not verified** against a running Traefik; test 12 of the [checklist](manual-test-checklist.md) covers it. |
| `forwardBody` | not set | The portal never needs a request body, and the reference warns that reading it breaks streaming. |

How the guest sees a refusal: for a non-2xx answer the reference says "the response from the authentication server is returned" to the client. That is how the portal's `302` (to sign in), `401`, `403` pages and `503` reach the browser as they are.

If Traefik can't reach the portal at all, the request fails and the website is not served. What status Traefik uses for that is **not verified**; you don't need it, because nothing is allowed through.

## Router priority

Traefik sorts routers by priority. Without an explicit priority a router's priority is the length of its rule; a router with an explicit priority overrides that, and `0` is ignored ([routing rules and priority](https://doc.traefik.io/traefik/reference/routing-configuration/http/routing/rules-and-priority/)).

The callback router (`PathPrefix(/_guest_auth/)`) must win over the website router for the same host. By default its longer rule would already win, but the generator and the examples set an **explicit high priority (10000)**, so an added path rule or a long website rule can't take it over. If the website router ever catches `/_guest_auth/*`, the sign-in request goes through the verified middleware, is refused, redirected to `/_guest_auth/start`, and loops.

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
