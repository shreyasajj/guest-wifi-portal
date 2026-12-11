# Verified elevated access: Authelia

Authelia stays what it was: the login for your own and administrative applications. Verified elevated access does not replace it, and Authelia does not replace the passkey. This page says how to place the two in one middleware chain, and what to avoid. You may also use no Authelia at all on a guest website, which is the simplest and the usual choice for a guest dashboard: guests have no Authelia account.

## The point to remember

**An Authelia `bypass` is not a passkey check.** If an Authelia rule lets the guest networks through with `policy: bypass`, Authelia has only decided not to ask for a login. The request still has to pass the verified middleware after it, and that one decides. Nothing in the portal looks at what Authelia did, and nothing should treat a pass from Authelia as proof of identity for guests. Conversely, a verified website does not become reachable for guests by adding an Authelia rule: guests have no Authelia session.

## Middleware order and loops

Order on the website's router: `ipAllowList`, then `authelia`, then the verified middleware (see [traefik.md](traefik.md#order-of-middlewares)).

Three loops to avoid:

1. **`/_guest_auth/*` behind Authelia.** If the callback router (`Host(guest.home.example) && PathPrefix(/_guest_auth/)`) carried Authelia, a guest's sign-in request would be redirected to Authelia's login, which a guest can't complete. Keep the callback router free of Authelia and of the verified middleware. It can carry the IP allow list.
2. **The guest host (`wifi.home.example`) behind Authelia.** The guest host serves the passkey pages; if it required an Authelia login the guest could never reach it. It isn't an application and has no verified middleware.
3. **Authelia redirecting guests.** For a guest website, if Authelia's rules don't let guests through, Authelia answers every guest request with a redirect to its login, and the verified middleware never runs. Either leave Authelia off the website's router, or add an Authelia rule for that host that lets the guest networks pass (below).

## If you chain Authelia

Chain Authelia only if you need it as a perimeter for the same host for other clients. Verified websites answer `403` to every client outside the guest networks, including your trusted LAN, so there is rarely a reason to. If you still want it, this is how.

Authelia middleware (from [Authelia's Traefik guide](https://www.authelia.com/integration/proxies/traefik/)):

```yaml
http:
  middlewares:
    authelia:
      forwardAuth:
        address: "http://authelia:9091/api/authz/forward-auth"
        trustForwardHeader: true
        authResponseHeaders: [Remote-User, Remote-Groups, Remote-Email, Remote-Name]
```

That page uses `trustForwardHeader: true` for Authelia; its warning is that any `trustedIPs` shown there are examples "NOT meant for production use": list only your real proxies. The setting concerns Authelia's own middleware; keep it `false` on the portal's middleware as in [traefik.md](traefik.md). Authelia's `networks` criterion matches the first address of `X-Forwarded-For` ([access control reference](https://www.authelia.com/configuration/security/access-control/)), so the entrypoint must not trust a header a guest can set.

An Authelia rule for the guest website that lets the guest networks through and leaves everything else to Authelia's normal policy:

```yaml
access_control:
  default_policy: deny
  rules:
    - domain: guest.home.example
      networks:
        - 10.0.20.0/24
        - 2001:db8:20::/64
      policy: bypass
    # your other rules, including a rule for guest.home.example from elsewhere if you want one
```

Authelia checks rules from top to bottom and the first one whose criteria all match decides ([reference](https://www.authelia.com/configuration/security/access-control/)). A broad `bypass` placed early overrides stricter rules below it, so keep this rule scoped to the one domain and the guest networks, and test it with `authelia access-control check-policy`.

That rule means "Authelia has no opinion on guests". After it the verified middleware runs and requires the passkey session. If you instead used `policy: one_factor` for guests, they would be stuck at Authelia's login.

## The portal's admin sign-in

The admin page's Authelia/OIDC sign-in ([README](../../README.md#admin-sign-in-with-authelia)) is a separate thing. It lives on the admin host and signs **you** in. It has no part in the guest passkey flow, and approving a passkey needs only your admin session (and, for **Reset passkeys**, a sign-in at most `ADMIN_SENSITIVE_REAUTH_SECONDS` old).

## Checks

Do these from a guest device (see the [manual checklist](manual-test-checklist.md) for the full list):

- With Authelia chained and the bypass rule on: the website still asks for a passkey sign-in, and a guest without a session never sees the dashboard.
- Remove the bypass rule: guests are redirected to Authelia. That is the loop warning above.
- `https://guest.home.example/_guest_auth/start` reaches the portal and not Authelia.
