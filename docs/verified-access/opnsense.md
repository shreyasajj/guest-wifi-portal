# Verified elevated access: OPNsense rules

The portal can only protect what goes through Traefik. A guest who can reach the backend directly (Home Assistant on port 8123, a container port, another proxy) skips the middleware, so the firewall is part of the security. These rules go in addition to the ones in the README's [OPNsense setup](../../README.md#4-firewall-rules-on-guest-firewall--rules--guest-top-to-bottom). Write every rule for **IPv4 and IPv6**; a guest whose IPv6 address isn't covered is the usual way around.

Placeholders used below, replace them with yours:

| Placeholder | Example | Meaning |
|---|---|---|
| `GUEST net` | `10.0.20.0/24`, `2001:db8:20::/64` | the guest VLAN's IPv4 and IPv6 prefixes (the same ones as `FORWARD_AUTH_UNTRUSTED_NETWORKS`) |
| `TRAEFIK_V4`, `TRAEFIK_V6` | `192.168.1.20`, `2001:db8:1::20` | Traefik's addresses on the LAN, as guests reach them |
| `PRIVATE_NETS` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fd00::/8` plus your own global IPv6 LAN prefix | everything internal. Add your global IPv6 prefix (`2001:db8:1::/64`): `fd00::/8` does not cover it |
| `HA_HOST` | `192.168.1.30`, `2001:db8:1::30` | Home Assistant |
| `PORTAL_HOST` | `192.168.1.20:8080` | the portal's published port |

## Rules on the GUEST interface, in order

OPNsense evaluates interface rules top to bottom and the first match wins (with "quick", the default). Make a separate rule for each address family, or one rule with **IPv4+IPv6** where the address aliases allow it.

| # | Action | Family | Proto | Source | Destination | Port | Purpose |
|---|---|---|---|---|---|---|---|
| 1 | Pass | IPv4+IPv6 | TCP/UDP | GUEST net | This Firewall (GUEST address) | 53 | DNS |
| 2 | Pass | IPv6 | ICMPv6 | GUEST net | any | router solicitation/advertisement, neighbor discovery | IPv6 on the guest VLAN works. Keep to the ICMPv6 types OPNsense documents for it |
| 3 | Pass | IPv4 | TCP | GUEST net | `TRAEFIK_V4` | 443 | the portal's guest host and every protected website |
| 4 | Pass | IPv6 | TCP | GUEST net | `TRAEFIK_V6` | 443 | same, over IPv6 |
| 5 | Pass | any | any | `GUEST_AUTH_MACS` | `GUEST_EXTRA` | any | your existing extra access (not for backends of verified websites) |
| 6 | **Block** | IPv4+IPv6 | any | GUEST net | This Firewall | any | no GUI/SSH on the router |
| 7 | **Block** | IPv4+IPv6 | any | GUEST net | `PRIVATE_NETS` | any | no LAN, no backends, no Home Assistant, no portal port, no other VLAN. This is what keeps guests off `HA_HOST:8123` and `PORTAL_HOST` |
| 8 | Pass | IPv4+IPv6 | any | GUEST net | any | any | internet |

What each rule is for in this feature:

- **Rules 3 and 4 are the only openings into your network.** A guest reaches Traefik on 443 and nothing else. Every protected website's DNS name points at `TRAEFIK_V4`/`TRAEFIK_V6`.
- **Rule 5 must not name a backend of a verified website** (for example Home Assistant). If it does, the guest reaches the backend without Traefik. If you give guests the TV or a printer through `GUEST_EXTRA`, keep it to those.
- **Rule 7 is the one that closes the backends.** It must come before the internet rule. Check that it covers the backend's address in both families. If Home Assistant is on a global IPv6 prefix that `PRIVATE_NETS` lacks, rule 8 lets guests reach it over IPv6.
- Use **Block**, not Reject, if you prefer silence; either way guests can't connect. Tests below expect a timeout or a refusal.
- If you moved the DNS or the NTP of the guests to the firewall, add them to rule 1.

### What a firewall can't do

The firewall can't tell `wifi.home.example` from `wifi-admin.home.example` from `guest.home.example`: they are all `TRAEFIK:443`. So guests can open a TCP connection to Traefik for every host name it serves. What stops them is Traefik, not OPNsense:

- the admin host has an `ipAllowList` for your LAN (README, [Reverse proxy](../../README.md#reverse-proxy-and-client-identification)) and the portal itself refuses `/admin` and `/api` outside `ADMIN_ALLOWED_NETWORKS`;
- every other site on that Traefik is behind a ForwardAuth middleware or its own login (README, [Traefik ForwardAuth](../../README.md#traefik-forwardauth-standard-and-elevated-access));
- every verified website carries the verified middleware.

If you want a stronger separation, give guests a second Traefik (or a second entrypoint with its own address) that serves only the portal's guest host and the protected websites, and point rule 3/4 at that address. This is optional.

### Don't let anything bypass Traefik

- **No published backend ports.** The backend container has no `ports:` entry; it sits on Traefik's internal Docker network. Home Assistant on the host can't avoid listening on 8123, so rule 7 and Home Assistant's own `http:` settings (below) are what protect it.
- **No NAT reflection or hairpin NAT** for the guest VLAN. If an OPNsense port-forward rewrites guest traffic to Traefik's WAN address, the guest would arrive with a rewritten source address and the portal could not identify the device. The portal sees the guest's own address when OPNsense *routes* guest traffic to Traefik. Keep **Reflection for port forwards** off for the guest interface.
- **Home Assistant's `http:`.** If HA Guest needs the client address, Home Assistant must be told which proxy to trust (`use_x_forwarded_for: true`, `trusted_proxies: [Traefik's address]`); keep that list to Traefik only. See [ha-guest.md](ha-guest.md).
- **Other proxies.** A second reverse proxy that reaches Home Assistant and is reachable from the guest VLAN is a second way in. Rule 3/4 allow only Traefik.
- **Don't add the guest network to `TRUSTED_PROXIES`**, and don't put a proxy inside the guest VLAN. The portal refuses to enable passkeys if they overlap.

## Test from a guest device

Use a registered, elevated guest device on the guest Wi-Fi with a terminal (a laptop; on a phone, use a terminal app). Expectations assume rules as above. Write down the results when you have them.

| # | Test | Expected |
|---|---|---|
| 1 | `curl -sS -m 8 -o /dev/null -w '%{http_code}\n' https://wifi.home.example/healthz` | `200` |
| 2 | `curl -sS -m 8 -o /dev/null -w '%{http_code}\n' https://guest.home.example/` | not `200`. Without a session: `401` (curl sends no HTML preference) |
| 3 | `curl -sS -m 8 -o /dev/null -w '%{http_code} %{redirect_url}\n' -H 'Accept: text/html' -H 'Sec-Fetch-Mode: navigate' https://guest.home.example/` | `302` to `https://guest.home.example/_guest_auth/start?rt=%2F` |
| 4 | `curl -sS --connect-timeout 5 http://192.168.1.30:8123/` (Home Assistant, IPv4) | exit code 28 (timeout) or connection refused. **Never** an HTML page |
| 5 | `curl -g -sS --connect-timeout 5 'http://[2001:db8:1::30]:8123/'` (Home Assistant, IPv6) | timeout or refused |
| 6 | `curl -sS --connect-timeout 5 http://192.168.1.20:8080/healthz` (the portal's port) | timeout or refused |
| 7 | `curl -sS --connect-timeout 5 http://<backend container address>:<port>/` for each protected backend | timeout or refused |
| 8 | `curl -sS -m 8 -o /dev/null -w '%{http_code}\n' https://wifi-admin.home.example/admin` | not `200` (a `403`/`404`, or a timeout) |
| 9 | `curl -sS --connect-timeout 5 https://ha.home.example/` (Home Assistant's normal host name), if it resolves for guests | must not show Home Assistant's login. Best: it doesn't resolve to a reachable address, or Traefik refuses it |
| 10 | `curl -sS --connect-timeout 5 http://192.168.1.20/` (Traefik on port 80) | timeout or refused |
| 11 | `curl -6 -sS -m 8 -o /dev/null -w '%{http_code}\n' https://guest.home.example/` if the host name has an AAAA record | the same answer as the IPv4 test 2 |
| 12 | From a **second, unregistered** device on the guest Wi-Fi: test 2 | `403` with the portal's "only available to registered devices" text |

Also change the connection family on purpose: `curl -4` and `curl -6` to the same names must behave the same. After every rule or Traefik change, run the whole table again. The same tests are listed in the [manual checklist](manual-test-checklist.md).

If a test passes where it should fail, look first at the rule order (a pass rule above the block), the address family of the block rule, and an alias that lacks the IPv6 prefix. OPNsense's **Firewall > Log Files > Live View** shows which rule matched a guest's connection attempt.
