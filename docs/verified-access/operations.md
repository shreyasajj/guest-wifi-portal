# Verified elevated access: install, upgrade, back up, recover, troubleshoot

## Install

1. **Hosts and certificates.** Pick the guest host (`wifi.home.example`, already in use for the guest page) and one host name per protected website (`guest.home.example`). All need valid HTTPS certificates; WebAuthn refuses an `http://` origin, and the website's session cookie is `Secure`. Their DNS names must resolve for guests to Traefik's address (IPv4 and IPv6, [opnsense.md](opnsense.md)).
2. **Settings in `.env`** (see the README's [settings table](../../README.md#settings), and `.env.example`):

   ```ini
   PUBLIC_GUEST_URL=https://wifi.home.example
   FORWARD_AUTH_UNTRUSTED_NETWORKS=10.0.20.0/24,2001:db8:20::/64
   TRUSTED_PROXIES=172.30.0.0/24           # Traefik's address as the portal sees it; never a guest network
   SECRET_KEY=<at least 32 random characters>
   ```

   The relying party id defaults to the host of `PUBLIC_GUEST_URL`. **Decide it once.** A passkey is tied to the relying party id: if `wifi.home.example` becomes something else later, every passkey stops working and everyone has to enroll again. Using a shared parent domain (`WEBAUTHN_RP_ID=home.example`, with `WEBAUTHN_ORIGINS=https://wifi.home.example`) allows moving the guest host later within that domain, at the price of a wider id.
3. `docker compose pull && docker compose up -d`. The tables the feature needs are created at startup. Check `docker compose logs portal`: if passkeys are off, a line says why (`FORWARD_AUTH_UNTRUSTED_NETWORKS is empty`, `SECRET_KEY is the default or shorter than 32 characters`, `TRUSTED_PROXIES entry ... overlaps the guest networks`, an origin that isn't `https://`).
4. Register each website in the admin page under **Applications** (`/admin/apps`), copy the generated Traefik configuration, apply the OPNsense rules, and run the [manual checklist](manual-test-checklist.md).
5. Optional, for Home Assistant notifications: install the matching version of the Home Assistant integration (its own repository); a passkey request then sends a notification that opens the admin page for that request.

Elevated people are offered a passkey automatically after signing in to the Wi-Fi. Standard guests are not, and get `403` on passkey pages.

## Upgrade

The portal upgrades like it always did: a new image, `docker compose pull && docker compose up -d` (or the update timer). There is no migration tool. At startup the portal creates missing tables and adds missing columns by hand-written steps in `app/db.py`. The passkey and application tables are new tables only; no existing table was changed for this feature, so an upgrade is additive.

Before the first upgrade to a version with this feature, make a backup (next section). Afterwards:

- Check the logs for the startup lines about passkeys.
- Existing standard and elevated middlewares are unchanged. Their addresses (`required_access=standard|elevated`) still work.
- The Home Assistant integration should be upgraded at the same time, if you use its passkey notifications.

## Back up

The whole state is one SQLite database, **`/data/portal.db`** inside the container, in the Docker volume `portal-data` (full name `<compose project>_portal-data`, usually `guest-wifi-portal_portal-data`; `docker volume ls` shows it). It runs in WAL mode, so copying only `portal.db` while the portal runs can miss recent changes (they sit in `portal.db-wal`). Use SQLite's backup, which gives a consistent copy:

```bash
docker compose exec portal python -c "import sqlite3; s = sqlite3.connect('/data/portal.db'); d = sqlite3.connect('/data/backup.db'); s.backup(d); d.close()"
docker compose cp portal:/data/backup.db ./portal-$(date +%F).db
docker compose exec portal rm /data/backup.db
```

If you use a bind mount (`./data:/data`) back up the same way, or stop the portal and copy `portal.db` together with any `portal.db-wal` and `portal.db-shm` next to it.

It contains the people, devices, passkeys (public keys only; no private key ever leaves the guest's device), sessions (only hashes of tokens), audit log and settings. Keep it as private as `.env`. `.env` is not in the database; back it up separately.

## Roll back

New tables are additive, and an older image doesn't know them: it ignores them and runs as before. So the usual rollback is:

1. Stop the portal: `docker compose stop portal`.
2. Pin the earlier image in `.env`: `PORTAL_IMAGE=ghcr.io/<you>/guest-wifi-portal:sha-<previous>` (the tag is on the package page). Without this the update timer pulls `:latest` again.
3. `docker compose up -d portal`.

That is enough if you only want the old code and can keep the data. What happens to verified websites on an older image: the old image doesn't understand `app=`; the verified middleware answers `400` ("misconfigured") and the website is unreachable, which is the safe outcome. Standard and elevated middlewares keep working.

To also go back to the data as it was, restore the **database file backup** made before the upgrade:

```bash
docker compose stop portal
docker compose run --rm --no-deps --entrypoint sh portal -c "rm -f /data/portal.db-wal /data/portal.db-shm"
docker compose cp ./portal-2026-12-11.db portal:/data/portal.db
docker compose up -d portal
```

(The entrypoint fixes the file's ownership at start.) **A restored backup brings back what it held then**, including passkeys that you have since revoked and sessions that have since ended or been revoked. After a restore: for everyone whose access changed since the backup, **Reset passkeys**; for each application, **Revoke all sessions**; check blocked people and revoked devices again.

## Lost passkeys and recovery

| Situation | What happens | What you do |
|---|---|---|
| The guest has a second approved passkey | they sign in with it | nothing; revoke the lost one on their passkeys page (People > the person's **Passkeys** chip, `/admin/people/<uid>/passkeys`) |
| The guest lost their only passkey (new phone, no sync) | they can't sign in to verified websites, and **can't enroll a new one by themselves**: the portal knows they had one and says to contact you | **Reset passkeys** (at the bottom of the same passkeys page). Enrollment opens again; their new request is marked as a replacement. Confirm who it is first, over a channel you start |
| The guest forgot to ask, or the request expired (`PASSKEY_PENDING_TTL_SECONDS`) | no passkey | they ask again; approve it |
| A passkey was stolen or you aren't sure | the thief still needs a registered device of that person | revoke that passkey (its sessions end at once) or reset all |

**Reset passkeys** revokes every passkey and request of the person, ends all of their sessions, bumps their passkey generation and reopens enrollment. It needs an admin sign-in at most `ADMIN_SENSITIVE_REAUTH_SECONDS` old (default 15 minutes), and a confirmation. It leaves their contact, devices, Wi-Fi access, grants and ordinary elevated access untouched: a guest without a passkey keeps their Wi-Fi and the standard and elevated websites. Only verified websites are closed to them.

Approving a request: the dashboard's **Passkey requests** block (its badge counts pending passkey requests together with Wi-Fi approvals) has **Review and decide** and **Deny**; **Approve** is on the request page `/admin/passkeys/<id>`, which is also what the Home Assistant notification opens. The page shows the person, the kind of request (first, additional, replacement), the requesting device and whether it is their tracked phone, when that device first registered (with a warning if that was recent), the authenticator's reported details and the confirm code. The confirm code only ties the request to a screen. Call the contact's stored number, or speak to them in person, then approve.

## Logs

- The portal's access log drops query strings for `/_guest_auth/`, `/auth/passkey` and `/passkeys` (they carry sign-in values).
- Never enable header or cookie logging in Traefik, Home Assistant or any proxy on the path of a verified website; the session cookie would be written down.
- Refused verified requests are logged as warnings with the reason (`forward auth: denied verified_elevated access to guest.home.example for 10.0.20.50 (mac ...): session_expired`), unless `FORWARD_AUTH_LOG_DENIALS=false`.
- On a person's passkeys page the column **Approved by** shows the admin who approved a passkey and **Revoked by** the admin who revoked it (or reset the person's passkeys). Revoking keeps the approver, so a revoked passkey shows both. The request page shows who denied, cancelled or expired a request (`guest` or `system` for the last two). The History table of that page and the audit log (`passkey_approved`, `passkey_revoked`, `passkeys_reset`) record the same.
- Audit log (admin page): `passkey_requested`, `passkey_approved`, `passkey_denied`, `passkey_expired`, `passkey_cancelled`, `passkey_revoked`, `passkeys_reset`, `passkey_login`, `passkey_login_failed`, `passkey_stepup`, `passkey_counter_regression`, `app_created`, `app_updated`, `app_deleted`, `app_grant_added`, `app_grant_removed`, `app_session_started`, `app_session_revoked`. Entries name credentials by the portal's own handle, never a key, token or code.
- Traefik's access log: see [traefik.md](traefik.md#logs).

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Every verified request answers `503` | passkeys are disabled (the startup log says why), or the database or OPNsense is unreachable |
| `403` "This service is only available to registered devices" | the guest device isn't registered, or the client isn't in the guest networks (a trusted-LAN machine always gets this on a verified website) |
| `403` "you do not have permission" | the person isn't elevated, is blocked, isn't granted this application (audience **selected**), the application is disabled, or a cross-site request was refused |
| `403` with a generic "not available" page, and an error in the log | misconfigured middleware: wrong `app=`, `required_access` not matching the application's policy, the middleware on a router with a different host, or `X-Forwarded-Proto` not `https` |
| endless redirects between the website and `/_guest_auth/start` | `Cookie` missing from `authRequestHeaders` (the portal never sees the session); the website's cookie isn't stored (a browser blocking cookies, or the page served over `http://`); or the callback router lost priority and `/_guest_auth/*` goes through the verified middleware |
| the sign-in page says "Not available" or the wrong person | the device behind it isn't identified: ARP/NDP doesn't know the IP (NAT between guest and Traefik, `GUEST_INTERFACES` wrong), or the address isn't in the guest networks |
| passkey prompt does nothing, or "not allowed" in the browser | the page isn't on the relying party id's origin (`WEBAUTHN_ORIGINS`), the certificate isn't valid, or the browser refused (private mode, a blocked extension) |
| `401` on a dashboard's background calls after some time | the session ended or went idle; reload the page |
| guest says the Wi-Fi works but passkey enrollment isn't offered | the person isn't elevated, or the guest pressed "Maybe later" (the manage page is at `/passkeys` on the guest host) |
| a pending request never appears on the dashboard | the request came from a different browser than it was started from, or expired; check the audit log |
| sign-in works on a phone but not on a laptop | the laptop isn't a registered device of that person, or its browser can't use a phone as the authenticator |
| a new image won't start passkeys after a change of host names | `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGINS` don't contain the guest host; see the startup log |
