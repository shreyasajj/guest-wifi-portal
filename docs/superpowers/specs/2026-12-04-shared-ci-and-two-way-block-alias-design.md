# Shared CI and two-way blocked-MAC alias

Approved 2026-12-04.

## Why

- The portal runs in `ACCESS_MODE=alias` without a captive portal. OPNsense aliases are where the
  owner edits access by hand, so the dashboard has to follow those edits for the blocked alias the
  same way it already does for the allowed alias.
- Every repository of the owner moves to the shared CI in `shreyasajj/ci`, so reports, releases and
  Dependabot handling are the same everywhere.

## 1. Two-way blocked alias (`OPNSENSE_BLOCKED_ALIAS_NAME`)

Today `AccessController.sync_blocks` overwrites the alias with the DB's blocked set (one way).

New behavior, a three-way comparison against the alias content written or seen by the last
successful sync (stored in the DB):

- MAC in the alias, not in the last snapshot, not blocked in the DB: added by hand.
  - Known device: mark it blocked (`device_blocked`, actor `opnsense`), audit + event.
  - Unknown MAC: record it as an unidentified device with source `blocked`, audit + event.
- MAC in the last snapshot, gone from the alias, blocked in the DB: removed by hand.
  - Device blocked directly: unblock it (actor `opnsense`), audit + event.
  - Device covered only by a person block: write it back; a person block covers all devices.
- Dashboard changes keep writing to the alias immediately, as today.
- Wipe guard: when at least 2 MACs and more than half of the snapshot are gone at once, while the
  DB has blocks (a single hand removal that empties the alias is an unblock, not a wipe), treat it as an accident: restore the DB's set and audit a
  `block_alias_restored` warning (needs_review).
- No snapshot yet (first run after upgrade): hand additions are applied (a MAC moved by hand from the
  allowed alias would otherwise be deleted), nothing is unblocked, then the snapshot is saved.

Non-goals: no change to the allowed alias (already two-way), the zone, or the guest flow.

## 2. Shared CI

Caller workflows from `shreyasajj/ci@latest`, based on `templates/callers/python-app.yml`:

- `ci`: `python.yml`, Python 3.12, `source: app`, `unit: tests`, default ruff lint.
- `docker`: own job, image build + `/healthz` smoke test before merge.
- `report`: `report.yml`; required check `report / CI passed`.
- `version` (continues from the existing v0.1.13 tag), `build` (multi-arch GHCR push tagged with
  the version and `latest`, `packages: write` on that job only), `publish`.
- `automerge.yml`, `codeql-fix-prs.yml`, shared Dependabot config plus the docker ecosystem and its
  Python-minor ignore.
- Hash-pinned `requirements-test.txt` compiled from `requirements-test.in`.
- `AGENTS.md` with the shared rules; old `ruleset-main.json`/`protect-main.sh` and the in-repo
  Dependabot merge job removed.
- With the owner's OK: `setup_repo.py --apply`, then delete the old "Protect main" ruleset once the
  new check is green on the PR.

## Approaches considered

- Blocked alias: DB-wins (today) vs alias-wins vs two-way with a snapshot. Two-way chosen: it matches
  the allowed alias, and the wipe guard keeps an accidental alias clear from unblocking everyone.
- CI: keep the in-repo workflow vs the shared one. Shared chosen by the owner.

## Delivery

Two PRs from `origin/main`: CI first, then the alias change on top of it.
