# Shared CI and Two-Way Blocked Alias Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the portal to the shared `shreyasajj/ci` workflows, then make the blocked-MAC alias sync both ways with the dashboard.

**Architecture:** PR 1 replaces `.github/workflows/ci.yml` with callers of `shreyasajj/ci@latest` and adds hash-pinned test requirements. PR 2 adds a stored snapshot of the blocked alias, a pure `plan_block_sync()` that diffs alias vs snapshot vs DB, and wires it into `run_reconcile()` before the existing block enforcement.

**Tech Stack:** GitHub Actions (reusable workflows), pip-tools, Python 3.12, FastAPI, SQLModel, pytest + respx/httpx MockTransport fakes.

**Spec:** `docs/superpowers/specs/2026-12-04-shared-ci-and-two-way-block-alias-design.md`

## Global Constraints

- No mention of Claude, Claude Code or Anthropic in commits, PRs, code or docs; no Co-Authored-By or "Generated with" lines.
- Conventional commit messages (`feat:`, `fix:`, `ci:`, `docs:`, `style:`).
- Third-party actions pinned to full commit SHA; shared workflows used at `@latest`.
- Every dependency CI installs is pinned with hashes (pip-compile `--generate-hashes`).
- Python 3.12 (Dockerfile and tests run on it).
- Required status check: `report / CI passed`.
- Wipe guard: a sync is a wipe when `len(removed) >= 2 and 2 * len(removed) > len(snapshot)`, and the DB has blocks.
- Actor for changes coming from OPNsense hand edits: `"opnsense"`.

## Review Focus

- Admin with one blocked device removes it by hand (alias becomes empty): must unblock, not trigger the wipe guard. Test in Task 4.
- Admin blocks a device in the dashboard while the reconciler runs: the new block must not be read as "removed by hand". Snapshot is saved only from the set actually written under the lock. Test in Task 5.
- First reconcile after upgrade (no snapshot): DB wins, nothing gets unblocked. Test in Task 4.
- Hand-added MAC that is also in the allowed alias: must end up out of the allowed alias. Test in Task 5.
- MAC case/format differences in hand-typed alias content (`AA-BB-...`): normalized before diffing (`get_alias_macs` already normalizes). Test in Task 4.

---

## PR 1: shared CI (branch `ci/shared-workflows` from `origin/main`)

### Task 1: Pinned test requirements and ruff-clean tree

**Files:**
- Create: `requirements-test.in`, `requirements-test.txt` (generated)
- Delete: `requirements-dev.txt` (replaced; update references in README and Dockerfile if any)
- Modify: any `app/`, `tests/`, `scripts/` file ruff flags

- [ ] **Step 1:** `requirements-test.in` = `-r requirements.txt`, `pytest`, `pytest-asyncio`, `respx`, `pytest-cov`.
- [ ] **Step 2:** `uvx --python 3.12 --from pip-tools pip-compile --generate-hashes --allow-unsafe -o requirements-test.txt requirements-test.in` — Expected: file with `--hash=sha256:` lines.
- [ ] **Step 3:** In a fresh 3.12 venv: `pip install -r requirements-test.txt && python -m pytest -q` — Expected: all pass.
- [ ] **Step 4:** `uvx ruff@0.17.6 check .` and `uvx ruff@0.17.6 format --check .`; fix check findings by hand, apply `ruff format`. Re-run tests.
- [ ] **Step 5:** Commit `build: pin test dependencies with hashes` and `style: apply ruff format` separately.

### Task 2: Shared CI callers

**Files:**
- Replace: `.github/workflows/ci.yml` (from `templates/callers/python-app.yml`)
- Create: `.github/workflows/automerge.yml`, `.github/workflows/codeql-fix-prs.yml` (verbatim templates)
- Replace: `.github/dependabot.yml` (template python.yml + existing `docker` ecosystem block with its python-minor ignore, `fix(deps)` prefix, 7-day cooldown)
- Delete: `.github/ruleset-main.json`, `.github/protect-main.sh`
- Create: `AGENTS.md` (contents of `templates/AGENTS-rules.md` under a short heading)
- Modify: `README.md` CI section (shared CI, `report / CI passed`, release on every push, conventional commits drive versions)

ci.yml jobs:
- `ci`: `python.yml@latest`, `python-version: "3.12"`, `install: pip install -r requirements-test.txt`, `source: app`, `unit: tests`.
- `docker`: own job (contents: read). Steps: pinned checkout (`persist-credentials: false`), pinned buildx, pinned build-push `load: true`, the existing `/healthz` smoke test.
- `report`: needs `[ci, docker]`, template as is.
- `version`: template as is (tags exist, so it continues from v0.1.13).
- `build`: needs version, `packages: write` + `contents: read`; pinned checkout, qemu, buildx, login (ghcr, `GITHUB_TOKEN`), metadata (tags: version, `latest`, short sha), build-push multi-arch `linux/amd64,linux/arm64`. Adds a `release-image` artifact? No: `publish.yml` attaches only `release-*` artifacts and a glob matching nothing is skipped; release notes carry the image name via a short text file `release/IMAGE.txt` uploaded as `release-image` so the release names the image.
- `publish`: template as is.
- Concurrency block from the template.

Action SHAs: take them from the ci repo's own workflows/templates (checkout v7.0.1 `3d3c42e5…`, upload-artifact v7.0.2 `cf430e03…`); resolve docker/* SHAs with `gh api repos/docker/<action>/git/ref/tags/<tag>` for the versions currently used (setup-buildx v4, build-push v7, setup-qemu v4, login v4, metadata v6).

- [ ] **Step 1:** Write the files above.
- [ ] **Step 2:** `uvx --from actionlint-py actionlint` (or `zizmor` if available) — Expected: no errors.
- [ ] **Step 3:** Commit `ci: use the shared workflows from shreyasajj/ci`; push; open PR.
- [ ] **Step 4:** Watch the PR run — Expected: `report / CI passed` green, Lint/Tests/Coverage tables in the summary.

### Task 3: Repository settings

- [ ] **Step 1:** From the ci clone: `python3 scripts/setup_repo.py shreyasajj/guest-wifi-portal` (dry run); read warnings (expect the old "Protect main" ruleset 27006621 requiring `CI passed`).
- [ ] **Step 2:** Same with `--apply` (CI_APP_* env unset: the secrets already exist, the warning is expected).
- [ ] **Step 3:** After Task 2's check is green: `gh api -X DELETE repos/shreyasajj/guest-wifi-portal/rulesets/27006621`.
- [ ] **Step 4:** Merge is the owner's call; report the PR link.

---

## PR 2: two-way blocked alias (branch `feat/two-way-block-alias` from `ci/shared-workflows`)

### Task 4: Snapshot model and `plan_block_sync`

**Files:**
- Modify: `app/models.py` (new table)
- Create: `app/blocksync.py`
- Test: `tests/test_blocksync.py`

**Interfaces:**
- Produces:
  - `class AliasSnapshot(SQLModel, table=True)`: `name: str` (pk), `macs_json: str = "[]"`, `updated_at: datetime`; property `macs -> set[str]`.
  - `@dataclass class BlockSyncPlan`: `added_known: set[str]`, `added_unknown: set[str]`, `removed_direct: set[str]`, `removed_person: set[str]`, `wipe: bool`.
  - `plan_block_sync(alias: set[str], snapshot: set[str] | None, device_blocked: set[str], person_blocked: set[str], unidentified_blocked: set[str], known: set[str]) -> BlockSyncPlan`
    - `snapshot is None` → empty plan.
    - `added = alias - snapshot - device_blocked - person_blocked - unidentified_blocked`; split by `known`.
    - `removed = snapshot - alias`; wipe if `len(removed) >= 2 and 2*len(removed) > len(snapshot)` and `device_blocked | person_blocked | unidentified_blocked`; on wipe, `removed_*` stay empty.
    - otherwise `removed_direct = removed & device_blocked`, `removed_person = removed & person_blocked - device_blocked`; removed unidentified-blocked MACs need no field (their row simply loses the `blocked` source).

- [ ] **Step 1: Write failing tests** (`tests/test_blocksync.py`):
  - `test_first_run_without_snapshot_changes_nothing`: snapshot None, alias `{X}` → all sets empty, `wipe False`.
  - `test_hand_added_known_and_unknown`: snapshot `set()`, alias `{A, X}`, known `{A}` → `added_known == {A}`, `added_unknown == {X}`.
  - `test_single_removal_emptying_alias_unblocks`: snapshot `{A}`, alias `set()`, device_blocked `{A}` → `removed_direct == {A}`, `wipe False`.
  - `test_person_block_removal_is_reported_separately`: snapshot `{A}`, alias `set()`, person_blocked `{A}` → `removed_person == {A}`, `removed_direct == set()`.
  - `test_mass_removal_is_a_wipe`: snapshot `{A,B,C}`, alias `{C}`, device_blocked `{A,B,C}` → `wipe True`, `removed_direct == set()`.
  - `test_two_of_four_removed_is_not_a_wipe`: snapshot `{A,B,C,D}`, alias `{C,D}` → `wipe False`, `removed_direct == {A,B}`.
  - `test_already_blocked_macs_are_not_added`: snapshot `set()`, alias `{A}`, device_blocked `{A}` → `added_known == set()`.
- [ ] **Step 2:** `python -m pytest tests/test_blocksync.py -q` — Expected: ImportError/fail.
- [ ] **Step 3:** Implement the model and `plan_block_sync` as specified.
- [ ] **Step 4:** Re-run — Expected: pass; full suite passes.
- [ ] **Step 5:** Commit `feat: plan two-way sync of the blocked-MAC alias`.

### Task 5: Wire the sync into the reconciler

**Files:**
- Modify: `app/opnsense.py` (`AccessController.sync_blocks` returns `set[str] | None`: the set now in the alias, None when no blocked client)
- Modify: `app/workers.py` (`run_reconcile`)
- Modify: `tests/test_blocking.py` (`test_blocks_are_reenforced_if_manually_changed_in_opnsense` → block two devices so clearing the alias is a wipe)
- Test: `tests/test_blocking.py` (new tests below)

**Interfaces:**
- Consumes: `plan_block_sync`, `AliasSnapshot` (Task 4); existing `DeviceService.block_device/unblock_device(session, device, *, actor)`, `AccessController.block(*macs)`.
- Produces: `async def sync_block_alias(services, session) -> BlockSyncPlan | None` in `app/blocksync.py`, called by `run_reconcile` in place of the current `sync_blocks` call; unidentified rows with `"blocked"` in `sources`.

`sync_block_alias` order:
1. If no `blocked_client`: return None.
2. Read alias (`blocked_client.get_alias_macs()`), snapshot row `"blocked"`, DB sets, plan.
3. `added_known` → `block_device(..., actor="opnsense")`; `added_unknown` → upsert `UnidentifiedDevice` adding `blocked` to sources, audit `unidentified_found` with `{"sources": ...}`, publish `unidentified_device`, then `access.block(mac)`; `removed_direct` → `unblock_device(..., actor="opnsense")`; wipe → audit `block_alias_restored` with `needs_review=True`, detail `{"removed": sorted(...)}`.
4. `current_blocks()` (existing closure) also includes unidentified rows whose sources contain `blocked`; `written = await access.sync_blocks(current_blocks)`; save snapshot = `written`.

In `run_reconcile`, existing unidentified cleanup must keep rows whose sources contain `blocked` and whose MAC is still in the alias snapshot; merge the `blocked` source into rows the allowed-alias pass rewrites.

- [ ] **Step 1: Write failing tests** (fixture `blocking`, helpers `register` as in the file):
  - `test_hand_added_block_marks_known_device_blocked`: register A; reconcile once (snapshot); `opn.blocked_alias = [A]`; reconcile → device `blocked`, `opn.alias`/`opn.allowed` lack A, audit row `device_blocked` actor `opnsense`.
  - `test_hand_added_unknown_mac_is_tracked_as_blocked_unidentified`: reconcile; `opn.blocked_alias = [X]`; `opn.alias = [X]`; reconcile → `UnidentifiedDevice(X).sources` contains `blocked`, `X not in opn.alias`, `opn.blocked_alias == [X]`; reconcile again → row still there.
  - `test_hand_removed_block_unblocks_device`: register A, `block_device`, reconcile; `opn.blocked_alias = []`; reconcile → device not blocked, `opn.blocked_alias == []`, audit `device_unblocked` actor `opnsense`.
  - `test_hand_removed_person_block_is_restored`: register A for MAYA, `block_person`, reconcile; `opn.blocked_alias = []`; reconcile → `opn.blocked_alias == [A]`, person still blocked.
  - `test_mass_removal_restores_and_flags_review`: register A, B, block both and a third C; reconcile; `opn.blocked_alias = []`; reconcile → `sorted(opn.blocked_alias) == [A, B, C]`, an audit row `block_alias_restored` with `needs_review`.
  - `test_first_reconcile_without_snapshot_keeps_db_blocks`: block A, delete the snapshot row, `opn.blocked_alias = []`; reconcile → `opn.blocked_alias == [A]`, device still blocked.
  - `test_dashboard_block_during_reconcile_is_not_read_as_hand_removal`: monkeypatch `blocked_client.get_alias_macs` to block B through `block_device` after reading once; reconcile twice → B still blocked.
- [ ] **Step 2:** Run them — Expected: fail.
- [ ] **Step 3:** Implement `sync_block_alias` and the `run_reconcile`/`sync_blocks` changes.
- [ ] **Step 4:** `python -m pytest -q` — Expected: all pass (including the updated re-enforce test).
- [ ] **Step 5:** Commit `feat: follow hand edits of the blocked-MAC alias`.

### Task 6: Unidentified actions and docs

**Files:**
- Modify: `app/devices.py` (`remove_unidentified`: also `access.unblock(mac)` when the row's sources contain `blocked`; `adopt`: if the unidentified row was `blocked`, `block_device` the new device after registering, before returning)
- Modify: `app/templates/admin/_unidentified.html` (show a "Blocked" tag when sources contain `blocked`)
- Modify: `README.md` (the "Internet blocking…" section: the blocked alias is now two-way; hand add = block, hand remove = unblock, person-block exception, wipe guard rule)
- Test: `tests/test_blocking.py`

- [ ] **Step 1: Failing tests:**
  - `test_removing_blocked_unidentified_clears_alias`: X tracked as blocked unidentified → `remove_unidentified` → `opn.blocked_alias == []`, row gone.
  - `test_adopting_blocked_unidentified_keeps_it_blocked`: X blocked unidentified → `adopt(... MAYA ...)` → `Device(X).blocked`, `X not in opn.alias`, `opn.blocked_alias == [X]`.
- [ ] **Step 2:** Run — fail. **Step 3:** implement. **Step 4:** full suite passes.
- [ ] **Step 5:** Commit `feat: blocked state for unidentified devices` and `docs: describe the two-way blocked alias`; push; open PR 2 based on PR 1's branch.
