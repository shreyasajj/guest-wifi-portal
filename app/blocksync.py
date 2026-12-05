"""Two-way sync of the blocked-MAC alias (OPNSENSE_BLOCKED_ALIAS_NAME) with the dashboard.

A MAC added to the alias by hand in OPNsense is blocked in the dashboard; a MAC removed by hand is
unblocked. The alias content written by the last sync is stored as a snapshot, so the portal's own
writes are not mistaken for hand edits.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# The snapshot of the blocked alias in the AliasSnapshot table.
SNAPSHOT_NAME = "blocked"


@dataclass
class BlockSyncPlan:
    added_known: set[str] = field(default_factory=set)  # hand-added, device known: block it
    added_unknown: set[str] = field(default_factory=set)  # hand-added, unknown MAC: track as blocked unidentified
    removed_direct: set[str] = field(default_factory=set)  # hand-removed, device blocked directly: unblock it
    removed_person: set[str] = field(default_factory=set)  # hand-removed, only its person is blocked: write back
    wipe: bool = False  # most of the alias vanished at once: restore it instead of unblocking


def is_wipe(removed: set[str], snapshot: set[str]) -> bool:
    """At least 2 MACs and more than half of the snapshot gone in one sync. A single hand removal,
    even one that empties the alias, is an unblock."""
    return len(removed) >= 2 and 2 * len(removed) > len(snapshot)


def plan_block_sync(
    alias: set[str],
    snapshot: set[str] | None,
    device_blocked: set[str],
    person_blocked: set[str],
    unidentified_blocked: set[str],
    known: set[str],
) -> BlockSyncPlan:
    plan = BlockSyncPlan()
    if snapshot is None:  # first sync after an upgrade: the DB wins
        return plan
    blocked = device_blocked | person_blocked | unidentified_blocked
    added = alias - snapshot - blocked
    plan.added_known = added & known
    plan.added_unknown = added - known
    removed = snapshot - alias
    if blocked and is_wipe(removed, snapshot):
        plan.wipe = True
        return plan
    plan.removed_direct = removed & device_blocked
    plan.removed_person = (removed & person_blocked) - device_blocked
    return plan
