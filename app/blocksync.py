"""Two-way sync of the blocked-MAC alias (OPNSENSE_BLOCKED_ALIAS_NAME) with the dashboard.

A MAC added to the alias by hand in OPNsense is blocked in the dashboard; a MAC removed by hand is
unblocked. The alias content written by the last sync is stored as a snapshot, so the portal's own
writes are not mistaken for hand edits.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from sqlmodel import Session, select

from .db import session_scope
from .diagnostics import set_step
from .events import audit
from .models import AliasSnapshot, Device, Person, UnidentifiedDevice, utcnow

# The snapshot of the blocked alias in the AliasSnapshot table.
SNAPSHOT_NAME = "blocked"
# UnidentifiedDevice source of an unknown MAC blocked by hand in OPNsense.
BLOCKED_SOURCE = "blocked"
# Audit actor for changes that come from hand edits in OPNsense.
OPNSENSE_ACTOR = "opnsense"


@dataclass
class BlockSyncPlan:
    added_known: set[str] = field(default_factory=set)  # hand-added, device known: block it
    added_unknown: set[str] = field(default_factory=set)  # hand-added, unknown MAC: track as blocked unidentified
    removed_direct: set[str] = field(default_factory=set)  # hand-removed, device blocked directly: unblock it
    removed_person: set[str] = field(default_factory=set)  # hand-removed, only its person is blocked: write back
    removed_unknown: set[str] = field(default_factory=set)  # hand-removed unknown MAC: forget its block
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
    blocked = device_blocked | person_blocked | unidentified_blocked
    # First sync after an upgrade (no snapshot): keep what was added by hand, but unblock nothing. Dropping
    # the additions would leave a MAC moved by hand out of both aliases, and the allowed-alias sync would
    # then delete its device from the portal.
    added = alias - (snapshot or set()) - blocked
    plan.added_known = added & known
    plan.added_unknown = added - known
    if snapshot is None:
        return plan
    # Only MACs still blocked in the DB count; the portal's own unblocks have already left the snapshot.
    removed = (snapshot - alias) & blocked
    if is_wipe(removed, snapshot):
        plan.wipe = True
        return plan
    plan.removed_direct = removed & device_blocked
    plan.removed_person = (removed & person_blocked) - device_blocked
    plan.removed_unknown = removed & unidentified_blocked
    return plan


def has_blocked_source(row: UnidentifiedDevice) -> bool:
    """An unknown MAC that was added to the blocked alias by hand in OPNsense."""
    return BLOCKED_SOURCE in row.sources.split(",")


def blocked_unidentified(session: Session) -> set[str]:
    return {u.mac for u in session.exec(select(UnidentifiedDevice)).all() if has_blocked_source(u)}


async def apply_hand_edits(services, session: Session) -> BlockSyncPlan | None:
    """Carry hand edits of the blocked alias into the dashboard. Runs before the reconciler writes the
    alias back, so the write keeps them. None when no blocked alias is configured."""
    client = services.access.blocked_client
    if client is None:
        return None
    # Read the alias and its snapshot together under the block lock, then the database: a block saved
    # in between is then already in the DB and is not mistaken for a MAC removed by hand.
    set_step("Read the blocked-MAC alias")
    alias, snapshot = await services.access.read_blocked_alias()
    session.expire_all()
    devices = {d.mac: d for d in session.exec(select(Device)).all()}
    owners = {p.contact_uid for p in session.exec(select(Person).where(Person.blocked == True)).all()}
    plan = plan_block_sync(
        alias,
        snapshot,
        device_blocked={m for m, d in devices.items() if d.blocked},
        person_blocked={m for m, d in devices.items() if d.person_uid in owners},
        unidentified_blocked=blocked_unidentified(session),
        known=set(devices),
    )

    for mac in sorted(plan.added_known):
        set_step("Block a device added to the blocked alias in OPNsense")
        await services.devices.block_device(session, devices[mac], actor=OPNSENSE_ACTOR)
    for mac in sorted(plan.added_unknown):
        set_step("Track an unknown MAC added to the blocked alias in OPNsense")
        now = utcnow()
        unknown = session.get(UnidentifiedDevice, mac)
        if unknown is None:
            unknown = UnidentifiedDevice(mac=mac, first_seen=now)
        sources = set(filter(None, unknown.sources.split(","))) | {BLOCKED_SOURCE}
        unknown.sources, unknown.last_seen = ",".join(sorted(sources)), now
        session.add(unknown)
        session.commit()
        audit(session, "unidentified_found", actor=OPNSENSE_ACTOR, target=mac, detail={"sources": unknown.sources})
        services.bus.publish(session, "unidentified_device", {"mac": mac, "ip": unknown.ip, "sources": unknown.sources})
        await services.access.block(mac)
    for mac in sorted(plan.removed_direct):
        set_step("Unblock a device removed from the blocked alias in OPNsense")
        await services.devices.unblock_device(session, devices[mac], actor=OPNSENSE_ACTOR)
    for mac in sorted(plan.removed_unknown):
        set_step("Forget an unknown MAC removed from the blocked alias in OPNsense")
        unknown = session.get(UnidentifiedDevice, mac)
        sources = set(filter(None, unknown.sources.split(","))) - {BLOCKED_SOURCE}
        if sources:
            unknown.sources = ",".join(sorted(sources))
            session.add(unknown)
        else:
            session.delete(unknown)
        session.commit()
        audit(session, "unidentified_unblocked", actor=OPNSENSE_ACTOR, target=mac)
    # A device blocked directly whose person is blocked too loses its own block, but the person block
    # keeps the MAC in the alias: explain that as well.
    reapplied = plan.removed_person | {m for m in plan.removed_direct if devices[m].person_uid in owners}
    if reapplied:
        audit(
            session,
            "person_block_reapplied",
            actor=OPNSENSE_ACTOR,
            detail={"macs": sorted(reapplied), "reason": "the owner is blocked; unblock the person instead"},
        )
    # A wipe is only detected against a snapshot, so the snapshot store exists here.
    store = services.access.block_snapshot
    wiped = frozenset((snapshot or set()) - alias)
    if plan.wipe and store.reported_wipe != wiped:
        store.reported_wipe = wiped  # until the restore is written, the same wipe is not reported again
        audit(
            session,
            "block_alias_restored",
            actor=OPNSENSE_ACTOR,
            needs_review=True,
            detail={
                "removed": sorted(wiped),
                "reason": "most of the blocked alias vanished at once; restored from the dashboard",
            },
        )
    return plan


class SnapshotStore:
    """Keeps the stored snapshot in step with every write the portal makes to the blocked alias.

    AccessController calls it under its block lock right after each successful alias write, so the
    snapshot always equals the alias minus hand edits made in OPNsense since."""

    def __init__(self) -> None:
        self.reported_wipe: frozenset[str] | None = None

    def load(self) -> set[str] | None:
        with session_scope() as session:
            row = session.get(AliasSnapshot, SNAPSHOT_NAME)
            return row.macs if row else None

    def replace(self, macs: set[str]) -> None:
        self._save(set(macs))
        self.reported_wipe = None

    def update(self, *, added: set[str] = frozenset(), removed: set[str] = frozenset()) -> None:
        """Apply the portal's own block/unblock. Before the first sync there is nothing to update."""
        current = self.load()
        if current is not None:
            self._save((current | set(added)) - set(removed))

    def _save(self, macs: set[str]) -> None:
        with session_scope() as session:
            row = session.get(AliasSnapshot, SNAPSHOT_NAME) or AliasSnapshot(name=SNAPSHOT_NAME)
            row.macs_json = json.dumps(sorted(macs))
            row.updated_at = utcnow()
            session.add(row)
            session.commit()
