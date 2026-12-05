"""plan_block_sync: diff the blocked-MAC alias against the last synced snapshot and the DB."""

from app.blocksync import plan_block_sync

A, B, C, D, X = (f"aa:bb:cc:00:00:0{i}" for i in range(1, 6))


def plan(alias, snapshot, device_blocked=(), person_blocked=(), unidentified_blocked=(), known=()):
    return plan_block_sync(
        set(alias),
        None if snapshot is None else set(snapshot),
        set(device_blocked),
        set(person_blocked),
        set(unidentified_blocked),
        set(known),
    )


def test_first_run_without_snapshot_changes_nothing():
    p = plan({X}, None, device_blocked={A})
    assert (p.added_known, p.added_unknown, p.removed_direct, p.removed_person, p.removed_unknown, p.wipe) == (
        set(),
        set(),
        set(),
        set(),
        set(),
        False,
    )


def test_hand_added_known_and_unknown():
    p = plan({A, X}, set(), known={A})
    assert p.added_known == {A}
    assert p.added_unknown == {X}


def test_single_removal_emptying_alias_unblocks():
    p = plan(set(), {A}, device_blocked={A}, known={A})
    assert p.removed_direct == {A}
    assert not p.wipe


def test_person_block_removal_is_reported_separately():
    p = plan(set(), {A}, person_blocked={A}, known={A})
    assert p.removed_person == {A}
    assert p.removed_direct == set()


def test_device_and_person_block_counts_as_direct():
    p = plan(set(), {A}, device_blocked={A}, person_blocked={A}, known={A})
    assert p.removed_direct == {A}
    assert p.removed_person == set()


def test_mass_removal_is_a_wipe():
    p = plan({C}, {A, B, C}, device_blocked={A, B, C}, known={A, B, C})
    assert p.wipe
    assert p.removed_direct == set()


def test_two_of_four_removed_is_not_a_wipe():
    p = plan({C, D}, {A, B, C, D}, device_blocked={A, B, C, D}, known={A, B, C, D})
    assert not p.wipe
    assert p.removed_direct == {A, B}


def test_already_blocked_macs_are_not_added():
    p = plan({A, X}, set(), device_blocked={A}, unidentified_blocked={X}, known={A})
    assert p.added_known == set()
    assert p.added_unknown == set()


def test_hand_removed_unknown_mac_is_reported():
    p = plan(set(), {X}, unidentified_blocked={X})
    assert p.removed_unknown == {X}
