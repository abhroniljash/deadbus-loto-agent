from __future__ import annotations

import threading
import time

from deadbus.confirmation import ConfirmationAuthority
from deadbus.engine import LotoEngine
from deadbus.models import FeederState, OperatorRole
from deadbus.store import InMemoryStateStore, default_operators


def _setup() -> tuple[InMemoryStateStore, ConfirmationAuthority, LotoEngine, dict]:
    store = InMemoryStateStore()
    conf = ConfirmationAuthority(secret_key=b"test-hmac-key-32-bytes-long-0001")
    ops = default_operators()
    engine = LotoEngine(store, conf, ops)
    return store, conf, engine, ops


def test_full_hv_loto_lifecycle() -> None:
    store, conf, engine, ops = _setup()
    mchen = ops["op-mchen"]
    rpatel = ops["op-rpatel"]
    dkow = ops["op-dkowalski"]

    # 1. Open isolation permit on FDR-14B (breaker already OPEN)
    r1 = engine.open_isolation_permit(
        equipment_id="FDR-14B",
        work_order_id="WO-2026501",
        scope_note="Clean 13.8kV bus insulators",
        caller=mchen,
    )
    assert r1.allowed
    assert r1.data["state"] == FeederState.ISOLATED.value

    # 2. Group lockout: two workers apply personal locks
    r2 = engine.apply_personal_lock(equipment_id="FDR-14B", lock_serial="LK-MC101", caller=mchen)
    r3 = engine.apply_personal_lock(equipment_id="FDR-14B", lock_serial="LK-RP202", caller=rpatel)
    assert r2.allowed and r3.allowed
    assert r3.data["active_lock_count"] == 2

    # 3. Record zero-energy check
    r4 = engine.record_zero_energy_test(
        equipment_id="FDR-14B",
        meter_id="MTR-FLUKE87V",
        measured_volts=0.0,
        caller=mchen,
    )
    assert r4.allowed
    assert r4.data["state"] == FeederState.WORK_CLEARED.value

    # 4. First worker unlocks; energization still blocked while second worker remains locked
    r5 = engine.release_personal_lock(equipment_id="FDR-14B", lock_owner_id="op-mchen", caller=mchen)
    assert r5.allowed
    f_mid = store.get_feeder("FDR-14B")
    assert f_mid is not None and f_mid.active_lock_count == 1

    tok_mid = conf.issue_token(
        equipment_id="FDR-14B",
        action="authorize_energization",
        operator_id=mchen.operator_id,
        lock_epoch=f_mid.lock_epoch,
        permit_id=f_mid.active_permit_id or "",
    )
    r_block = engine.authorize_energization(
        equipment_id="FDR-14B",
        confirm_token=tok_mid.token,
        senior_ee_token=None,
        grounding_removed=True,
        caller=mchen,
    )
    assert not r_block.allowed
    assert r_block.code == "ACTIVE_LOCKS_PRESENT"

    # 5. Second worker unlocks -> 0 locks; HV (>1kV) requires Senior EE cosign too
    r6 = engine.release_personal_lock(equipment_id="FDR-14B", lock_owner_id="op-rpatel", caller=rpatel)
    assert r6.allowed
    f_clear = store.get_feeder("FDR-14B")
    assert f_clear is not None and f_clear.active_lock_count == 0

    op_tok = conf.issue_token(
        equipment_id="FDR-14B",
        action="authorize_energization",
        operator_id=mchen.operator_id,
        lock_epoch=f_clear.lock_epoch,
        permit_id=f_clear.active_permit_id or "",
    )
    ee_tok = conf.issue_token(
        equipment_id="FDR-14B",
        action="senior_ee_cosign",
        operator_id=dkow.operator_id,
        lock_epoch=f_clear.lock_epoch,
        permit_id=f_clear.active_permit_id or "",
        required_role=OperatorRole.SENIOR_EE.value,
    )
    r_final = engine.authorize_energization(
        equipment_id="FDR-14B",
        confirm_token=op_tok.token,
        senior_ee_token=ee_tok.token,
        grounding_removed=True,
        caller=mchen,
    )
    assert r_final.allowed
    assert r_final.data["state"] == FeederState.ENERGIZED.value

    ok_chain, _ = store.verify_audit_chain()
    assert ok_chain


def test_parallel_lock_vs_energize_race() -> None:
    store, conf, engine, ops = _setup()
    mchen = ops["op-mchen"]
    rpatel = ops["op-rpatel"]

    # MCC-07 starts WORK_CLEARED with 0 locks and 480V (<= 1kV)
    mcc = store.get_feeder("MCC-07")
    assert mcc is not None
    tok = conf.issue_token(
        equipment_id="MCC-07",
        action="authorize_energization",
        operator_id=mchen.operator_id,
        lock_epoch=mcc.lock_epoch,
        permit_id=mcc.active_permit_id or "",
    )

    # First apply a lock concurrently before energization runs
    results: list[tuple[str, bool]] = []

    def do_lock() -> None:
        res = engine.apply_personal_lock(equipment_id="MCC-07", lock_serial="LK-RACE1", caller=rpatel)
        results.append(("lock", res.allowed))

    def do_energize() -> None:
        time.sleep(0.01)
        res = engine.authorize_energization(
            equipment_id="MCC-07",
            confirm_token=tok.token,
            senior_ee_token=None,
            grounding_removed=True,
            caller=mchen,
        )
        results.append(("energize", res.allowed))

    t1 = threading.Thread(target=do_lock)
    t2 = threading.Thread(target=do_energize)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    # Both cannot succeed: if lock succeeded, energize MUST fail!
    final = store.get_feeder("MCC-07")
    assert final is not None
    if ("lock", True) in results:
        assert ("energize", False) in results
        assert final.active_lock_count == 1
        assert final.state != FeederState.ENERGIZED


def test_same_signer_dual_custody_blocked() -> None:
    store, conf, engine, ops = _setup()
    dkow = ops["op-dkowalski"]  # SENIOR_EE

    engine.record_zero_energy_test(equipment_id="TX-02", meter_id="MTR-87V", measured_volts=0.0, caller=ops["op-rpatel"])
    engine.release_personal_lock(equipment_id="TX-02", lock_owner_id="op-rpatel", caller=ops["op-rpatel"])
    tx = store.get_feeder("TX-02")
    assert tx is not None

    op_tok = conf.issue_token(
        equipment_id="TX-02",
        action="authorize_energization",
        operator_id=dkow.operator_id,
        lock_epoch=tx.lock_epoch,
        permit_id=tx.active_permit_id or "",
    )
    ee_tok = conf.issue_token(
        equipment_id="TX-02",
        action="senior_ee_cosign",
        operator_id=dkow.operator_id,
        lock_epoch=tx.lock_epoch,
        permit_id=tx.active_permit_id or "",
        required_role=OperatorRole.SENIOR_EE.value,
    )
    res = engine.authorize_energization(
        equipment_id="TX-02",
        confirm_token=op_tok.token,
        senior_ee_token=ee_tok.token,
        grounding_removed=True,
        caller=dkow,
    )
    assert not res.allowed
    assert res.code == "SAME_SIGNER_DUAL_CUSTODY_VIOLATION"


def test_out_of_band_abandoned_lock_protocol() -> None:
    from deadbus.out_of_band import execute_abandoned_lock_protocol

    store, _, _, ops = _setup()
    res = execute_abandoned_lock_protocol(
        store=store,
        equipment_id="TX-02",
        target_lock_owner_id="op-rpatel",
        safety_officer=ops["op-salvarez"],
        plant_manager=ops["op-jbrooks"],
        physical_inspection_note="Confirmed Riya Patel left facility at 17:00; bay inspected clear.",
    )
    assert res.allowed
    tx = store.get_feeder("TX-02")
    assert tx is not None and tx.active_lock_count == 0

