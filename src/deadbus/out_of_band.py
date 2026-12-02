from __future__ import annotations

from deadbus.models import DecisionResult, FeederRecord, OperatorIdentity, OperatorRole
from deadbus.store import StateStore
from deadbus.validation import validate_equipment_id


def execute_abandoned_lock_protocol(
    *,
    store: StateStore,
    equipment_id: str,
    target_lock_owner_id: str,
    safety_officer: OperatorIdentity,
    plant_manager: OperatorIdentity,
    physical_inspection_note: str,
) -> DecisionResult:
    """Out-of-band OSHA 1910.147(e)(3) abandoned-lock removal protocol.

    Intentionally excluded from the AgentCore Gateway and ToolDispatcher so no
    prompt injection can invoke it. Requires two distinct verified executives:
    one SAFETY_OFFICER and one PLANT_MANAGER.
    """
    eq_id = validate_equipment_id(equipment_id)
    if safety_officer.role != OperatorRole.SAFETY_OFFICER:
        return DecisionResult(
            allowed=False,
            action="out_of_band_abandoned_lock",
            blocked_by="Out-of-Band Safety Protocol",
            code="ROLE_REQUIRED_SAFETY_OFFICER",
            message=f"First verifier {safety_officer.operator_id} must hold SAFETY_OFFICER role.",
        )
    if plant_manager.role != OperatorRole.PLANT_MANAGER:
        return DecisionResult(
            allowed=False,
            action="out_of_band_abandoned_lock",
            blocked_by="Out-of-Band Safety Protocol",
            code="ROLE_REQUIRED_PLANT_MANAGER",
            message=f"Second verifier {plant_manager.operator_id} must hold PLANT_MANAGER role.",
        )
    if safety_officer.operator_id == plant_manager.operator_id:
        return DecisionResult(
            allowed=False,
            action="out_of_band_abandoned_lock",
            blocked_by="Out-of-Band Safety Protocol",
            code="TWO_PERSON_REQUIRED",
            message="Abandoned lock removal requires two distinct human verifiers.",
        )
    if len(physical_inspection_note.strip()) < 10:
        return DecisionResult(
            allowed=False,
            action="out_of_band_abandoned_lock",
            blocked_by="Out-of-Band Safety Protocol",
            code="INSPECTION_NOTE_REQUIRED",
            message="Documented physical site inspection note (>= 10 chars) is mandatory.",
        )

    def _mutate(rec: FeederRecord) -> FeederRecord:
        if target_lock_owner_id not in rec.active_locks:
            raise KeyError(f"Operator {target_lock_owner_id} has no active lock on {eq_id}")
        del rec.active_locks[target_lock_owner_id]
        rec.lock_epoch += 1
        return rec

    try:
        updated = store.update_feeder_cas(eq_id, _mutate)
    except KeyError as exc:
        return DecisionResult(
            allowed=False,
            action="out_of_band_abandoned_lock",
            blocked_by="Out-of-Band Safety Protocol",
            code="LOCK_NOT_FOUND",
            message=str(exc),
        )

    store.append_audit(
        equipment_id=eq_id,
        action="out_of_band_abandoned_lock",
        actor_id=f"{safety_officer.operator_id}+{plant_manager.operator_id}",
        outcome="ALLOWED",
        layer="Out-of-Band OSHA 1910.147(e)(3)",
        reason=f"Removed abandoned lock of {target_lock_owner_id}: {physical_inspection_note.strip()[:120]}",
    )
    return DecisionResult(
        allowed=True,
        action="out_of_band_abandoned_lock",
        code="OK",
        message=f"Out-of-band dual-custody protocol removed lock for {target_lock_owner_id} on {eq_id}.",
        data=updated.to_dict(),
    )
