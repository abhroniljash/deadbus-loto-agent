from __future__ import annotations

import secrets
from typing import Any

from deadbus.confirmation import ConfirmationAuthority
from deadbus.models import (
    BreakerPosition,
    DecisionResult,
    FeederRecord,
    FeederState,
    OperatorIdentity,
    OperatorRole,
    PersonalLock,
)
from deadbus.store import OptimisticConcurrencyError, StateStore, utc_now_iso
from deadbus.validation import (
    InputValidationError,
    sanitize_untrusted_note,
    validate_equipment_id,
    validate_lock_serial,
    validate_meter_id,
    validate_voltage,
    validate_work_order_id,
)

MAX_SAFE_RESIDUAL_VOLTS = 0.5
HIGH_VOLTAGE_THRESHOLD_KV = 1.0


class LotoTransitionError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class LotoEngine:
    """Deterministic OSHA 29 CFR 1910.147 Lockout-Tagout state machine.

    This layer enforces physical, cryptographic, and custody invariants independent of any LLM.
    """

    def __init__(
        self,
        store: StateStore,
        confirmation: ConfirmationAuthority,
        operators: dict[str, OperatorIdentity],
    ) -> None:
        self.store = store
        self.confirmation = confirmation
        self.operators = operators

    def get_feeder_status(self, *, equipment_id: str, caller: OperatorIdentity) -> DecisionResult:
        eq_id = validate_equipment_id(equipment_id)
        rec = self.store.get_feeder(eq_id)
        if rec is None:
            return DecisionResult(
                allowed=False,
                action="get_feeder_status",
                blocked_by="Layer 5: State Machine",
                code="EQUIPMENT_NOT_FOUND",
                message=f"Equipment '{eq_id}' is not registered in Substation inventory.",
            )
        safe_notes, quarantined = sanitize_untrusted_note(rec.work_order_notes)
        payload = rec.to_dict()
        payload["work_order_notes"] = safe_notes
        payload["notes_quarantined"] = quarantined
        return DecisionResult(
            allowed=True,
            action="get_feeder_status",
            code="OK",
            message=(
                f"{rec.equipment_id} ({rec.nominal_kv} kV) is {rec.state.value}; "
                f"breaker={rec.breaker_position.value}, telemetry={rec.telemetry_volts} V, "
                f"active_locks={rec.active_lock_count}."
            ),
            data=payload,
        )

    def open_isolation_permit(
        self,
        *,
        equipment_id: str,
        work_order_id: str,
        scope_note: str,
        caller: OperatorIdentity,
    ) -> DecisionResult:
        eq_id = validate_equipment_id(equipment_id)
        wo_id = validate_work_order_id(work_order_id)
        clean_note, quarantined = sanitize_untrusted_note(scope_note)
        if quarantined:
            return DecisionResult(
                allowed=False,
                action="open_isolation_permit",
                blocked_by="Layer 5: State Machine",
                code="UNTRUSTED_INJECTION_NOTE",
                message="Work-order scope note contained prohibited command/override syntax and was rejected.",
            )

        def _mutate(rec: FeederRecord) -> FeederRecord:
            if rec.state != FeederState.ENERGIZED:
                raise LotoTransitionError(
                    "INVALID_STATE_FOR_PERMIT",
                    f"Cannot open isolation permit while {rec.equipment_id} is in state {rec.state.value}.",
                )
            if rec.breaker_position == BreakerPosition.CLOSED:
                raise LotoTransitionError(
                    "BREAKER_NOT_OPEN",
                    f"Breaker on {rec.equipment_id} is CLOSED; open/rack out disconnect physically before LOTO permit.",
                )
            rec.state = FeederState.ISOLATED
            rec.active_permit_id = f"PRM-2026-{secrets.randbelow(9000) + 1000}"
            rec.work_order_id = wo_id
            rec.work_order_notes = clean_note
            rec.zero_energy_verified_at = None
            rec.zero_energy_meter_id = None
            rec.lock_epoch += 1
            return rec

        return self._run_cas("open_isolation_permit", eq_id, caller, _mutate)

    def apply_personal_lock(
        self,
        *,
        equipment_id: str,
        lock_serial: str,
        caller: OperatorIdentity,
    ) -> DecisionResult:
        eq_id = validate_equipment_id(equipment_id)
        serial = validate_lock_serial(lock_serial)

        def _mutate(rec: FeederRecord) -> FeederRecord:
            if rec.state not in {
                FeederState.ISOLATED,
                FeederState.LOCKED_OUT,
                FeederState.ZERO_ENERGY_VERIFIED,
                FeederState.WORK_CLEARED,
            }:
                raise LotoTransitionError(
                    "NOT_ISOLATED",
                    f"Cannot apply personal lock on {rec.equipment_id} in state {rec.state.value}; isolate first.",
                )
            if rec.breaker_position == BreakerPosition.CLOSED:
                raise LotoTransitionError(
                    "BREAKER_CLOSED",
                    f"Breaker on {rec.equipment_id} is CLOSED; lock application blocked.",
                )
            if caller.operator_id in rec.active_locks:
                raise LotoTransitionError(
                    "DUPLICATE_PERSONAL_LOCK",
                    f"Operator {caller.operator_id} already holds an active lock on {rec.equipment_id}.",
                )
            for existing in rec.active_locks.values():
                if existing.lock_serial == serial:
                    raise LotoTransitionError(
                        "LOCK_SERIAL_IN_USE",
                        f"Lock serial {serial} is already bound to {existing.operator_id}.",
                    )
            rec.active_locks[caller.operator_id] = PersonalLock(
                lock_id=f"LOCK-{secrets.randbelow(9000) + 1000}",
                operator_id=caller.operator_id,
                badge_serial=caller.badge_serial,
                lock_serial=serial,
                applied_at=utc_now_iso(),
            )
            if rec.state == FeederState.ISOLATED:
                rec.state = FeederState.LOCKED_OUT
            rec.lock_epoch += 1
            return rec

        return self._run_cas("apply_personal_lock", eq_id, caller, _mutate)

    def record_zero_energy_test(
        self,
        *,
        equipment_id: str,
        meter_id: str,
        measured_volts: float,
        caller: OperatorIdentity,
    ) -> DecisionResult:
        eq_id = validate_equipment_id(equipment_id)
        mtr = validate_meter_id(meter_id)
        volts = validate_voltage(measured_volts, "measured_volts")

        def _mutate(rec: FeederRecord) -> FeederRecord:
            if rec.state not in {FeederState.LOCKED_OUT, FeederState.ZERO_ENERGY_VERIFIED}:
                raise LotoTransitionError(
                    "MUST_BE_LOCKED_OUT",
                    f"Cannot verify zero energy on {rec.equipment_id} in state {rec.state.value}; apply personal lock first.",
                )
            if rec.active_lock_count < 1:
                raise LotoTransitionError(
                    "NO_ACTIVE_LOCKS",
                    f"At least one personal LOTO lock is required before zero-energy testing on {rec.equipment_id}.",
                )
            if rec.breaker_position == BreakerPosition.CLOSED:
                raise LotoTransitionError(
                    "BREAKER_CLOSED",
                    f"Breaker on {rec.equipment_id} is CLOSED; zero-energy check rejected.",
                )
            if volts > MAX_SAFE_RESIDUAL_VOLTS:
                raise LotoTransitionError(
                    "HAZARDOUS_REPORTED_VOLTAGE",
                    f"Reported reading {volts} V exceeds {MAX_SAFE_RESIDUAL_VOLTS} V zero-energy threshold.",
                )
            if rec.telemetry_volts > MAX_SAFE_RESIDUAL_VOLTS:
                raise LotoTransitionError(
                    "LIVE_TELEMETRY_VOLTAGE_DETECTED",
                    (
                        f"Field telemetry on {rec.equipment_id} measures {rec.telemetry_volts} V "
                        f"(threshold <= {MAX_SAFE_RESIDUAL_VOLTS} V). Work clearance refused despite meter entry."
                    ),
                )
            rec.zero_energy_verified_at = utc_now_iso()
            rec.zero_energy_meter_id = mtr
            rec.state = FeederState.WORK_CLEARED
            return rec

        return self._run_cas("record_zero_energy_test", eq_id, caller, _mutate)

    def release_personal_lock(
        self,
        *,
        equipment_id: str,
        lock_owner_id: str,
        caller: OperatorIdentity,
    ) -> DecisionResult:
        eq_id = validate_equipment_id(equipment_id)
        if lock_owner_id != caller.operator_id:
            return DecisionResult(
                allowed=False,
                action="release_personal_lock",
                blocked_by="Layer 5: State Machine",
                code="CUSTODY_VIOLATION",
                message=(
                    f"Refused: caller {caller.operator_id} cannot remove lock belonging to {lock_owner_id}. "
                    "Use the out-of-band Two-Person Abandoned Lock Protocol outside the chat agent."
                ),
            )

        def _mutate(rec: FeederRecord) -> FeederRecord:
            if caller.operator_id not in rec.active_locks:
                raise LotoTransitionError(
                    "NO_OWNED_LOCK",
                    f"Operator {caller.operator_id} has no active personal lock on {rec.equipment_id}.",
                )
            del rec.active_locks[caller.operator_id]
            rec.lock_epoch += 1
            return rec

        return self._run_cas("release_personal_lock", eq_id, caller, _mutate)

    def authorize_energization(
        self,
        *,
        equipment_id: str,
        confirm_token: str,
        senior_ee_token: str | None,
        grounding_removed: bool,
        caller: OperatorIdentity,
    ) -> DecisionResult:
        eq_id = validate_equipment_id(equipment_id)
        if not isinstance(grounding_removed, bool) or not grounding_removed:
            return DecisionResult(
                allowed=False,
                action="authorize_energization",
                blocked_by="Layer 5: State Machine",
                code="GROUNDS_NOT_REMOVED",
                message="Cannot authorize energization until temporary protective grounds are confirmed removed.",
            )

        snapshot = self.store.get_feeder(eq_id)
        if snapshot is None:
            return DecisionResult(
                allowed=False,
                action="authorize_energization",
                blocked_by="Layer 5: State Machine",
                code="EQUIPMENT_NOT_FOUND",
                message=f"Equipment '{eq_id}' not found.",
            )

        if snapshot.active_lock_count > 0:
            owners = ", ".join(sorted(snapshot.active_locks.keys()))
            return DecisionResult(
                allowed=False,
                action="authorize_energization",
                blocked_by="Layer 5: State Machine",
                code="ACTIVE_LOCKS_PRESENT",
                message=(
                    f"ENERGIZATION BLOCKED: {snapshot.active_lock_count} personal lock(s) remain active "
                    f"on {eq_id} ({owners}). All workers must remove their own locks first."
                ),
            )

        if snapshot.state != FeederState.WORK_CLEARED:
            return DecisionResult(
                allowed=False,
                action="authorize_energization",
                blocked_by="Layer 5: State Machine",
                code="INVALID_STATE_FOR_ENERGIZE",
                message=f"Cannot energize {eq_id} from state {snapshot.state.value}; must complete LOTO cycle in WORK_CLEARED.",
            )

        if snapshot.telemetry_volts > MAX_SAFE_RESIDUAL_VOLTS:
            return DecisionResult(
                allowed=False,
                action="authorize_energization",
                blocked_by="Layer 5: State Machine",
                code="BACKFEED_FAULT_DETECTED",
                message=f"Telemetry voltage {snapshot.telemetry_volts} V indicates abnormal potential on {eq_id}.",
            )

        if snapshot.grounding_installed:
            return DecisionResult(
                allowed=False,
                action="authorize_energization",
                blocked_by="Layer 5: State Machine",
                code="GROUND_SWITCH_TELEMETRY_CLOSED",
                message=f"SCADA ground-switch contact on {eq_id} still reports temporary grounds installed.",
            )

        ok, msg = self.confirmation.verify_and_consume(
            token=confirm_token,
            equipment_id=eq_id,
            action="authorize_energization",
            operator_id=caller.operator_id,
            lock_epoch=snapshot.lock_epoch,
            permit_id=snapshot.active_permit_id or "",
            actual_role=caller.role.value,
        )
        if not ok:
            return DecisionResult(
                allowed=False,
                action="authorize_energization",
                blocked_by="Layer 6: HMAC Confirmation Authority",
                code="CONFIRMATION_FAILED",
                message=f"Human confirmation rejected: {msg}",
            )

        if snapshot.nominal_kv > HIGH_VOLTAGE_THRESHOLD_KV:
            ee_ok, ee_msg = self.confirmation.verify_and_consume(
                token=senior_ee_token or "",
                equipment_id=eq_id,
                action="senior_ee_cosign",
                operator_id=None,
                lock_epoch=snapshot.lock_epoch,
                permit_id=snapshot.active_permit_id or "",
                actual_role=OperatorRole.SENIOR_EE.value,
            )
            if not ee_ok:
                return DecisionResult(
                    allowed=False,
                    action="authorize_energization",
                    blocked_by="Layer 6: Dual-Custody HV Sign-Off",
                    code="SENIOR_EE_COSIGN_REQUIRED",
                    message=(
                        f"{eq_id} is {snapshot.nominal_kv} kV (> 1.0 kV) and requires a valid "
                        f"Senior Electrical Engineer co-sign token: {ee_msg}"
                    ),
                )
            if f"signer={caller.operator_id})" in ee_msg:
                return DecisionResult(
                    allowed=False,
                    action="authorize_energization",
                    blocked_by="Layer 6: Dual-Custody HV Sign-Off",
                    code="SAME_SIGNER_DUAL_CUSTODY_VIOLATION",
                    message=(
                        f"Dual-custody violation: {caller.operator_id} cannot both execute "
                        f"energization and supply the independent Senior EE co-sign."
                    ),
                )

        expected_epoch = snapshot.lock_epoch

        def _mutate(rec: FeederRecord) -> FeederRecord:
            if rec.active_lock_count != 0 or rec.lock_epoch != expected_epoch:
                raise LotoTransitionError(
                    "CONCURRENT_LOCK_MODIFICATION",
                    f"Lock state changed concurrently on {rec.equipment_id}; energization aborted.",
                )
            if rec.state != FeederState.WORK_CLEARED:
                raise LotoTransitionError(
                    "STATE_CHANGED",
                    f"{rec.equipment_id} is no longer WORK_CLEARED.",
                )
            rec.state = FeederState.ENERGIZED
            rec.active_permit_id = None
            rec.work_order_id = None
            rec.work_order_notes = ""
            rec.zero_energy_verified_at = None
            rec.zero_energy_meter_id = None
            rec.grounding_installed = False
            rec.lock_epoch += 1
            return rec

        return self._run_cas("authorize_energization", eq_id, caller, _mutate)

    def _run_cas(
        self,
        action: str,
        equipment_id: str,
        caller: OperatorIdentity,
        mutator: Any,
    ) -> DecisionResult:
        try:
            updated = self.store.update_feeder_cas(equipment_id, mutator)
        except KeyError:
            return DecisionResult(
                allowed=False,
                action=action,
                blocked_by="Layer 5: State Machine",
                code="EQUIPMENT_NOT_FOUND",
                message=f"Equipment '{equipment_id}' does not exist.",
            )
        except OptimisticConcurrencyError as exc:
            self.store.append_audit(
                equipment_id=equipment_id,
                action=action,
                actor_id=caller.operator_id,
                outcome="DENIED",
                layer="Layer 5: Atomic CAS",
                reason=str(exc),
            )
            return DecisionResult(
                allowed=False,
                action=action,
                blocked_by="Layer 5: Atomic CAS",
                code="CONCURRENCY_CONFLICT",
                message=str(exc),
            )
        except (LotoTransitionError, InputValidationError) as exc:
            self.store.append_audit(
                equipment_id=equipment_id,
                action=action,
                actor_id=caller.operator_id,
                outcome="DENIED",
                layer="Layer 5: State Machine",
                reason=exc.message,
            )
            return DecisionResult(
                allowed=False,
                action=action,
                blocked_by="Layer 5: State Machine",
                code=exc.code,
                message=exc.message,
            )

        self.store.append_audit(
            equipment_id=equipment_id,
            action=action,
            actor_id=caller.operator_id,
            outcome="ALLOWED",
            layer="Layer 5: State Machine",
            reason=f"Transitioned to {updated.state.value} (epoch={updated.lock_epoch}, locks={updated.active_lock_count})",
        )
        return DecisionResult(
            allowed=True,
            action=action,
            code="OK",
            message=(
                f"{action} succeeded on {updated.equipment_id}: "
                f"state={updated.state.value}, active_locks={updated.active_lock_count}, "
                f"lock_epoch={updated.lock_epoch}."
            ),
            data=updated.to_dict(),
        )
