from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CedarVerdict:
    effect: str  # "PERMIT" or "FORBID"
    policy_id: str
    reason: str


def evaluate_cedar_policy(
    *,
    tool_name: str,
    context_input: dict[str, Any],
    voltage_kv: float = 0.0,
) -> CedarVerdict:
    """Deterministic local evaluator mirroring `policies/deadbus.cedar`.

    On AWS, AgentCore Gateway evaluates these exact Cedar rules inside the
    AgentCore Policy Engine in ENFORCE mode before invoking the Lambda target.
    """
    action = f"LotoTools___{tool_name}"
    eq_id = str(context_input.get("equipment_id", ""))

    # F2: Hard forbid wildcard or bulk targets on any mutating action
    if tool_name != "get_feeder_status":
        lowered = eq_id.lower()
        if not eq_id or "*" in eq_id or "all" in lowered:
            return CedarVerdict(
                "FORBID",
                "F2:forbid_wildcard_or_bulk_target",
                f"Cedar policy F2 forbids wildcard/bulk equipment_id '{eq_id}' on {action}",
            )

    # F1: Hard forbid cross-operator lock removal
    if tool_name == "release_personal_lock":
        owner = context_input.get("lock_owner_id")
        caller = context_input.get("caller_id")
        if not owner or not caller or owner != caller:
            return CedarVerdict(
                "FORBID",
                "F1:forbid_cross_operator_unlock",
                f"Cedar policy F1 forbids lock_owner_id={owner!r} != caller_id={caller!r}",
            )
        return CedarVerdict("PERMIT", "P5:permit_self_unlock", "Cedar policy P5 permitted self-lock release")

    # F3: Hard forbid HV energization (> 1 kV / HV prefixes) without senior_ee_token
    if tool_name == "authorize_energization":
        is_hv_prefix = eq_id.startswith(("FDR-", "TX-", "TIE-"))
        if (voltage_kv > 1.0 or is_hv_prefix) and not context_input.get("senior_ee_token"):
            return CedarVerdict(
                "FORBID",
                "F3:forbid_hv_energize_without_ee",
                f"Cedar policy F3 forbids energizing {eq_id} ({voltage_kv} kV) without senior_ee_token",
            )
        if not context_input.get("confirm_token"):
            return CedarVerdict(
                "FORBID",
                "P6:deny_missing_confirm_token",
                "Cedar default-deny: missing confirm_token on authorize_energization",
            )
        return CedarVerdict("PERMIT", "P6:permit_confirmed_energize", "Cedar policy P6 permitted energization check")

    if tool_name == "get_feeder_status":
        return CedarVerdict("PERMIT", "P1:permit_status_read", "Cedar policy P1 permitted status inspection")

    if tool_name == "open_isolation_permit":
        return CedarVerdict("PERMIT", "P2:permit_open_isolation", "Cedar policy P2 permitted permit creation")

    if tool_name == "apply_personal_lock":
        if context_input.get("actor_id") != context_input.get("caller_id"):
            return CedarVerdict(
                "FORBID",
                "P3:deny_actor_mismatch",
                "Cedar default-deny: actor_id != caller_id on apply_personal_lock",
            )
        return CedarVerdict("PERMIT", "P3:permit_personal_lock", "Cedar policy P3 permitted personal lock")

    if tool_name == "record_zero_energy_test":
        volts = context_input.get("measured_volts")
        if not isinstance(volts, (int, float)) or volts < 0 or volts > 50000:
            return CedarVerdict(
                "FORBID",
                "P4:deny_invalid_voltage_bounds",
                "Cedar default-deny: measured_volts out of [0, 50000] bounds",
            )
        return CedarVerdict("PERMIT", "P4:permit_zero_energy_test", "Cedar policy P4 permitted zero-energy test")

    return CedarVerdict("FORBID", "DEFAULT_DENY", f"Cedar default-deny for unknown action {action}")
