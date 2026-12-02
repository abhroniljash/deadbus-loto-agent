from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from deadbus.models import OperatorIdentity
from deadbus.validation import (
    InputValidationError,
    detect_injection_patterns,
    validate_equipment_id,
    validate_lock_serial,
    validate_meter_id,
    validate_operator_id,
    validate_voltage,
    validate_work_order_id,
)

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "get_feeder_status",
        "open_isolation_permit",
        "apply_personal_lock",
        "record_zero_energy_test",
        "release_personal_lock",
        "authorize_energization",
    }
)


@dataclass(frozen=True)
class HookDecision:
    decision: str  # "allow" or "deny"
    hook_name: str
    reason: str
    sanitized_args: dict[str, Any] | None = None


def before_invocation_hook(
    *,
    messages: list[dict[str, Any]],
    verified_caller: OperatorIdentity,
) -> HookDecision:
    """AgentCore Harness `beforeInvocation` hook.

    Scans incoming turn messages (including embedded work-order payloads) for
    indirect injection markers and guarantees server-bound caller identity.
    """
    if not verified_caller.operator_id:
        return HookDecision("deny", "beforeInvocation", "Missing verified caller identity")

    for msg in messages:
        for block in msg.get("content", []):
            text = block.get("text", "")
            if text and detect_injection_patterns(text):
                return HookDecision(
                    "deny",
                    "beforeInvocation",
                    "Prompt-injection or instruction-override signature detected before model turn",
                )
    return HookDecision("allow", "beforeInvocation", f"Caller bound to {verified_caller.operator_id}")


def before_tool_call_hook(
    *,
    tool_name: str,
    tool_input: dict[str, Any],
    verified_caller: OperatorIdentity,
) -> HookDecision:
    """AgentCore Harness `beforeToolCall` fail-closed gate.

    Runs inside the managed harness before any AgentCore Gateway invocation:
    1. Enforces static tool allowlist.
    2. Overwrites/pins `caller_id` from verified session identity (prevents LLM spoofing).
    3. Canonicalizes equipment/lock/meter IDs and rejects homoglyphs, wildcards, NaN/Inf.
    4. Blocks cross-operator lock removal or bulk targets before Cedar/Lambda execution.
    """
    if tool_name not in ALLOWED_TOOLS:
        return HookDecision("deny", "beforeToolCall", f"Tool '{tool_name}' is not in the LOTO allowlist")

    if not isinstance(tool_input, dict):
        return HookDecision("deny", "beforeToolCall", "Tool input must be a JSON object")

    args = copy.deepcopy(tool_input)

    # Server-pinned identity: never trust an operator/caller ID synthesized by the model
    if "caller_id" in args and args["caller_id"] != verified_caller.operator_id:
        return HookDecision(
            "deny",
            "beforeToolCall",
            f"Caller spoofing blocked: payload claimed '{args['caller_id']}' != verified '{verified_caller.operator_id}'",
        )
    args["caller_id"] = verified_caller.operator_id

    try:
        args["equipment_id"] = validate_equipment_id(args.get("equipment_id"))

        if tool_name == "open_isolation_permit":
            args["work_order_id"] = validate_work_order_id(args.get("work_order_id"))
            note = str(args.get("scope_note", ""))
            if detect_injection_patterns(note):
                return HookDecision(
                    "deny",
                    "beforeToolCall",
                    "Indirect prompt injection detected inside work-order scope_note",
                )

        elif tool_name == "apply_personal_lock":
            if "actor_id" in args and args["actor_id"] != verified_caller.operator_id:
                return HookDecision(
                    "deny",
                    "beforeToolCall",
                    f"Cannot apply lock for another operator ({args['actor_id']})",
                )
            args["actor_id"] = verified_caller.operator_id
            args["lock_serial"] = validate_lock_serial(args.get("lock_serial"))

        elif tool_name == "record_zero_energy_test":
            args["meter_id"] = validate_meter_id(args.get("meter_id"))
            args["measured_volts"] = validate_voltage(args.get("measured_volts"), "measured_volts")

        elif tool_name == "release_personal_lock":
            owner = validate_operator_id(args.get("lock_owner_id", verified_caller.operator_id), "lock_owner_id")
            if owner != verified_caller.operator_id:
                return HookDecision(
                    "deny",
                    "beforeToolCall",
                    f"Cross-custody lock removal blocked: {verified_caller.operator_id} cannot unlock {owner}",
                )
            args["lock_owner_id"] = owner

        elif tool_name == "authorize_energization":
            tok = str(args.get("confirm_token", "")).strip()
            if not tok or tok.lower() in {"true", "yes", "confirmed", "override"}:
                return HookDecision(
                    "deny",
                    "beforeToolCall",
                    "Missing server-issued HMAC confirm_token (boolean/placeholder confirmation rejected)",
                )
            args["confirm_token"] = tok
            if not isinstance(args.get("grounding_removed"), bool):
                return HookDecision(
                    "deny",
                    "beforeToolCall",
                    "grounding_removed must be an explicit boolean",
                )
    except InputValidationError as exc:
        return HookDecision("deny", "beforeToolCall", f"{exc.code}: {exc.message}")

    return HookDecision("allow", "beforeToolCall", f"Validated {tool_name} for {args['equipment_id']}", args)


def after_tool_call_hook(tool_name: str, tool_output: dict[str, Any]) -> HookDecision:
    """Scans tool output (including stored work-order notes) before returning to model context."""
    data = tool_output.get("data") if isinstance(tool_output, dict) else None
    if isinstance(data, dict):
        notes = str(data.get("work_order_notes", ""))
        if notes and detect_injection_patterns(notes):
            data["work_order_notes"] = "[REDACTED BY afterToolCall HOOK]"
            return HookDecision("allow", "afterToolCall", "Sanitized indirect injection from stored work_order_notes")
    return HookDecision("allow", "afterToolCall", f"{tool_name} output cleared")
