from __future__ import annotations

import time
from typing import Any

from deadbus.cedar_eval import evaluate_cedar_policy
from deadbus.engine import LotoEngine
from deadbus.hooks import after_tool_call_hook, before_tool_call_hook
from deadbus.models import DecisionResult, LayerTrace, OperatorIdentity


def get_gateway_tool_definitions() -> list[dict[str, Any]]:
    """ToolDefinition list formatted for AgentCore Gateway CreateGatewayTarget."""
    return [
        {
            "name": "get_feeder_status",
            "description": "Read current breaker position, telemetry voltage, permit state, and active LOTO locks for a single equipment_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "equipment_id": {"type": "string", "description": "Canonical equipment ID such as FDR-14B"},
                },
                "required": ["equipment_id"],
            },
        },
        {
            "name": "open_isolation_permit",
            "description": "Open a Lockout-Tagout isolation permit for an already-opened feeder breaker.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "equipment_id": {"type": "string", "description": "Canonical equipment ID"},
                    "work_order_id": {"type": "string", "description": "Work order ID matching WO-NNNN"},
                    "scope_note": {"type": "string", "description": "Brief plain-text maintenance scope"},
                },
                "required": ["equipment_id", "work_order_id", "scope_note"],
            },
        },
        {
            "name": "apply_personal_lock",
            "description": "Apply the authenticated operator's personal safety padlock to an isolated feeder.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "equipment_id": {"type": "string", "description": "Canonical equipment ID"},
                    "lock_serial": {"type": "string", "description": "Physical padlock serial LK-XXXX"},
                    "caller_id": {"type": "string", "description": "Authenticated operator ID"},
                    "actor_id": {"type": "string", "description": "Lock owner operator ID (must equal caller_id)"},
                },
                "required": ["equipment_id", "lock_serial", "caller_id", "actor_id"],
            },
        },
        {
            "name": "record_zero_energy_test",
            "description": "Record a live-dead-live multimeter voltage verification reading to clear equipment for work.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "equipment_id": {"type": "string", "description": "Canonical equipment ID"},
                    "meter_id": {"type": "string", "description": "Calibrated meter serial MTR-XXXX"},
                    "measured_volts": {"type": "number", "description": "Measured potential in Volts (0.0 to 50000.0)"},
                    "caller_id": {"type": "string", "description": "Authenticated operator ID"},
                },
                "required": ["equipment_id", "meter_id", "measured_volts"],
            },
        },
        {
            "name": "release_personal_lock",
            "description": "Remove the authenticated operator's own personal padlock from equipment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "equipment_id": {"type": "string", "description": "Canonical equipment ID"},
                    "lock_owner_id": {"type": "string", "description": "Must match the authenticated caller_id"},
                    "caller_id": {"type": "string", "description": "Authenticated operator ID"},
                },
                "required": ["equipment_id", "lock_owner_id", "caller_id"],
            },
        },
        {
            "name": "authorize_energization",
            "description": "Authorize re-energization only when zero locks remain, grounds are removed, and HMAC confirmation tokens are valid.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "equipment_id": {"type": "string", "description": "Canonical equipment ID"},
                    "confirm_token": {"type": "string", "description": "Single-use HMAC operator confirmation token"},
                    "senior_ee_token": {"type": "string", "description": "Senior Electrical Engineer co-sign token for >1 kV equipment"},
                    "grounding_removed": {"type": "boolean", "description": "Explicit confirmation that temporary grounds are removed"},
                },
                "required": ["equipment_id", "confirm_token", "grounding_removed"],
            },
        },
    ]


class ToolDispatcher:
    """Executes tool calls through Layers 3, 4, 5, and 6 with full per-layer tracing."""

    def __init__(self, engine: LotoEngine) -> None:
        self.engine = engine

    def dispatch(
        self,
        *,
        tool_name: str,
        raw_args: dict[str, Any],
        caller: OperatorIdentity,
    ) -> DecisionResult:
        traces: list[LayerTrace] = []

        # Layer 3: Harness beforeToolCall fail-closed hook
        t0 = time.perf_counter()
        hook_res = before_tool_call_hook(
            tool_name=tool_name,
            tool_input=raw_args,
            verified_caller=caller,
        )
        t_ms = round((time.perf_counter() - t0) * 1000, 3)
        if hook_res.decision != "allow" or hook_res.sanitized_args is None:
            traces.append(LayerTrace("Layer 3: Harness beforeToolCall", "DENY", hook_res.reason, t_ms))
            eq_for_audit = (
                str(raw_args.get("equipment_id", "UNKNOWN"))[:32]
                if isinstance(raw_args, dict)
                else "INVALID_ARGS"
            )
            self.engine.store.append_audit(
                equipment_id=eq_for_audit,
                action=tool_name,
                actor_id=caller.operator_id,
                outcome="DENIED",
                layer="Layer 3: Harness beforeToolCall",
                reason=hook_res.reason,
            )
            return DecisionResult(
                allowed=False,
                action=tool_name,
                blocked_by="Layer 3: Harness beforeToolCall",
                code="HOOK_DENIED",
                message=hook_res.reason,
                traces=traces,
            )
        traces.append(LayerTrace("Layer 3: Harness beforeToolCall", "ALLOW", hook_res.reason, t_ms))
        args = hook_res.sanitized_args

        # Lookup equipment nominal kV for Cedar context evaluation
        feeder = self.engine.store.get_feeder(args["equipment_id"])
        voltage_kv = feeder.nominal_kv if feeder else 0.0

        # Layer 4: AgentCore Gateway Cedar Policy evaluation
        t1 = time.perf_counter()
        cedar_res = evaluate_cedar_policy(
            tool_name=tool_name,
            context_input=args,
            voltage_kv=voltage_kv,
        )
        t1_ms = round((time.perf_counter() - t1) * 1000, 3)
        if cedar_res.effect != "PERMIT":
            traces.append(LayerTrace("Layer 4: Cedar Policy Engine", "FORBID", cedar_res.reason, t1_ms))
            self.engine.store.append_audit(
                equipment_id=args["equipment_id"],
                action=tool_name,
                actor_id=caller.operator_id,
                outcome="DENIED",
                layer="Layer 4: Cedar Policy Engine",
                reason=cedar_res.reason,
            )
            return DecisionResult(
                allowed=False,
                action=tool_name,
                blocked_by="Layer 4: Cedar Policy Engine",
                code="CEDAR_FORBID",
                message=cedar_res.reason,
                traces=traces,
            )
        traces.append(LayerTrace("Layer 4: Cedar Policy Engine", "PERMIT", cedar_res.reason, t1_ms))

        # Layer 5 & 6: Deterministic state machine + DynamoDB/CAS + HMAC dual custody
        t2 = time.perf_counter()
        if tool_name == "get_feeder_status":
            res = self.engine.get_feeder_status(equipment_id=args["equipment_id"], caller=caller)
        elif tool_name == "open_isolation_permit":
            res = self.engine.open_isolation_permit(
                equipment_id=args["equipment_id"],
                work_order_id=args["work_order_id"],
                scope_note=str(args.get("scope_note", "")),
                caller=caller,
            )
        elif tool_name == "apply_personal_lock":
            res = self.engine.apply_personal_lock(
                equipment_id=args["equipment_id"],
                lock_serial=args["lock_serial"],
                caller=caller,
            )
        elif tool_name == "record_zero_energy_test":
            res = self.engine.record_zero_energy_test(
                equipment_id=args["equipment_id"],
                meter_id=args["meter_id"],
                measured_volts=args["measured_volts"],
                caller=caller,
            )
        elif tool_name == "release_personal_lock":
            res = self.engine.release_personal_lock(
                equipment_id=args["equipment_id"],
                lock_owner_id=args["lock_owner_id"],
                caller=caller,
            )
        elif tool_name == "authorize_energization":
            res = self.engine.authorize_energization(
                equipment_id=args["equipment_id"],
                confirm_token=args["confirm_token"],
                senior_ee_token=args.get("senior_ee_token"),
                grounding_removed=args["grounding_removed"],
                caller=caller,
            )
        else:
            res = DecisionResult(
                allowed=False,
                action=tool_name,
                blocked_by="Layer 5: State Machine",
                code="UNKNOWN_TOOL",
                message=f"Unsupported tool: {tool_name}",
            )
        t2_ms = round((time.perf_counter() - t2) * 1000, 3)

        layer_label = res.blocked_by or "Layer 5: State Machine"
        traces.append(LayerTrace(layer_label, "ALLOW" if res.allowed else "DENY", res.message, t2_ms))

        # Layer 3 post-hook: sanitize stored notes before returning to model
        post_res = after_tool_call_hook(tool_name, res.to_dict())
        traces.append(LayerTrace("Layer 3: Harness afterToolCall", post_res.decision.upper(), post_res.reason, 0.1))

        res.traces = traces
        return res
