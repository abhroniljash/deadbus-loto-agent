from __future__ import annotations

import json
import os
from typing import Any

from deadbus.hooks import (
    after_tool_call_hook,
    before_invocation_hook,
    before_tool_call_hook,
)
from deadbus.store import default_operators


def _resolve_caller_id(event: dict[str, Any]) -> str:
    ctx = event.get("context") if isinstance(event.get("context"), dict) else {}
    direct = (
        event.get("runtimeUserId")
        or event.get("actorId")
        or event.get("userId")
        or ctx.get("runtimeUserId")
        or ctx.get("actorId")
    )
    if direct:
        return str(direct)

    # Optional DynamoDB session-to-operator lookup bound server-side prior to InvokeHarness
    sid = event.get("runtimeSessionId")
    tokens_table = os.environ.get("DEADBUS_TOKENS_TABLE")
    if sid and tokens_table:
        try:
            import boto3

            tbl = boto3.resource("dynamodb", region_name=os.environ.get("AWS_REGION", "us-east-1")).Table(
                tokens_table
            )
            item = tbl.get_item(Key={"token_id": f"SESSION#{sid}"}, ConsistentRead=True).get("Item")
            if item and item.get("operator_id"):
                return str(item["operator_id"])
        except Exception:
            pass

    return os.environ.get("DEADBUS_DEFAULT_CALLER", "op-mchen")


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda target for Amazon Bedrock AgentCore Harness lifecycle hooks.

    Handles the official AgentCore Managed Harness event envelope:
      {
        "event": "before_invocation" | "before_tool_call" | "after_tool_call",
        "harnessArn": "...",
        "runtimeSessionId": "...",
        "context": { "toolName": "...", "toolType": "...", "toolUseId": "...", "toolInput": {...} }
      }
    Returns {"decision": "allow" | "deny", "reason": "..."}.
    """
    raw_event_name = (
        event.get("event")
        or event.get("hookType")
        or event.get("eventType")
        or event.get("type")
        or ("before_tool_call" if "context" in event or "toolName" in event else "before_invocation")
    )
    normalized = str(raw_event_name).replace("_", "").lower()

    operators = default_operators()
    caller_id = _resolve_caller_id(event)
    caller = operators.get(caller_id)
    if caller is None:
        return {
            "decision": "deny",
            "reason": f"Unrecognized verified runtimeUserId '{caller_id}'",
        }

    ctx = event.get("context") if isinstance(event.get("context"), dict) else {}

    if normalized == "beforeinvocation":
        messages = ctx.get("messages") or event.get("messages") or []
        if not messages and "prompt" in event:
            messages = [{"role": "user", "content": [{"text": str(event["prompt"])}]}]
        res = before_invocation_hook(messages=messages, verified_caller=caller)
        return {"decision": res.decision, "reason": res.reason}

    if normalized == "beforetoolcall":
        raw_name = str(ctx.get("toolName") or event.get("toolName") or event.get("name") or "")
        tool_name = raw_name.split("___", 1)[-1]
        raw_input = ctx.get("toolInput") if "toolInput" in ctx else (event.get("toolInput") or event.get("input") or {})
        if isinstance(raw_input, str):
            try:
                raw_input = json.loads(raw_input)
            except json.JSONDecodeError:
                return {"decision": "deny", "reason": "Malformed JSON toolInput payload"}
        res = before_tool_call_hook(
            tool_name=tool_name,
            tool_input=raw_input,
            verified_caller=caller,
        )
        return {"decision": res.decision, "reason": res.reason}

    if normalized == "aftertoolcall":
        raw_name = str(ctx.get("toolName") or event.get("toolName") or event.get("name") or "")
        tool_name = raw_name.split("___", 1)[-1]
        output = ctx.get("toolOutput") or event.get("toolOutput") or event.get("output") or {}
        res = after_tool_call_hook(tool_name, output if isinstance(output, dict) else {})
        return {"decision": res.decision, "reason": res.reason}

    return {"decision": "deny", "reason": f"Unsupported hook event '{raw_event_name}' (fail-closed)"}
