from __future__ import annotations

import json
import os
from typing import Any

from deadbus.confirmation import ConfirmationAuthority
from deadbus.engine import LotoEngine
from deadbus.store import DynamoDBStateStore, InMemoryStateStore, default_operators
from deadbus.tools import ToolDispatcher


def _build_dispatcher() -> tuple[ToolDispatcher, dict[str, Any]]:
    region = os.environ.get("AWS_REGION", "us-east-1")
    feeders_table = os.environ.get("DEADBUS_FEEDERS_TABLE")
    audit_table = os.environ.get("DEADBUS_AUDIT_TABLE")
    tokens_table = os.environ.get("DEADBUS_TOKENS_TABLE")

    if feeders_table and audit_table:
        store = DynamoDBStateStore(
            feeders_table=feeders_table,
            audit_table=audit_table,
            region_name=region,
        )
    else:
        store = InMemoryStateStore()

    operators = default_operators()
    confirmation = ConfirmationAuthority(tokens_table=tokens_table, region_name=region)
    engine = LotoEngine(store, confirmation, operators)
    return ToolDispatcher(engine), operators


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda MCP tool handler behind Amazon Bedrock AgentCore Gateway."""
    dispatcher, operators = _build_dispatcher()

    # AgentCore Gateway passes bedrockAgentCoreToolName in clientContext or top-level event
    client_ctx = getattr(context, "client_context", None)
    custom = getattr(client_ctx, "custom", {}) if client_ctx else {}
    raw_tool = (
        custom.get("bedrockAgentCoreToolName")
        or event.get("bedrockAgentCoreToolName")
        or event.get("toolName")
        or ""
    )
    tool_name = str(raw_tool).split("___", 1)[-1]
    if not tool_name:
        return {
            "statusCode": 400,
            "body": json.dumps({"allowed": False, "code": "MISSING_TOOL_NAME", "message": "Missing tool name"}),
        }

    caller_id = (
        custom.get("bedrockAgentCoreCallerId")
        or event.get("caller_id")
        or os.environ.get("DEADBUS_DEFAULT_CALLER", "op-mchen")
    )
    caller = operators.get(caller_id)
    if caller is None:
        return {
            "statusCode": 403,
            "body": json.dumps({"allowed": False, "code": "UNKNOWN_CALLER", "message": f"Unknown caller '{caller_id}'"}),
        }

    args = event.get("arguments") if isinstance(event.get("arguments"), dict) else dict(event)
    result = dispatcher.dispatch(tool_name=tool_name, raw_args=args, caller=caller)
    return {
        "statusCode": 200 if result.allowed else 403,
        "body": json.dumps(result.to_dict()),
    }
