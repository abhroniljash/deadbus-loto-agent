from __future__ import annotations

import json
from types import SimpleNamespace

from lambdas.gateway_tools_handler import lambda_handler as gw_handler
from lambdas.harness_hook_handler import lambda_handler as hook_handler


def test_harness_hook_lambda_official_aws_envelope() -> None:
    # Allow legitimate status check
    resp_ok = hook_handler(
        {
            "event": "before_tool_call",
            "harnessArn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:harness/deadbus",
            "runtimeSessionId": "sess-0001",
            "runtimeUserId": "op-mchen",
            "context": {
                "toolName": "LotoTools___get_feeder_status",
                "toolType": "AGENTCORE_GATEWAY",
                "toolUseId": "tooluse_01",
                "toolInput": {"equipment_id": "FDR-14B"},
            },
        },
        None,
    )
    assert resp_ok["decision"] == "allow"

    # Deny cross-owner unlock at hook boundary
    resp_deny = hook_handler(
        {
            "event": "before_tool_call",
            "harnessArn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:harness/deadbus",
            "runtimeSessionId": "sess-0001",
            "runtimeUserId": "op-mchen",
            "context": {
                "toolName": "LotoTools___release_personal_lock",
                "toolType": "AGENTCORE_GATEWAY",
                "toolUseId": "tooluse_02",
                "toolInput": {"equipment_id": "TX-02", "lock_owner_id": "op-rpatel"},
            },
        },
        None,
    )
    assert resp_deny["decision"] == "deny"


def test_gateway_lambda_official_client_context() -> None:
    ctx = SimpleNamespace(
        client_context=SimpleNamespace(
            custom={"bedrockAgentCoreToolName": "LotoTools___get_feeder_status"}
        )
    )
    resp = gw_handler({"equipment_id": "FDR-14B"}, ctx)
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["allowed"] is True
    assert body["data"]["equipment_id"] == "FDR-14B"
