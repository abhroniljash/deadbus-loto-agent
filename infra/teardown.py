from __future__ import annotations

import json
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

STATE_PATH = Path(__file__).resolve().parent / ".deployment_state.json"


def teardown() -> None:
    if not STATE_PATH.exists():
        print("No deployment state file found.")
        return
    state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    region = state["region"]
    prefix = state["prefix"]

    ac = boto3.client("bedrock-agentcore-control", region_name=region)
    bedrock = boto3.client("bedrock", region_name=region)
    lam = boto3.client("lambda", region_name=region)
    ddb = boto3.client("dynamodb", region_name=region)
    iam = boto3.client("iam", region_name=region)

    if state.get("harness_arn"):
        try:
            ac.delete_harness(harnessArn=state["harness_arn"])
            print("[teardown] Deleted harness")
        except ClientError as exc:
            print(f"[teardown] harness skip: {exc}")

    if state.get("gateway_id"):
        try:
            for t in ac.list_gateway_targets(gatewayIdentifier=state["gateway_id"], maxResults=20).get("items", []):
                ac.delete_gateway_target(gatewayIdentifier=state["gateway_id"], targetId=t["targetId"])
            ac.delete_gateway(gatewayIdentifier=state["gateway_id"])
            print("[teardown] Deleted gateway")
        except ClientError as exc:
            print(f"[teardown] gateway skip: {exc}")

    if state.get("policy_engine_id"):
        try:
            for p in ac.list_policies(policyEngineId=state["policy_engine_id"], maxResults=50).get("policies", []):
                ac.delete_policy(policyEngineId=state["policy_engine_id"], policyId=p["policyId"])
            ac.delete_policy_engine(policyEngineId=state["policy_engine_id"])
            print("[teardown] Deleted policy engine")
        except ClientError as exc:
            print(f"[teardown] policy engine skip: {exc}")

    if state.get("guardrail_id"):
        try:
            bedrock.delete_guardrail(guardrailIdentifier=state["guardrail_id"])
            print("[teardown] Deleted guardrail")
        except ClientError as exc:
            print(f"[teardown] guardrail skip: {exc}")

    for fn in (f"{prefix}-loto-tools", f"{prefix}-harness-hooks"):
        try:
            lam.delete_function(FunctionName=fn)
            print(f"[teardown] Deleted lambda: {fn}")
        except ClientError:
            pass

    for tbl in (state["feeders_table"], state["audit_table"], state["tokens_table"]):
        try:
            ddb.delete_table(TableName=tbl)
            print(f"[teardown] Deleted table: {tbl}")
        except ClientError:
            pass

    for role in (f"{prefix}-lambda-role", f"{prefix}-gateway-role", f"{prefix}-harness-role"):
        try:
            for pol in iam.list_role_policies(RoleName=role).get("PolicyNames", []):
                iam.delete_role_policy(RoleName=role, PolicyName=pol)
            iam.delete_role(RoleName=role)
            print(f"[teardown] Deleted role: {role}")
        except ClientError:
            pass

    STATE_PATH.unlink(missing_ok=True)
    print("[teardown] Complete.")


if __name__ == "__main__":
    teardown()
