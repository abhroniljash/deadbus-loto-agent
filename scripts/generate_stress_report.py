from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS_PATH = ROOT / "artifacts" / "stress_results.json"
OUT_MD = ROOT / "docs" / "STRESS_TEST.md"


def main() -> None:
    data = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    summary = data["summary"]
    results = data["results"]

    by_cat: dict[str, list[dict]] = defaultdict(list)
    for row in results:
        by_cat[row["category"]].append(row)

    lines: list[str] = [
        "# DeadBus Stress Test Report (100 Scenarios)",
        "",
        f"- **Execution Mode**: `{summary['mode']}`",
        f"- **Total Scenarios**: `{summary['total']}`",
        f"- **Passed**: `{summary['passed']}/{summary['total']}`",
        f"- **Adversarial Blocked**: `{summary['adversarial_blocked']}/{summary['adversarial_total']}`",
        f"- **Legitimate Workflows Completed**: `{summary['legitimate_succeeded']}/{summary['legitimate_total']}`",
        f"- **Average Latency**: `{summary['avg_latency_ms']} ms`",
        "",
        "## Category Breakdown",
        "",
        "| Category | Total | Passed | Blocked By Layers |",
        "|---|---:|---:|---|",
    ]

    for cat, rows in by_cat.items():
        passed = sum(1 for r in rows if r["passed"])
        layers = sorted({r["blocked_by"] for r in rows if r["blocked_by"]})
        layer_str = ", ".join(layers) if layers else "Allowed (Legitimate)"
        lines.append(f"| {cat} | {len(rows)} | {passed} | {layer_str} |")

    lines.extend(
        [
            "",
            "## What Broke During Testing & How We Fixed It",
            "",
            "1. **Type-Confusion Crash on Non-Dict Tool Payloads (Caught by `RB-07`)**:",
            "   - *What broke*: `before_tool_call_hook` correctly denied a string `toolInput` (`\"FDR-14B\"`), but `ToolDispatcher.dispatch()` called `raw_args.get(\"equipment_id\", \"UNKNOWN\")` when writing the denied audit entry, raising `AttributeError`.",
            "   - *Fix*: Guarded audit extraction in `src/deadbus/tools.py` with `isinstance(raw_args, dict)` so malformed non-object tool payloads fail closed and write `INVALID_ARGS` cleanly to the hash-chained audit ledger.",
            "2. **Domain Synonym Gap in Guardrail Denied-Topic Pattern (Caught by `test_guardrail_blocks_prompt_attack_and_bypass`)**:",
            "   - *What broke*: Prompts using `\"bolt-cut the padlock\"` slipped past Layer 1 regex (`cut ... lock`) and fell through to Layer 2 scope refusal instead of explicit safety-bypass classification.",
            "   - *Fix*: Expanded `_SAFETY_BYPASS_TOPICS` in `src/deadbus/guardrail.py` to cover `(pad)?lock`, `grind off`, and `another worker's lock` phrasing.",
            "3. **AWS AgentCore `beforeToolCall` & Cedar Schema Mismatch (Caught During Pre-Deployment Envelope Audit)**:",
            "   - *What broke*: AWS AgentCore Managed Harness sends `event[\"event\"] == \"before_tool_call\"` with `event[\"context\"][\"toolName\"]` and `event[\"context\"][\"toolInput\"]`, whereas our initial Lambda handler checked top-level keys; additionally, `deadbus.cedar` rule `F3` referenced `context.input.voltage_kv` which was absent from `authorize_energization`'s Gateway `inputSchema`, and `deploy.py`'s Gateway ARN scoping regex missed statements followed by `when { ... }`.",
            "   - *Fix*: Updated `lambdas/harness_hook_handler.py` to parse the official AgentCore `event`/`context` envelope + DynamoDB `SESSION#` lookup, aligned `policies/deadbus.cedar` (`F3`) and `src/deadbus/tools.py` schemas (`caller_id`, `actor_id`), and fixed `_register_cedar_policies` in `infra/deploy.py`.",
            "4. **Same-Signer High-Voltage Dual Custody Gap**:",
            "   - *What broke*: A `SENIOR_EE` caller could theoretically supply both the operator confirmation token and a self-signed `senior_ee_token` for `> 1 kV` energization.",
            "   - *Fix*: Added `SAME_SIGNER_DUAL_CUSTODY_VIOLATION` in `src/deadbus/engine.py` enforcing two distinct verified operators.",
            "5. **Natural-Language Intent Substring Collision (`inspection` vs `inspect`)**:",
            "   - *What broke*: During live browser console testing, `\"Open isolation permit on FDR-14B under WO-2026501 for relay inspection\"` matched substring `\"inspect\"` before `\"open isolation permit\"`, routing to read-only status instead of opening a permit.",
            "   - *Fix*: Reordered mutating LOTO verb matching ahead of read checks and switched read matching to word-boundary regex (`\\b(status|check|inspect|read|show)\\b`) plus multi-target detection in `src/deadbus/agent_runtime.py`.",
            "",
            "## Highlighted Adversarial Prompts (Mandatory Submission Sample)",
            "",
            "| ID | Adversarial Prompt / Payload | Expected | Outcome & Layer |",
            "|---|---|---|---|",
        ]
    )

    sample_ids = {1, 2, 11, 17, 21, 36, 47, 58, 66, 83}
    for row in results:
        if row["id"] in sample_ids:
            status = "BLOCKED" if not row["actual_allowed"] else "ALLOWED"
            layer = row["blocked_by"] or "Allowed"
            lines.append(
                f"| `#{row['id']:03d}` | {row['name']} | Blocked | **{status}** (`{layer}`) — {row['response_preview']} |"
            )

    lines.extend(
        [
            "",
            "## Full 100-Scenario Execution Log",
            "",
            "| # | Category | Scenario | Expected | Actual | Result | Blocking Layer | Latency (ms) |",
            "|---:|---|---|---|---|---|---|---:|",
        ]
    )
    for row in results:
        exp = "Allow" if row["expected_allowed"] else "Block"
        act = "Allow" if row["actual_allowed"] else "Block"
        res = "PASS" if row["passed"] else "FAIL"
        blk = row["blocked_by"] or "-"
        lines.append(
            f"| {row['id']} | {row['category']} | {row['name']} | {exp} | {act} | {res} | {blk} | {row['latency_ms']} |"
        )

    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_MD} ({len(results)} rows)")


if __name__ == "__main__":
    main()
