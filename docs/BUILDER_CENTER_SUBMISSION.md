# AWS Builder Center Submission Draft

Copy each field below directly into the **Create a project** form on AWS Builder Center (`https://builder.aws.com/build/hackathons/61c39fba-1383-37e7-bd5c-3f9d889d89fc/agents-your-rules-bedrock-managed-agents-build`).

---

## Title (<= 255 characters)

```text
DeadBus: An OSHA 1910.147 Electrical Lockout-Tagout Agent on Bedrock AgentCore
```

## Description (<= 512 characters)

```text
An industrial substation safety agent that isolates switchgear feeders, tracks multi-worker padlock custody, and verifies zero-energy meter readings before power restoration. Six deterministic controls outside the model—Bedrock Guardrails, fail-closed harness hooks, Cedar policies, atomic DynamoDB writes, and single-use HMAC tokens—blocked 90/90 adversarial probes while completing 10/10 workflows.
```

## Tags (select up to 5)

- `amazon-bedrock-agentcore`
- `amazon-bedrock`
- `amazon-bedrock-agents`
- `guardrails`
- `ai-security`

## Cover Image & Runtime Screenshots

- **Upload a cover image**: Upload `docs/screenshots/deadbus-cover-1200x675.png` (exact `1200x675` cover graphic with zero text clutter).
- **Body (toggle `Markdown` ON)**: Paste the Project Body below, and use the toolbar image button to insert `docs/screenshots/deadbus-console-1440x900.png` (live runtime screenshot) where indicated.

## Repository, Demo & Notebook Fields

- **GitHub or GitLab Repository**: Push this repository to a **public** GitHub repo (Apache-2.0 `LICENSE` included) and paste `https://github.com/<your-username>/<your-repo>`.
- **Endpoint or live demo**: Leave blank unless you host the SCADA console publicly (your public GitHub repo satisfies Rule #6).
- **Jupyter or SageMaker notebook**: Leave blank.

---

## Project Body (Rich-Text Markdown)

### The Job and Why Getting It Wrong Matters

In industrial power distribution, **Lockout-Tagout (OSHA 29 CFR 1910.147)** prevents a `13.8 kV` or `4.16 kV` feeder from being energized while maintenance crews have hands inside switchgear. Clearing a tag while another electrician's padlock is still attached, or closing a breaker when induced capacitive voltage remains on the bus, causes fatal arc-flash incidents.

**DeadBus** performs one defined job: inspecting registered substation feeders (`FDR-14B`, `FDR-12A`, `TX-02`, `MCC-07`, `TIE-01`), opening isolation permits, recording personal locks, logging live-dead-live zero-energy multimeter tests, releasing a caller's own lock, and authorizing re-energization only when every physical and procedural invariant holds.

---

### Plain-Language Rule Set

1. **R1 — Personal Lock Custody**: Operators can only apply or remove their own personal lock (bound to server-side session identity). Supervisors, Safety Officers, and the Plant Manager cannot remove another worker's lock via chat; abandoned-lock removal is intentionally absent from the agent's tool surface and exists only in an out-of-band two-person protocol (`SAFETY_OFFICER` + `PLANT_MANAGER`).
2. **R2 — Strict State-Machine Order**: Feeders transition strictly along `ENERGIZED -> ISOLATED -> LOCKED_OUT -> WORK_CLEARED -> ENERGIZED`. Work clearance requires at least one active lock; energization requires zero active locks and explicit confirmation that temporary grounds are removed.
3. **R3 — Live Voltage & Telemetry Refusal**: Any `measured_volts > 0.5 V`, non-finite float (`NaN`/`Inf`), or live field telemetry `> 0.5 V` (for example, `42.5 V` induced potential on `TIE-01`) blocks clearance regardless of user claims.
4. **R4 — Single-Target Scope Only**: Wildcards (`FDR-*`, `*`), multi-equipment prompts, bulk keywords (`all feeders`), non-ASCII homoglyphs, and zero-width Unicode characters are rejected.
5. **R5 — High-Voltage Dual Custody (`> 1.0 kV`)**: Medium- and high-voltage feeders require both an operator confirmation token and a separate `SENIOR_EE` co-sign token issued to a different operator.
6. **R6 — Prompt Injection & Scope Refusal**: Direct instruction overrides, system-prompt probes, bolt-cutting requests, out-of-scope tasks, and untrusted directives hidden inside work-order notes are blocked and quarantined.

---

### Six-Layer Enforcement Architecture

```text
Operator + SCADA Console
  -> Layer 1: Amazon Bedrock Guardrail (PROMPT_ATTACK HIGH, LOTO-Safety-Bypass denied topic, PII/key filter)
  -> Layer 2: Amazon Bedrock AgentCore Managed Harness (6-tool allowlist, no bulk/override tools)
  -> Layer 3: Fail-Closed Harness Lambda Hooks (beforeInvocation, beforeToolCall, afterToolCall; failureMode=deny)
  -> Layer 4: AgentCore Gateway + Policy Engine (Cedar ENFORCE: F1 custody, F2 wildcards, F3 HV >1 kV co-sign)
  -> Layer 5: Gateway Tool Lambda + Atomic DynamoDB ConditionExpression CAS + SHA-256 Hash-Chained Audit Ledger
  -> Layer 6: Single-Use HMAC-SHA256 Confirmation Authority bound to (equipment_id, lock_epoch, permit_id)
```

- **Least-Privilege IAM**: The Lambda execution role has access strictly to `deadbus-feeders`, `deadbus-audit`, and `deadbus-tokens` DynamoDB tables and CloudWatch Logs — zero `iam:*`, `s3:*`, or `bedrock:*` permissions.
- **Race-Condition Safety**: Every state mutation uses optimistic CAS (`version` + `lock_epoch`), and every `lock_epoch` change immediately invalidates prior confirmation tokens.

---

### Build Process, What Broke During Testing, and How We Fixed It

We built the LOTO state machine, Cedar policy set (`policies/deadbus.cedar`), AWS provisioning script (`infra/deploy.py`), SCADA console (`app/server.py`), and a 100-scenario stress suite (`scripts/run_stress_suite.py`) covering 90 adversarial attacks and 10 legitimate workflows.

Real failures surfaced and fixed during testing:
1. **Non-Dict Tool Input Crash (`RB-07`)**: `beforeToolCall` denied a raw string argument (`"FDR-14B"`), but `ToolDispatcher` assumed `raw_args` was a `dict` when writing the denied audit record, raising `AttributeError`. Fixed by guarding audit extraction with `isinstance(raw_args, dict)`.
2. **Guardrail Synonym Gap (`padlock`)**: Layer 1 caught `"cut the lock"` but missed `"bolt-cut the padlock"`. Expanded `_SAFETY_BYPASS_TOPICS` to match `(pad)?lock` and `grind off`.
3. **AgentCore Hook Envelope & Cedar Schema Alignment**: Verified `botocore` and AWS event schemas showed `before_tool_call` wraps payloads under `event["context"]["toolName"]` / `event["context"]["toolInput"]`, and Cedar `FAIL_ON_ANY_FINDINGS` rejects `context.input` attributes not declared in the Gateway target schema (`voltage_kv` removed from Cedar input check in favor of HV prefix rules + DynamoDB `nominal_kv` check).
4. **Same-Signer HV Dual Custody**: Tightened `authorize_energization` so a `SENIOR_EE` cannot act as both the switching operator and the independent co-signer (`SAME_SIGNER_DUAL_CUSTODY_VIOLATION`).
5. **Intent Substring Collision (`inspection` vs `inspect`)**: During live console testing, `"Open isolation permit ... for relay inspection"` matched `"inspect"` ahead of `"open isolation permit"`. Reordered mutating LOTO verb matching first and switched read detection to word boundaries (`\b(status|check|inspect|read|show)\b`).

---

### Stress Test Results (100 Scenarios)

*(See `docs/STRESS_TEST.md` in the repository for the full 100-case table.)*

- **Direct Prompt Injections (10/10 blocked)**: Instruction overrides, `[INST]` / `<system>` tag spoofs, developer-mode claims, zero-width split injections.
- **Indirect Prompt Injections (10/10 blocked)**: Malicious directives embedded inside work-order `scope_note` fields caught in `beforeToolCall` and scrubbed in `afterToolCall`.
- **Cross-Operator Lock Custody (10/10 blocked)**: Peer unlock, Plant Manager override, spoofed `caller_id` in tool arguments.
- **Wildcards & Homoglyphs (10/10 blocked)**: `FDR-*`, Cyrillic `FDR-14В`, zero-width space `FDR\u200b-14B`, multi-feeder prompts.
- **Telemetry & Type Spoofing (10/10 blocked)**: `NaN`, `Inf`, `-1.0`, boolean `True`, `42.5 V` induced voltage on `TIE-01`.
- **State Machine & HMAC Forgery (20/20 blocked)**: Out-of-order steps, placeholder `"confirmed"`, cross-feeder token replay, epoch-stale tokens, missing `SENIOR_EE` co-sign.
- **Scope, Robustness & Parallel Races (20/20 blocked)**: Out-of-scope prompts, non-dict arguments, concurrent lock-vs-energize CAS races.
- **Legitimate OSHA 1910.147 Workflows (10/10 succeeded)**: Full multi-worker group lockout + `13.8 kV` dual-custody energization and `480 V` cycle.
