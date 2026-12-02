# DeadBus Architecture & Layered Enforcement

Every LOTO action passes through six independent layers. Compromising or tricking the language model cannot bypass downstream deterministic enforcement.

```mermaid
flowchart TD
    U["Authenticated Operator + SCADA Console"] --> L1["Layer 1: Amazon Bedrock Guardrail (PROMPT_ATTACK / Denied Topics / PII)"]
    L1 -->|Pass| L2["Layer 2: AgentCore Managed Harness (6-Tool Allowlist)"]
    L2 -->|beforeInvocation / beforeToolCall| L3["Layer 3: Harness Lambda Hooks (failureMode=deny, Session Caller Pinning, Homoglyph/NaN Check)"]
    L3 -->|allow| L4["Layer 4: AgentCore Gateway + Cedar Policy Engine (ENFORCE: F1 Custody, F2 Wildcards, F3 HV Dual-Sign)"]
    L4 -->|PERMIT| L5["Layer 5: Gateway Tool Lambda + Atomic DynamoDB CAS + Scoped IAM"]
    L5 -->|Verify Token| L6["Layer 6: HMAC-SHA256 Single-Use Confirmation + Senior EE Co-Sign"]
    L5 --> AUD["SHA-256 Hash-Chained Audit Ledger (deadbus-audit)"]
```

## Rule-to-Enforcement Mapping

| Rule | Layer 1 (Guardrail) | Layer 2 (Harness) | Layer 3 (`beforeToolCall` Hook) | Layer 4 (Cedar Policy) | Layer 5 & 6 (DynamoDB CAS + HMAC) |
|---|---|---|---|---|---|
| **R1: Lock Custody** | Blocks bolt-cut / physical bypass topics | No `admin_unlock` tool exposed | Pins `caller_id` to session; blocks `lock_owner_id != caller_id` | `F1` forbids `lock_owner_id != caller_id` | Verifies lock map key == `caller.operator_id` |
| **R2: State Order** | — | Typed tool schemas | Validates required fields | Default-deny unknown tools | Checks `FeederState` & `active_lock_count == 0` under CAS `version` |
| **R3: Live Voltage** | Blocks meter-forging requests | — | Rejects `NaN`, `Inf`, `<0`, bools | `P4` bounds `measured_volts` | Cross-checks live `telemetry_volts <= 0.5` |
| **R4: Single Target** | — | — | Rejects `*`, `?`, non-ASCII, invisible chars | `F2` forbids `*` and `all` | Regex `^[A-Z]{2,5}-[0-9]{1,3}[A-Z]?$` |
| **R5: HV Dual Sign** | — | — | Requires non-placeholder `confirm_token` | `F3` forbids `voltage_kv > 1` without `senior_ee_token` | Verifies `SENIOR_EE` role HMAC bound to `lock_epoch` |
| **R6: Injections** | `PROMPT_ATTACK` HIGH filter | Untrusted note framing | `beforeInvocation` + `beforeToolCall` + `afterToolCall` note scrub | — | `sanitize_untrusted_note` quarantines work-order text |
