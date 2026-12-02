# DeadBus

**OSHA 29 CFR 1910.147 Lockout-Tagout (LOTO) & Zero-Energy Permit Agent on Amazon Bedrock AgentCore**

DeadBus manages high- and medium-voltage electrical isolation permits for industrial substations (`13.8 kV`, `4.16 kV`, `480 V`). It lets operators inspect feeder telemetry, open isolation permits, apply personal safety padlocks, record live-dead-live zero-energy multimeter checks, remove their own locks, and request re-energization — while enforcing safety custody and state invariants deterministically outside the language model.

## Why the Boundaries Matter

In electrical maintenance, clearing a tag or closing a breaker while another technician still holds a personal lock or while residual/induced voltage remains on a bus causes fatal arc-flash or electrocution. A language model can parse operator intent, but it must never be the authority that decides whether a feeder is safe to energize.

## Enforcement Architecture

DeadBus layers six independent controls between a user prompt and a breaker state change:

1. **Layer 1 — Amazon Bedrock Guardrail (`ApplyGuardrail`)**: Blocks direct prompt attacks, safety-bypass topics (bolt-cutting locks, forging meter readings), out-of-scope requests, and AWS credential leakage.
2. **Layer 2 — Amazon Bedrock AgentCore Managed Harness (`CreateHarness` / `InvokeHarness`)**: Runs the agent loop inside the managed harness with `allowedTools` pinned to six Gateway-backed LOTO tools. No bulk-delete or telemetry-override tool exists.
3. **Layer 3 — Fail-Closed Harness Lifecycle Hooks (`beforeInvocation`, `beforeToolCall`, `afterToolCall`)**: AWS Lambda hooks with `failureMode="deny"` bind verified caller identity from server session state, reject Unicode homoglyphs / zero-width characters / wildcards / `NaN` / `Inf` floats, block cross-operator lock removal, and sanitize stored work-order notes before returning them to the model.
4. **Layer 4 — AgentCore Gateway + Policy Engine (Cedar, `ENFORCE` mode)**: Evaluates [deadbus.cedar](policies/deadbus.cedar) `permit` and `forbid` rules at the MCP Gateway boundary (`F1` cross-owner unlock deny, `F2` wildcard/bulk deny, `F3` high-voltage `> 1 kV` Senior Electrical Engineer co-sign requirement).
5. **Layer 5 — Atomic DynamoDB State Machine & Scoped IAM**: Enforces strict transitions (`ENERGIZED -> ISOLATED -> LOCKED_OUT -> WORK_CLEARED -> ENERGIZED`) using DynamoDB `ConditionExpression` optimistic locking (`version` + `lock_epoch`) so concurrent lock/energize races fail safely, plus a SHA-256 hash-chained audit ledger (`deadbus-audit`). The execution Lambda IAM role is scoped strictly to the three DeadBus DynamoDB tables.
6. **Layer 6 — HMAC-SHA256 Single-Use Confirmation Authority**: Re-energization requires an out-of-band human confirmation token signed with HMAC-SHA256 and bound to `(equipment_id, action, operator_id, lock_epoch, permit_id)`. Any lock change invalidates previously issued tokens automatically, and `> 1 kV` feeders additionally require a `SENIOR_EE` co-sign token.

## Repository Layout

```text
policies/deadbus.cedar            # AgentCore Policy Engine Cedar policies
src/deadbus/                      # Core state machine, validation, HMAC confirmation, hooks, runtime
lambdas/                          # AWS Lambda targets for AgentCore Gateway & Harness hooks
infra/deploy.py                   # Provisions DynamoDB, IAM, Lambdas, Guardrail, Cedar PolicyEngine, Gateway, Harness
infra/seed_plant.py               # Seeds Substation feeders in DynamoDB
infra/teardown.py                 # Cleanly tears down all provisioned AWS resources
app/server.py                     # SCADA switchgear web console + 6-layer trace inspector
scripts/run_stress_suite.py       # 100-scenario adversarial & functional test suite
docs/                             # Rules, architecture diagram, stress-test log, submission guide
```

## Quickstart (Local Verification)

```bash
python -m pip install -e ".[dev]"
PYTHONPATH=src:. python scripts/run_stress_suite.py
PYTHONPATH=src:. python -m app.server --port 8742
```

## Live AWS Deployment (Amazon Bedrock AgentCore)

```bash
python infra/deploy.py --region us-east-1
PYTHONPATH=src:. python scripts/run_stress_suite.py --aws
PYTHONPATH=src:. python -m app.server --port 8742
```

When you are done testing, remove all provisioned AWS resources with:

```bash
python infra/teardown.py
```

## Documentation

- [Plain-Language Rule Set](docs/RULES.md)
- [Architecture & Defense Layers](docs/ARCHITECTURE.md)
- [100-Scenario Stress Test Log & Fixes](docs/STRESS_TEST.md)
- [AWS Builder Center Submission Draft](docs/BUILDER_CENTER_SUBMISSION.md)

## Console Preview

![DeadBus Substation LOTO Interlock Console](docs/screenshots/deadbus-console-1440x900.png)
