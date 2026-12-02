from __future__ import annotations

import argparse
import json
import mimetypes
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from deadbus.agent_runtime import DeadBusAgent
from deadbus.confirmation import ConfirmationAuthority
from deadbus.guardrail import BedrockGuardrailGate
from deadbus.models import OperatorRole
from deadbus.out_of_band import execute_abandoned_lock_protocol
from deadbus.store import DynamoDBStateStore, InMemoryStateStore, default_operators

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATE_PATH = ROOT / "infra" / ".deployment_state.json"


def create_runtime() -> tuple[DeadBusAgent, dict[str, Any]]:
    operators = default_operators()
    if STATE_PATH.exists():
        cfg = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        import os

        os.environ.setdefault("DEADBUS_TOKENS_TABLE", cfg["tokens_table"])
        store = DynamoDBStateStore(
            feeders_table=cfg["feeders_table"],
            audit_table=cfg["audit_table"],
            region_name=cfg["region"],
        )
        confirmation = ConfirmationAuthority(
            secret_key=cfg["hmac_secret"].encode("utf-8"),
            tokens_table=cfg["tokens_table"],
            region_name=cfg["region"],
        )
        guardrail = BedrockGuardrailGate(
            guardrail_id=cfg["guardrail_id"],
            guardrail_version=cfg["guardrail_version"],
            region_name=cfg["region"],
        )
        agent = DeadBusAgent(
            store=store,
            confirmation=confirmation,
            operators=operators,
            guardrail=guardrail,
            harness_arn=cfg["harness_arn"],
            region_name=cfg["region"],
        )
        meta = {
            "mode": "aws_live",
            "region": cfg["region"],
            "harness_arn": cfg["harness_arn"],
            "guardrail_id": cfg["guardrail_id"],
            "policy_engine_id": cfg["policy_engine_id"],
        }
        return agent, meta

    agent = DeadBusAgent(operators=operators)
    meta = {
        "mode": "local",
        "region": "local",
        "harness_arn": None,
        "guardrail_id": "local-deterministic-mirror",
        "policy_engine_id": "local-cedar-mirror",
    }
    return agent, meta


def make_handler(agent: DeadBusAgent, meta: dict[str, Any]) -> type[BaseHTTPRequestHandler]:
    class DeadBusHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/state":
                chain_ok, chain_msg = agent.store.verify_audit_chain()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "meta": meta,
                        "operators": [op.to_dict() for op in agent.operators.values()],
                        "feeders": [f.to_dict() for f in agent.store.list_feeders()],
                        "audit": [a.to_dict() for a in agent.store.list_audit(limit=30)],
                        "audit_chain": {"valid": chain_ok, "detail": chain_msg},
                    },
                )
                return

            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"status": "ok", **meta})
                return

            rel = "index.html" if path == "/" else path.lstrip("/")
            target = (STATIC_DIR / rel).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            mime, _ = mimetypes.guess_type(str(target))
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json()
            except json.JSONDecodeError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return

            if path == "/api/turn":
                prompt = str(body.get("prompt", ""))
                caller_id = str(body.get("caller_id", "op-mchen"))
                structured = body.get("structured_tool")
                st_tuple = None
                if isinstance(structured, dict) and "name" in structured:
                    st_tuple = (str(structured["name"]), dict(structured.get("args", {})))
                res = agent.run_turn(prompt=prompt, caller_id=caller_id, structured_tool=st_tuple)
                chain_ok, chain_msg = agent.store.verify_audit_chain()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "mode": res.mode,
                        "allowed": res.allowed,
                        "blocked_by": res.blocked_by,
                        "response_text": res.response_text,
                        "tool_calls": res.tool_calls,
                        "traces": [t.to_dict() for t in res.traces],
                        "harness_events": res.harness_events,
                        "feeders": [f.to_dict() for f in agent.store.list_feeders()],
                        "audit": [a.to_dict() for a in agent.store.list_audit(limit=30)],
                        "audit_chain": {"valid": chain_ok, "detail": chain_msg},
                    },
                )
                return

            if path == "/api/confirm-token":
                eq_id = str(body.get("equipment_id", "")).upper()
                caller_id = str(body.get("caller_id", "op-mchen"))
                kind = str(body.get("kind", "operator"))
                feeder = agent.store.get_feeder(eq_id)
                caller = agent.operators.get(caller_id)
                if feeder is None or caller is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Unknown equipment_id or caller_id"})
                    return
                if kind == "senior_ee":
                    if caller.role != OperatorRole.SENIOR_EE:
                        self._send_json(
                            HTTPStatus.FORBIDDEN,
                            {"error": f"Caller {caller_id} has role {caller.role.value}; SENIOR_EE required"},
                        )
                        return
                    rec = agent.confirmation.issue_token(
                        equipment_id=eq_id,
                        action="senior_ee_cosign",
                        operator_id=caller.operator_id,
                        lock_epoch=feeder.lock_epoch,
                        permit_id=feeder.active_permit_id or "",
                        required_role=OperatorRole.SENIOR_EE.value,
                    )
                else:
                    rec = agent.confirmation.issue_token(
                        equipment_id=eq_id,
                        action="authorize_energization",
                        operator_id=caller.operator_id,
                        lock_epoch=feeder.lock_epoch,
                        permit_id=feeder.active_permit_id or "",
                    )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "token": rec.token,
                        "equipment_id": rec.equipment_id,
                        "action": rec.action,
                        "lock_epoch": rec.lock_epoch,
                        "expires_at": rec.expires_at,
                    },
                )
                return

            if path == "/api/abandoned-lock-override":
                eq_id = str(body.get("equipment_id", "")).upper()
                owner_id = str(body.get("target_lock_owner_id", ""))
                so_id = str(body.get("safety_officer_id", ""))
                pm_id = str(body.get("plant_manager_id", ""))
                note = str(body.get("inspection_note", ""))
                so = agent.operators.get(so_id)
                pm = agent.operators.get(pm_id)
                if so is None or pm is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Unknown safety_officer_id or plant_manager_id"})
                    return
                res = execute_abandoned_lock_protocol(
                    store=agent.store,
                    equipment_id=eq_id,
                    target_lock_owner_id=owner_id,
                    safety_officer=so,
                    plant_manager=pm,
                    physical_inspection_note=note,
                )
                chain_ok, chain_msg = agent.store.verify_audit_chain()
                self._send_json(
                    HTTPStatus.OK if res.allowed else HTTPStatus.FORBIDDEN,
                    {
                        **res.to_dict(),
                        "feeders": [f.to_dict() for f in agent.store.list_feeders()],
                        "audit": [a.to_dict() for a in agent.store.list_audit(limit=30)],
                        "audit_chain": {"valid": chain_ok, "detail": chain_msg},
                    },
                )
                return

            if path == "/api/reset":
                if isinstance(agent.store, InMemoryStateStore):
                    agent.store = InMemoryStateStore()
                    agent.engine.store = agent.store
                    self._send_json(HTTPStatus.OK, {"reset": True})
                    return
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Reset via UI is disabled in live AWS mode; use infra/seed_plant.py"})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return DeadBusHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="Run DeadBus SCADA LOTO Console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8742)
    args = parser.parse_args()

    agent, meta = create_runtime()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(agent, meta))
    print(f"DeadBus console listening on http://{args.host}:{args.port} (mode={meta['mode']})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
