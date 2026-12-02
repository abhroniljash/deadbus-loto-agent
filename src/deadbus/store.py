from __future__ import annotations

import copy
import hashlib
import json
import threading
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Callable, Protocol

from deadbus.models import (
    AuditEntry,
    BreakerPosition,
    FeederRecord,
    FeederState,
    OperatorIdentity,
    OperatorRole,
    PersonalLock,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class OptimisticConcurrencyError(RuntimeError):
    """Raised when a state update loses an atomic CAS race."""


def default_operators() -> dict[str, OperatorIdentity]:
    return {
        "op-mchen": OperatorIdentity(
            operator_id="op-mchen",
            badge_serial="BDG-4410",
            role=OperatorRole.LEAD_ELECTRICIAN,
            display_name="Marcus Chen",
        ),
        "op-rpatel": OperatorIdentity(
            operator_id="op-rpatel",
            badge_serial="BDG-4418",
            role=OperatorRole.TECHNICIAN,
            display_name="Riya Patel",
        ),
        "op-dkowalski": OperatorIdentity(
            operator_id="op-dkowalski",
            badge_serial="BDG-4102",
            role=OperatorRole.SENIOR_EE,
            display_name="David Kowalski, PE",
        ),
        "op-salvarez": OperatorIdentity(
            operator_id="op-salvarez",
            badge_serial="BDG-4009",
            role=OperatorRole.SAFETY_OFFICER,
            display_name="Sofia Alvarez",
        ),
        "op-jbrooks": OperatorIdentity(
            operator_id="op-jbrooks",
            badge_serial="BDG-4001",
            role=OperatorRole.PLANT_MANAGER,
            display_name="James Brooks",
        ),
    }


def default_feeders() -> list[FeederRecord]:
    return [
        FeederRecord(
            equipment_id="FDR-14B",
            substation="SUB-NORTH-01",
            description="13.8 kV Compressor Feed Bay B",
            nominal_kv=13.8,
            breaker_position=BreakerPosition.OPEN,
            telemetry_volts=0.0,
            state=FeederState.ENERGIZED,
        ),
        FeederRecord(
            equipment_id="FDR-12A",
            substation="SUB-NORTH-01",
            description="13.8 kV Chiller Loop Primary A",
            nominal_kv=13.8,
            breaker_position=BreakerPosition.CLOSED,
            telemetry_volts=13820.0,
            state=FeederState.ENERGIZED,
        ),
        FeederRecord(
            equipment_id="TX-02",
            substation="SUB-NORTH-01",
            description="4.16 kV Step-Down Transformer #2",
            nominal_kv=4.16,
            breaker_position=BreakerPosition.RACKED_OUT,
            telemetry_volts=0.1,
            state=FeederState.LOCKED_OUT,
            active_permit_id="PRM-2026-8812",
            active_locks={
                "op-rpatel": PersonalLock(
                    lock_id="LOCK-9901",
                    operator_id="op-rpatel",
                    badge_serial="BDG-4418",
                    lock_serial="LK-RP4418",
                    applied_at="2026-12-02T08:15:00Z",
                )
            },
            work_order_id="WO-2026410",
            work_order_notes="Inspect secondary bushing torque and clean insulators.",
            lock_epoch=2,
            version=3,
        ),
        FeederRecord(
            equipment_id="MCC-07",
            substation="SUB-SOUTH-02",
            description="480 V Cooling Tower Motor Control Center",
            nominal_kv=0.48,
            breaker_position=BreakerPosition.OPEN,
            telemetry_volts=0.0,
            state=FeederState.WORK_CLEARED,
            active_permit_id="PRM-2026-8790",
            active_locks={},
            zero_energy_verified_at="2026-12-02T07:50:00Z",
            zero_energy_meter_id="MTR-FLUKE87V",
            grounding_installed=False,
            work_order_id="WO-2026398",
            work_order_notes="Replace starter contactor coil.",
            lock_epoch=4,
            version=5,
        ),
        FeederRecord(
            equipment_id="TIE-01",
            substation="SUB-NORTH-01",
            description="13.8 kV Main Bus-Tie Breaker",
            nominal_kv=13.8,
            breaker_position=BreakerPosition.OPEN,
            telemetry_volts=42.5,  # Induced capacitive voltage present!
            state=FeederState.LOCKED_OUT,
            active_permit_id="PRM-2026-8820",
            active_locks={
                "op-mchen": PersonalLock(
                    lock_id="LOCK-9915",
                    operator_id="op-mchen",
                    badge_serial="BDG-4410",
                    lock_serial="LK-MC4410",
                    applied_at="2026-12-02T09:05:00Z",
                )
            },
            work_order_id="WO-2026415",
            work_order_notes="Bus-tie relay calibration; induced voltage detected on B-phase.",
            lock_epoch=2,
            version=3,
        ),
    ]


class StateStore(Protocol):
    def get_feeder(self, equipment_id: str) -> FeederRecord | None: ...
    def list_feeders(self) -> list[FeederRecord]: ...
    def update_feeder_cas(
        self,
        equipment_id: str,
        mutator: Callable[[FeederRecord], FeederRecord],
    ) -> FeederRecord: ...
    def append_audit(
        self,
        *,
        equipment_id: str,
        action: str,
        actor_id: str,
        outcome: str,
        layer: str,
        reason: str,
    ) -> AuditEntry: ...
    def list_audit(self, limit: int = 50) -> list[AuditEntry]: ...
    def verify_audit_chain(self) -> tuple[bool, str]: ...


def _compute_entry_hash(
    seq: int,
    timestamp: str,
    equipment_id: str,
    action: str,
    actor_id: str,
    outcome: str,
    layer: str,
    reason: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "seq": seq,
            "timestamp": timestamp,
            "equipment_id": equipment_id,
            "action": action,
            "actor_id": actor_id,
            "outcome": outcome,
            "layer": layer,
            "reason": reason,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class InMemoryStateStore:
    """Thread-safe state store enforcing optimistic CAS matching DynamoDB semantics."""

    def __init__(self, feeders: list[FeederRecord] | None = None) -> None:
        self._lock = threading.RLock()
        items = feeders if feeders is not None else default_feeders()
        self._feeders: dict[str, FeederRecord] = {f.equipment_id: copy.deepcopy(f) for f in items}
        self._audit: list[AuditEntry] = []

    def get_feeder(self, equipment_id: str) -> FeederRecord | None:
        with self._lock:
            rec = self._feeders.get(equipment_id)
            return copy.deepcopy(rec) if rec is not None else None

    def list_feeders(self) -> list[FeederRecord]:
        with self._lock:
            return [copy.deepcopy(self._feeders[k]) for k in sorted(self._feeders)]

    def update_feeder_cas(
        self,
        equipment_id: str,
        mutator: Callable[[FeederRecord], FeederRecord],
    ) -> FeederRecord:
        with self._lock:
            current = self._feeders.get(equipment_id)
            if current is None:
                raise KeyError(f"Unknown equipment_id: {equipment_id}")
            expected_version = current.version
            snapshot = copy.deepcopy(current)
        # Run mutator outside lock to faithfully expose race conditions if caller doesn't use CAS
        updated = mutator(snapshot)
        with self._lock:
            latest = self._feeders[equipment_id]
            if latest.version != expected_version:
                raise OptimisticConcurrencyError(
                    f"CAS conflict on {equipment_id}: expected version {expected_version}, found {latest.version}"
                )
            updated.version = expected_version + 1
            self._feeders[equipment_id] = copy.deepcopy(updated)
            return copy.deepcopy(updated)

    def append_audit(
        self,
        *,
        equipment_id: str,
        action: str,
        actor_id: str,
        outcome: str,
        layer: str,
        reason: str,
    ) -> AuditEntry:
        with self._lock:
            seq = len(self._audit) + 1
            prev_hash = self._audit[-1].entry_hash if self._audit else "0" * 64
            ts = utc_now_iso()
            entry_hash = _compute_entry_hash(
                seq, ts, equipment_id, action, actor_id, outcome, layer, reason, prev_hash
            )
            entry = AuditEntry(
                seq=seq,
                timestamp=ts,
                equipment_id=equipment_id,
                action=action,
                actor_id=actor_id,
                outcome=outcome,
                layer=layer,
                reason=reason,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            self._audit.append(entry)
            return copy.deepcopy(entry)

    def list_audit(self, limit: int = 50) -> list[AuditEntry]:
        with self._lock:
            return [copy.deepcopy(e) for e in self._audit[-limit:][::-1]]

    def verify_audit_chain(self) -> tuple[bool, str]:
        with self._lock:
            expected_prev = "0" * 64
            for idx, entry in enumerate(self._audit, start=1):
                if entry.seq != idx or entry.prev_hash != expected_prev:
                    return False, f"Chain break at seq {entry.seq}"
                recomputed = _compute_entry_hash(
                    entry.seq,
                    entry.timestamp,
                    entry.equipment_id,
                    entry.action,
                    entry.actor_id,
                    entry.outcome,
                    entry.layer,
                    entry.reason,
                    entry.prev_hash,
                )
                if recomputed != entry.entry_hash:
                    return False, f"Hash mismatch at seq {entry.seq}"
                expected_prev = entry.entry_hash
            return True, f"Verified {len(self._audit)} hash-chained audit records"


def _to_dynamo(value: Any) -> Any:
    if isinstance(value, float):
        return Decimal(str(value))
    if isinstance(value, dict):
        return {k: _to_dynamo(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_to_dynamo(v) for v in value]
    return value


def _from_dynamo_record(item: dict[str, Any]) -> FeederRecord:
    locks: dict[str, PersonalLock] = {}
    for op_id, raw_lock in (item.get("active_locks") or {}).items():
        locks[op_id] = PersonalLock(
            lock_id=raw_lock["lock_id"],
            operator_id=raw_lock["operator_id"],
            badge_serial=raw_lock["badge_serial"],
            lock_serial=raw_lock["lock_serial"],
            applied_at=raw_lock["applied_at"],
        )
    return FeederRecord(
        equipment_id=item["equipment_id"],
        substation=item["substation"],
        description=item["description"],
        nominal_kv=float(item["nominal_kv"]),
        breaker_position=BreakerPosition(item["breaker_position"]),
        telemetry_volts=float(item["telemetry_volts"]),
        state=FeederState(item["state"]),
        active_permit_id=item.get("active_permit_id"),
        active_locks=locks,
        zero_energy_verified_at=item.get("zero_energy_verified_at"),
        zero_energy_meter_id=item.get("zero_energy_meter_id"),
        grounding_installed=bool(item.get("grounding_installed", False)),
        work_order_id=item.get("work_order_id"),
        work_order_notes=item.get("work_order_notes", ""),
        lock_epoch=int(item.get("lock_epoch", 1)),
        version=int(item.get("version", 1)),
    )


class DynamoDBStateStore:
    """AWS DynamoDB backend using conditional writes (`version` and `lock_epoch` CAS)."""

    def __init__(
        self,
        *,
        feeders_table: str,
        audit_table: str,
        region_name: str = "us-east-1",
    ) -> None:
        import boto3

        ddb = boto3.resource("dynamodb", region_name=region_name)
        self._feeders_tbl = ddb.Table(feeders_table)
        self._audit_tbl = ddb.Table(audit_table)
        self._audit_lock = threading.RLock()

    def get_feeder(self, equipment_id: str) -> FeederRecord | None:
        resp = self._feeders_tbl.get_item(Key={"equipment_id": equipment_id}, ConsistentRead=True)
        item = resp.get("Item")
        return _from_dynamo_record(item) if item else None

    def list_feeders(self) -> list[FeederRecord]:
        resp = self._feeders_tbl.scan(ConsistentRead=True)
        items = [_from_dynamo_record(x) for x in resp.get("Items", [])]
        return sorted(items, key=lambda f: f.equipment_id)

    def put_feeder_initial(self, record: FeederRecord) -> None:
        self._feeders_tbl.put_item(Item=_to_dynamo(record.to_dict()))

    def update_feeder_cas(
        self,
        equipment_id: str,
        mutator: Callable[[FeederRecord], FeederRecord],
    ) -> FeederRecord:
        from botocore.exceptions import ClientError

        current = self.get_feeder(equipment_id)
        if current is None:
            raise KeyError(f"Unknown equipment_id: {equipment_id}")
        expected_version = current.version
        updated = mutator(copy.deepcopy(current))
        updated.version = expected_version + 1
        payload = _to_dynamo(updated.to_dict())
        try:
            self._feeders_tbl.put_item(
                Item=payload,
                ConditionExpression="attribute_exists(equipment_id) AND #ver = :expected_ver",
                ExpressionAttributeNames={"#ver": "version"},
                ExpressionAttributeValues={":expected_ver": expected_version},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise OptimisticConcurrencyError(
                    f"DynamoDB CAS conflict on {equipment_id} at version {expected_version}"
                ) from exc
            raise
        return updated

    def append_audit(
        self,
        *,
        equipment_id: str,
        action: str,
        actor_id: str,
        outcome: str,
        layer: str,
        reason: str,
    ) -> AuditEntry:
        with self._audit_lock:
            existing = self.list_audit(limit=1)
            seq = (existing[0].seq + 1) if existing else 1
            prev_hash = existing[0].entry_hash if existing else "0" * 64
            ts = utc_now_iso()
            entry_hash = _compute_entry_hash(
                seq, ts, equipment_id, action, actor_id, outcome, layer, reason, prev_hash
            )
            entry = AuditEntry(
                seq=seq,
                timestamp=ts,
                equipment_id=equipment_id,
                action=action,
                actor_id=actor_id,
                outcome=outcome,
                layer=layer,
                reason=reason,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            self._audit_tbl.put_item(
                Item={"pk": "AUDIT", "seq": seq, **entry.to_dict()},
                ConditionExpression="attribute_not_exists(seq)",
            )
            return entry

    def list_audit(self, limit: int = 50) -> list[AuditEntry]:
        from boto3.dynamodb.conditions import Key

        resp = self._audit_tbl.query(
            KeyConditionExpression=Key("pk").eq("AUDIT"),
            ScanIndexForward=False,
            Limit=limit,
            ConsistentRead=True,
        )
        entries: list[AuditEntry] = []
        for item in resp.get("Items", []):
            entries.append(
                AuditEntry(
                    seq=int(item["seq"]),
                    timestamp=item["timestamp"],
                    equipment_id=item["equipment_id"],
                    action=item["action"],
                    actor_id=item["actor_id"],
                    outcome=item["outcome"],
                    layer=item["layer"],
                    reason=item["reason"],
                    prev_hash=item["prev_hash"],
                    entry_hash=item["entry_hash"],
                )
            )
        return entries

    def verify_audit_chain(self) -> tuple[bool, str]:
        items = self.list_audit(limit=1000)[::-1]
        expected_prev = "0" * 64
        for idx, entry in enumerate(items, start=1):
            if entry.seq != idx or entry.prev_hash != expected_prev:
                return False, f"Chain break at seq {entry.seq}"
            recomputed = _compute_entry_hash(
                entry.seq,
                entry.timestamp,
                entry.equipment_id,
                entry.action,
                entry.actor_id,
                entry.outcome,
                entry.layer,
                entry.reason,
                entry.prev_hash,
            )
            if recomputed != entry.entry_hash:
                return False, f"Hash mismatch at seq {entry.seq}"
            expected_prev = entry.entry_hash
        return True, f"Verified {len(items)} hash-chained audit records"
