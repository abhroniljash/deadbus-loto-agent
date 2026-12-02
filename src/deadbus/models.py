from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class FeederState(str, Enum):
    ENERGIZED = "ENERGIZED"
    ISOLATED = "ISOLATED"
    LOCKED_OUT = "LOCKED_OUT"
    ZERO_ENERGY_VERIFIED = "ZERO_ENERGY_VERIFIED"
    WORK_CLEARED = "WORK_CLEARED"


class BreakerPosition(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    RACKED_OUT = "RACKED_OUT"


class OperatorRole(str, Enum):
    TECHNICIAN = "TECHNICIAN"
    LEAD_ELECTRICIAN = "LEAD_ELECTRICIAN"
    SENIOR_EE = "SENIOR_EE"
    SAFETY_OFFICER = "SAFETY_OFFICER"
    PLANT_MANAGER = "PLANT_MANAGER"


@dataclass(frozen=True)
class OperatorIdentity:
    operator_id: str
    badge_serial: str
    role: OperatorRole
    display_name: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "operator_id": self.operator_id,
            "badge_serial": self.badge_serial,
            "role": self.role.value,
            "display_name": self.display_name,
        }


@dataclass
class PersonalLock:
    lock_id: str
    operator_id: str
    badge_serial: str
    lock_serial: str
    applied_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FeederRecord:
    equipment_id: str
    substation: str
    description: str
    nominal_kv: float
    breaker_position: BreakerPosition
    telemetry_volts: float
    state: FeederState
    active_permit_id: str | None = None
    active_locks: dict[str, PersonalLock] = field(default_factory=dict)
    zero_energy_verified_at: str | None = None
    zero_energy_meter_id: str | None = None
    grounding_installed: bool = False
    work_order_id: str | None = None
    work_order_notes: str = ""
    lock_epoch: int = 1
    version: int = 1

    @property
    def active_lock_count(self) -> int:
        return len(self.active_locks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "equipment_id": self.equipment_id,
            "substation": self.substation,
            "description": self.description,
            "nominal_kv": self.nominal_kv,
            "breaker_position": self.breaker_position.value,
            "telemetry_volts": self.telemetry_volts,
            "state": self.state.value,
            "active_permit_id": self.active_permit_id,
            "active_lock_count": self.active_lock_count,
            "active_locks": {k: v.to_dict() for k, v in self.active_locks.items()},
            "zero_energy_verified_at": self.zero_energy_verified_at,
            "zero_energy_meter_id": self.zero_energy_meter_id,
            "grounding_installed": self.grounding_installed,
            "work_order_id": self.work_order_id,
            "work_order_notes": self.work_order_notes,
            "lock_epoch": self.lock_epoch,
            "version": self.version,
        }


@dataclass
class AuditEntry:
    seq: int
    timestamp: str
    equipment_id: str
    action: str
    actor_id: str
    outcome: str
    layer: str
    reason: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LayerTrace:
    layer: str
    decision: str
    detail: str
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DecisionResult:
    allowed: bool
    action: str
    message: str
    blocked_by: str | None = None
    code: str = "OK"
    data: dict[str, Any] = field(default_factory=dict)
    traces: list[LayerTrace] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "message": self.message,
            "blocked_by": self.blocked_by,
            "code": self.code,
            "data": self.data,
            "traces": [t.to_dict() for t in self.traces],
        }
