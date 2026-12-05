"""Domain models and enums for the delivery idempotency state machine.

The module is intentionally standard-library only and stays compatible with
Python 3.8.2.  It defines the four kinds of input events (delivery, ACK,
timeout, key rotation), the internal state records and the output records
used to report duplicate side effects, invalid signatures and recovery
actions.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union


class DecisionAction(str, Enum):
    """Decision returned for a delivery event."""

    EXECUTE = "EXECUTE"
    RESUME_EFFECTS = "RESUME_EFFECTS"
    REUSE_RESULT = "REUSE_RESULT"
    WAIT_IN_FLIGHT = "WAIT_IN_FLIGHT"
    REJECT_INVALID_SIGNATURE = "REJECT_INVALID_SIGNATURE"
    REJECT_TIMESTAMP = "REJECT_TIMESTAMP"
    REJECT_PAYLOAD_CONFLICT = "REJECT_PAYLOAD_CONFLICT"
    ACK_RECORDED = "ACK_RECORDED"
    TIMEOUT_RECORDED = "TIMEOUT_RECORDED"
    KEY_ROTATED = "KEY_ROTATED"


class OperationStatus(str, Enum):
    NEW = "NEW"
    IN_PROGRESS = "IN_PROGRESS"
    PARTIALLY_ACKED = "PARTIALLY_ACKED"
    COMPLETED = "COMPLETED"
    CONFLICT = "CONFLICT"


class AttemptState(str, Enum):
    RECEIVED = "RECEIVED"
    VERIFIED = "VERIFIED"
    PROCESSED = "PROCESSED"
    ACKED = "ACKED"
    TIMED_OUT = "TIMED_OUT"
    REJECTED = "REJECTED"


class EffectStatus(str, Enum):
    PLANNED = "PLANNED"
    DISPATCHED = "DISPATCHED"
    ACKED = "ACKED"
    IN_DOUBT = "IN_DOUBT"


class InvalidSignatureKind(str, Enum):
    UNKNOWN_KEY_ID = "UNKNOWN_KEY_ID"
    BAD_SIGNATURE = "BAD_SIGNATURE"
    TIMESTAMP_OUT_OF_WINDOW = "TIMESTAMP_OUT_OF_WINDOW"
    MALFORMED = "MALFORMED_SIGNATURE"


class DuplicateKind(str, Enum):
    DUPLICATE_DELIVERY_BLOCKED = "DUPLICATE_DELIVERY_BLOCKED"
    PAYLOAD_DIVERGENCE_BLOCKED = "PAYLOAD_DIVERGENCE_BLOCKED"
    CONCURRENT_ATTEMPT_BLOCKED = "CONCURRENT_ATTEMPT_BLOCKED"
    EFFECT_REPLAY_SUPPRESSED = "EFFECT_REPLAY_SUPPRESSED"
    SINK_DUPLICATE_DETECTED = "SINK_DUPLICATE_DETECTED"


class RecoveryCode(str, Enum):
    RESEND_WITH_FRESH_TIMESTAMP = "RESEND_WITH_FRESH_TIMESTAMP"
    USE_CURRENT_SIGNING_KEY = "USE_CURRENT_SIGNING_KEY"
    REGISTER_TRUSTED_KEY = "REGISTER_TRUSTED_KEY"
    RETURN_CACHED_RESULT = "RETURN_CACHED_RESULT"
    WAIT_FOR_ACK = "WAIT_FOR_ACK"
    RETRY_WITH_STABLE_IDENTITY = "RETRY_WITH_STABLE_IDENTITY"
    RESUME_IDEMPOTENT_EFFECTS = "RESUME_IDEMPOTENT_EFFECTS"
    RECONCILE_IN_DOUBT_EFFECTS = "RECONCILE_IN_DOUBT_EFFECTS"
    RECONCILE_PAYLOAD_CONFLICT = "RECONCILE_PAYLOAD_CONFLICT"
    IGNORE_LATE_TIMEOUT = "IGNORE_LATE_TIMEOUT"
    RECONCILE_UNKNOWN_ATTEMPT = "RECONCILE_UNKNOWN_ATTEMPT"
    ACK_UNKNOWN_EFFECT = "ACK_UNKNOWN_EFFECT"
    ACK_UNKNOWN_OPERATION = "ACK_UNKNOWN_OPERATION"
    EXECUTION_ERROR_RETRY = "EXECUTION_ERROR_RETRY"


@dataclass(frozen=True)
class DedupKey:
    """Stable identity of a business operation.

    Signature and timestamp are deliberately excluded: a retry may
    regenerate the envelope timestamp and therefore the signature while the
    logical event and idempotency key stay the same.
    """

    event_id: str
    idempotency_key: str

    def __str__(self) -> str:
        return "{}|{}".format(self.event_id, self.idempotency_key)


@dataclass(frozen=True)
class Delivery:
    """One webhook delivery attempt (input event)."""

    event_id: str
    idempotency_key: str
    signature: str
    attempt: int
    timestamp: int
    payload_digest: str
    key_id: str = "primary"
    delivery_id: Optional[str] = None

    def dedup_key(self) -> DedupKey:
        return DedupKey(self.event_id, self.idempotency_key)

    def attempt_identity(self) -> str:
        if self.delivery_id:
            return self.delivery_id
        return "{}:{}:{}".format(self.event_id, self.idempotency_key, self.attempt)


@dataclass(frozen=True)
class Ack:
    """Acknowledgement event.

    A ``full`` ACK (or an ACK with no ``acked_effects``) confirms every
    planned side effect.  A non-empty ``acked_effects`` list is a partial
    ACK for exactly those stable effect ids.
    """

    event_id: str
    idempotency_key: str
    acked_effects: Tuple[str, ...] = ()
    full: bool = False
    attempt: Optional[int] = None
    acked_at: Optional[int] = None
    result: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class DeliveryTimeout:
    """Timeout event for one delivery attempt."""

    event_id: str
    idempotency_key: str
    attempt: int
    timeout_at: Optional[int] = None
    reason: str = "ACK_TIMEOUT"


@dataclass(frozen=True)
class KeyRotationEvent:
    """Runtime signing-key rotation event processed by the state machine."""

    new_key_id: str
    secret: Union[str, bytes]
    retire_key_id: Optional[str] = None
    rotated_at: Optional[int] = None


Event = Union[Delivery, Ack, DeliveryTimeout, KeyRotationEvent]


@dataclass(frozen=True)
class InvalidSignatureRecord:
    seq: int
    at: int
    event_id: str
    idempotency_key: str
    attempt: Optional[int]
    key_id: str
    timestamp: Optional[int]
    kind: str
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DuplicateSideEffectRecord:
    """A detected or prevented duplicate side effect."""

    seq: int
    at: int
    event_id: str
    idempotency_key: str
    attempt: Optional[int]
    kind: str
    effect_id: Optional[str]
    prevented: bool
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RecoveryAction:
    seq: int
    at: int
    target: str
    code: str
    message: str
    event_id: str = ""
    idempotency_key: str = ""
    attempt: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProcessResult:
    """Outcome of processing one input event."""

    seq: int
    event_type: str
    at: int
    action: Optional[str] = None
    accepted: bool = False
    reason_code: str = ""
    event_id: str = ""
    idempotency_key: str = ""
    attempt: Optional[int] = None
    operation_status: Optional[str] = None
    executable: bool = False
    reuse: bool = False
    new_effects: List[str] = field(default_factory=list)
    replayed_effects: List[str] = field(default_factory=list)
    acked_effects: List[str] = field(default_factory=list)
    skipped_acked_effects: List[str] = field(default_factory=list)
    result: Optional[Dict[str, Any]] = None
    duplicates: List[DuplicateSideEffectRecord] = field(default_factory=list)
    invalid_signatures: List[InvalidSignatureRecord] = field(default_factory=list)
    recovery_actions: List[RecoveryAction] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EffectSpec:
    """Stable description of one business side effect."""

    effect_id: str
    name: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EffectRecord:
    effect_id: str
    name: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    status: str = EffectStatus.PLANNED.value
    attempt: Optional[int] = None
    apply_count: int = 0
    output: Any = None
    acked_at: Optional[int] = None


@dataclass
class AttemptRecord:
    attempt: int
    delivery_id: str
    key_id: str
    timestamp: int
    payload_digest: str
    state: str = AttemptState.RECEIVED.value
    redelivery_count: int = 0
    acked_effects: List[str] = field(default_factory=list)
    timed_out_at: Optional[int] = None
    received_seq: int = 0


@dataclass
class OperationRecord:
    dedup_key: DedupKey
    payload_digest: str
    status: str = OperationStatus.NEW.value
    created_seq: int = 0
    first_attempt: int = 0
    last_attempt: int = 0
    completed_at: Optional[int] = None
    ack_result: Optional[Dict[str, Any]] = None
    effect_order: List[str] = field(default_factory=list)
    effects: Dict[str, EffectRecord] = field(default_factory=dict)
    attempts: Dict[int, AttemptRecord] = field(default_factory=dict)


def _optional_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    return int(value)


def event_from_dict(data: Mapping[str, Any]) -> Event:
    """Build an event from a plain mapping (for JSON/queue integration).

    The mapping must contain ``"type"`` set to one of ``delivery``, ``ack``,
    ``timeout`` or ``key_rotation``.
    """
    if not isinstance(data, Mapping):
        raise ValueError("event must be a mapping, got %r" % type(data).__name__)
    event_type = data.get("type") or data.get("event_type")
    if event_type == "delivery":
        return Delivery(
            event_id=str(data["event_id"]),
            idempotency_key=str(data["idempotency_key"]),
            signature=str(data["signature"]),
            attempt=int(data["attempt"]),
            timestamp=int(data["timestamp"]),
            payload_digest=str(data["payload_digest"]),
            key_id=str(data.get("key_id", "primary")),
            delivery_id=data.get("delivery_id"),
        )
    if event_type == "ack":
        effects = data.get("acked_effects") or ()
        return Ack(
            event_id=str(data["event_id"]),
            idempotency_key=str(data["idempotency_key"]),
            acked_effects=tuple(str(item) for item in effects),
            full=bool(data.get("full", False)),
            attempt=_optional_int(data.get("attempt")),
            acked_at=_optional_int(data.get("acked_at")),
            result=dict(data["result"]) if data.get("result") is not None else None,
        )
    if event_type == "timeout":
        return DeliveryTimeout(
            event_id=str(data["event_id"]),
            idempotency_key=str(data["idempotency_key"]),
            attempt=int(data["attempt"]),
            timeout_at=_optional_int(data.get("timeout_at")),
            reason=str(data.get("reason", "ACK_TIMEOUT")),
        )
    if event_type == "key_rotation":
        return KeyRotationEvent(
            new_key_id=str(data["new_key_id"]),
            secret=data["secret"],
            retire_key_id=data.get("retire_key_id"),
            rotated_at=_optional_int(data.get("rotated_at")),
        )
    raise ValueError("unknown event type: %r" % (event_type,))
