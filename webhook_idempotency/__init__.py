"""Delivery idempotency state machine for retried, re-signed webhooks.

Public API::

    from webhook_idempotency import (
        DeliveryStateMachine, KeyRing, signed_delivery, digest_payload,
        Delivery, Ack, DeliveryTimeout, KeyRotationEvent,
        IdempotentSideEffectExecutor, EffectSpec, event_from_dict,
    )

This package is standard-library only and targets Python 3.8.2+.  It never
sends a real webhook: all processing is in-process.
"""
from __future__ import annotations

from .executor import (
    EffectApplyOutcome,
    EffectCall,
    IdempotentSideEffectExecutor,
    default_plan,
)
from .machine import FixedClock, MachineReport, DeliveryStateMachine
from .models import (
    Ack,
    DecisionAction,
    DedupKey,
    Delivery,
    DeliveryTimeout,
    DuplicateKind,
    DuplicateSideEffectRecord,
    EffectSpec,
    EffectStatus,
    InvalidSignatureKind,
    InvalidSignatureRecord,
    KeyRotationEvent,
    OperationStatus,
    ProcessResult,
    RecoveryAction,
    RecoveryCode,
    event_from_dict,
)
from .security import (
    KeyRing,
    SigningKey,
    canonical_string,
    digest_payload,
    sign_canonical,
    sign_delivery,
    signed_delivery,
    verify_signature,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    # machine
    "DeliveryStateMachine",
    "MachineReport",
    "FixedClock",
    # events / models
    "Delivery",
    "Ack",
    "DeliveryTimeout",
    "KeyRotationEvent",
    "DedupKey",
    "ProcessResult",
    "DecisionAction",
    "OperationStatus",
    "EffectStatus",
    "EffectSpec",
    "InvalidSignatureKind",
    "InvalidSignatureRecord",
    "DuplicateKind",
    "DuplicateSideEffectRecord",
    "RecoveryCode",
    "RecoveryAction",
    "event_from_dict",
    # security
    "KeyRing",
    "SigningKey",
    "canonical_string",
    "sign_canonical",
    "sign_delivery",
    "signed_delivery",
    "verify_signature",
    "digest_payload",
    # executor
    "IdempotentSideEffectExecutor",
    "EffectApplyOutcome",
    "EffectCall",
    "default_plan",
]
