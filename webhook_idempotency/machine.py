"""Delivery state machine for idempotent webhook consumption.

The machine consumes an ordered stream of :class:`Delivery`, :class:`Ack`,
:class:`DeliveryTimeout` and :class:`KeyRotationEvent` values and produces a
:class:`ProcessResult` per event plus an aggregated :class:`MachineReport`.

Dedup identity is ``(event_id, idempotency_key)`` with ``payload_digest``
conflict detection.  The signature/timestamp are authentication inputs and
are never part of the dedup key, which is exactly what makes retries with a
regenerated timestamp and re-signed signature safe.

The machine is deterministic: inject a clock and use explicit ``now`` values
in tests.  It performs no network I/O.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from .executor import (
    EffectApplyOutcome,
    IdempotentSideEffectExecutor,
    PlanProvider,
    default_plan,
)
from .models import (
    Ack,
    DecisionAction,
    Delivery,
    DeliveryTimeout,
    DuplicateKind,
    DuplicateSideEffectRecord,
    EffectRecord,
    EffectSpec,
    EffectStatus,
    Event,
    InvalidSignatureKind,
    InvalidSignatureRecord,
    KeyRotationEvent,
    OperationRecord,
    OperationStatus,
    AttemptRecord,
    AttemptState,
    ProcessResult,
    RecoveryAction,
    RecoveryCode,
    DedupKey,
)
from .security import KeyRing, canonical_string_for_delivery, verify_signature


class FixedClock:
    """Deterministic clock for tests and demos."""

    def __init__(self, value: int = 0) -> None:
        self.value = int(value)

    def __call__(self) -> int:
        return self.value

    def advance(self, seconds: int) -> int:
        self.value += int(seconds)
        return self.value


@dataclass
class MachineReport:
    results: List[ProcessResult]
    duplicate_side_effects: List[DuplicateSideEffectRecord]
    invalid_signatures: List[InvalidSignatureRecord]
    recovery_actions: List[RecoveryAction]
    summary: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": dict(self.summary),
            "results": [result.to_dict() for result in self.results],
            "duplicate_side_effects": [item.to_dict() for item in self.duplicate_side_effects],
            "invalid_signatures": [item.to_dict() for item in self.invalid_signatures],
            "recovery_actions": [item.to_dict() for item in self.recovery_actions],
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


class DeliveryStateMachine:
    """Stateful idempotency gate and effect-ledger driver."""

    def __init__(
        self,
        keyring: Optional[KeyRing] = None,
        executor: Optional[IdempotentSideEffectExecutor] = None,
        plan_provider: Optional[PlanProvider] = None,
        clock: Optional[Callable[[], int]] = None,
        clock_skew_seconds: int = 300,
    ) -> None:
        self.keyring = keyring or KeyRing()
        self.executor = executor or IdempotentSideEffectExecutor()
        self.plan_provider: PlanProvider = plan_provider or default_plan
        self._clock = clock or time.time
        self.clock_skew_seconds = int(clock_skew_seconds)

        self.operations: Dict[DedupKey, OperationRecord] = {}
        self.results: List[ProcessResult] = []
        self.duplicate_side_effects: List[DuplicateSideEffectRecord] = []
        self.invalid_signatures: List[InvalidSignatureRecord] = []
        self.recovery_actions: List[RecoveryAction] = []
        self._seq = 0

    # ------------------------------------------------------------------ API

    def now(self) -> int:
        return int(self._clock())

    def process(self, event: Event, now: Optional[int] = None) -> ProcessResult:
        self._seq += 1
        seq = self._seq
        at = int(now) if now is not None else self.now()

        if isinstance(event, Delivery):
            result = self._handle_delivery(event, at, seq)
        elif isinstance(event, Ack):
            result = self._handle_ack(event, at, seq)
        elif isinstance(event, DeliveryTimeout):
            result = self._handle_timeout(event, at, seq)
        elif isinstance(event, KeyRotationEvent):
            result = self._handle_rotation(event, at, seq)
        else:
            raise TypeError("unsupported event type: %r" % type(event).__name__)

        self.results.append(result)
        return result

    def run(self, events: Sequence[Event]) -> MachineReport:
        for event in events:
            self.process(event)
        return self.report()

    def report(self) -> MachineReport:
        summary = {
            "events_processed": len(self.results),
            "duplicate_side_effects": len(self.duplicate_side_effects),
            "duplicate_side_effects_prevented": sum(
                1 for item in self.duplicate_side_effects if item.prevented
            ),
            "invalid_signatures": len(self.invalid_signatures),
            "recovery_actions": len(self.recovery_actions),
        }  # type: Dict[str, int]
        for result in self.results:
            key = result.action or result.event_type
            summary["action:%s" % key] = summary.get("action:%s" % key, 0) + 1
        return MachineReport(
            results=list(self.results),
            duplicate_side_effects=list(self.duplicate_side_effects),
            invalid_signatures=list(self.invalid_signatures),
            recovery_actions=list(self.recovery_actions),
            summary=summary,
        )

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        snapshot = {}
        for dedup_key, op in self.operations.items():
            snapshot[str(dedup_key)] = {
                "status": op.status,
                "payload_digest": op.payload_digest,
                "attempts": sorted(op.attempts.keys()),
                "effects": {
                    effect_id: record.status
                    for effect_id, record in op.effects.items()
                },
            }
        return snapshot

    # ------------------------------------------------------------- recorders

    def _add_invalid(
        self, result: ProcessResult, record: InvalidSignatureRecord
    ) -> None:
        result.invalid_signatures.append(record)
        self.invalid_signatures.append(record)

    def _add_duplicate(
        self, result: ProcessResult, record: DuplicateSideEffectRecord
    ) -> None:
        result.duplicates.append(record)
        self.duplicate_side_effects.append(record)

    def _add_recovery(
        self,
        result: ProcessResult,
        *,
        at: int,
        seq: int,
        target: str,
        code: RecoveryCode,
        message: str,
        event_id: str = "",
        idempotency_key: str = "",
        attempt: Optional[int] = None,
    ) -> RecoveryAction:
        action = RecoveryAction(
            seq=seq,
            at=at,
            target=target,
            code=code.value,
            message=message,
            event_id=event_id,
            idempotency_key=idempotency_key,
            attempt=attempt,
        )
        result.recovery_actions.append(action)
        self.recovery_actions.append(action)
        return action

    # -------------------------------------------------------------- delivery

    def _handle_delivery(
        self, delivery: Delivery, at: int, seq: int
    ) -> ProcessResult:
        result = ProcessResult(
            seq=seq,
            event_type="delivery",
            at=at,
            event_id=delivery.event_id,
            idempotency_key=delivery.idempotency_key,
            attempt=delivery.attempt,
        )

        # 1) Authentication gate: trusted key id + HMAC signature.
        key = self.keyring.get(delivery.key_id)
        if key is None:
            self._add_invalid(
                result,
                InvalidSignatureRecord(
                    seq=seq,
                    at=at,
                    event_id=delivery.event_id,
                    idempotency_key=delivery.idempotency_key,
                    attempt=delivery.attempt,
                    key_id=delivery.key_id,
                    timestamp=delivery.timestamp,
                    kind=InvalidSignatureKind.UNKNOWN_KEY_ID.value,
                    detail=(
                        "No trusted signing key with key_id=%r; trusted key ids=%s"
                        % (delivery.key_id, self.keyring.key_ids())
                    ),
                ),
            )
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="operator",
                code=RecoveryCode.REGISTER_TRUSTED_KEY,
                message=(
                    "Register key_id %s in the trusted keyring, or ask the sender "
                    "to sign with a currently trusted key." % delivery.key_id
                ),
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
            )
            result.action = DecisionAction.REJECT_INVALID_SIGNATURE.value
            result.reason_code = InvalidSignatureKind.UNKNOWN_KEY_ID.value
            result.accepted = False
            result.message = "Delivery rejected: unknown signing key id"
            return result

        canonical = canonical_string_for_delivery(delivery)
        if not verify_signature(key.secret, canonical, delivery.signature):
            self._add_invalid(
                result,
                InvalidSignatureRecord(
                    seq=seq,
                    at=at,
                    event_id=delivery.event_id,
                    idempotency_key=delivery.idempotency_key,
                    attempt=delivery.attempt,
                    key_id=delivery.key_id,
                    timestamp=delivery.timestamp,
                    kind=InvalidSignatureKind.BAD_SIGNATURE.value,
                    detail="HMAC-SHA256 verification failed over canonical wsv1 string",
                ),
            )
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="sender",
                code=RecoveryCode.USE_CURRENT_SIGNING_KEY,
                message=(
                    "Re-sign the delivery with the active trusted key over "
                    "key_id|timestamp|event_id|idempotency_key|payload_digest."
                ),
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
            )
            result.action = DecisionAction.REJECT_INVALID_SIGNATURE.value
            result.reason_code = InvalidSignatureKind.BAD_SIGNATURE.value
            result.accepted = False
            result.message = "Delivery rejected: signature mismatch"
            return result

        # 2) Clock window against receiver time.
        skew = abs(at - int(delivery.timestamp))
        if skew > self.clock_skew_seconds:
            self._add_invalid(
                result,
                InvalidSignatureRecord(
                    seq=seq,
                    at=at,
                    event_id=delivery.event_id,
                    idempotency_key=delivery.idempotency_key,
                    attempt=delivery.attempt,
                    key_id=delivery.key_id,
                    timestamp=delivery.timestamp,
                    kind=InvalidSignatureKind.TIMESTAMP_OUT_OF_WINDOW.value,
                    detail=(
                        "Clock skew %ss exceeds allowed %ss (receiver now=%s, "
                        "delivery timestamp=%s)"
                        % (skew, self.clock_skew_seconds, at, delivery.timestamp)
                    ),
                ),
            )
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="sender",
                code=RecoveryCode.RESEND_WITH_FRESH_TIMESTAMP,
                message=(
                    "Regenerate the envelope timestamp and signature and resend; "
                    "keep event_id, idempotency_key and payload_digest stable."
                ),
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
            )
            result.action = DecisionAction.REJECT_TIMESTAMP.value
            result.reason_code = InvalidSignatureKind.TIMESTAMP_OUT_OF_WINDOW.value
            result.accepted = False
            result.message = "Delivery rejected: timestamp outside clock window"
            return result

        # 3) Stable identity and payload-conflict detection.
        dedup_key = delivery.dedup_key()
        op = self.operations.get(dedup_key)

        if op is not None and op.payload_digest != delivery.payload_digest:
            self._add_duplicate(
                result,
                DuplicateSideEffectRecord(
                    seq=seq,
                    at=at,
                    event_id=delivery.event_id,
                    idempotency_key=delivery.idempotency_key,
                    attempt=delivery.attempt,
                    kind=DuplicateKind.PAYLOAD_DIVERGENCE_BLOCKED.value,
                    effect_id=None,
                    prevented=True,
                    detail=(
                        "Same event_id+idempotency_key has a different payload_digest "
                        "(stored=%s incoming=%s)"
                        % (op.payload_digest, delivery.payload_digest)
                    ),
                ),
            )
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="operator",
                code=RecoveryCode.RECONCILE_PAYLOAD_CONFLICT,
                message=(
                    "Do not execute; reconcile the divergent payloads and resolve "
                    "the idempotency key before replaying."
                ),
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
            )
            op.status = OperationStatus.CONFLICT.value
            result.action = DecisionAction.REJECT_PAYLOAD_CONFLICT.value
            result.reason_code = "PAYLOAD_DIGEST_MISMATCH"
            result.accepted = False
            result.operation_status = op.status
            result.message = "Delivery rejected: payload digest conflicts with stored operation"
            return result

        # 4) First delivery for this identity: create the operation + plan.
        if op is None:
            op = OperationRecord(
                dedup_key=dedup_key,
                payload_digest=delivery.payload_digest,
                status=OperationStatus.IN_PROGRESS.value,
                created_seq=seq,
                first_attempt=delivery.attempt,
                last_attempt=delivery.attempt,
            )
            self.operations[dedup_key] = op
            attempt_record = AttemptRecord(
                attempt=delivery.attempt,
                delivery_id=delivery.attempt_identity(),
                key_id=delivery.key_id,
                timestamp=delivery.timestamp,
                payload_digest=delivery.payload_digest,
                state=AttemptState.VERIFIED.value,
                received_seq=seq,
            )
            op.attempts[delivery.attempt] = attempt_record
            for spec in self.plan_provider(delivery):
                if spec.effect_id not in op.effects:
                    op.effects[spec.effect_id] = EffectRecord(
                        effect_id=spec.effect_id,
                        name=spec.name,
                        metadata=dict(spec.metadata),
                    )
                    op.effect_order.append(spec.effect_id)
            return self._run_effects(
                op, delivery, attempt_record, result, at, seq, first_run=True
            )

        # 5) Existing operation: track the attempt.
        prior_attempt = op.attempts.get(delivery.attempt)
        if prior_attempt is None:
            attempt_record = AttemptRecord(
                attempt=delivery.attempt,
                delivery_id=delivery.attempt_identity(),
                key_id=delivery.key_id,
                timestamp=delivery.timestamp,
                payload_digest=delivery.payload_digest,
                state=AttemptState.VERIFIED.value,
                received_seq=seq,
            )
            op.attempts[delivery.attempt] = attempt_record
            op.last_attempt = max(op.last_attempt, delivery.attempt)
        else:
            attempt_record = prior_attempt
            attempt_record.redelivery_count += 1

        if op.status == OperationStatus.CONFLICT.value:
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="operator",
                code=RecoveryCode.RECONCILE_PAYLOAD_CONFLICT,
                message="Operation is in payload-conflict state; manual reconciliation required.",
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
            )
            result.action = DecisionAction.REJECT_PAYLOAD_CONFLICT.value
            result.reason_code = "OPERATION_IN_CONFLICT"
            result.accepted = False
            result.operation_status = op.status
            result.message = "Delivery rejected: operation awaiting payload reconciliation"
            return result

        if op.status == OperationStatus.COMPLETED.value:
            self._add_duplicate(
                result,
                DuplicateSideEffectRecord(
                    seq=seq,
                    at=at,
                    event_id=delivery.event_id,
                    idempotency_key=delivery.idempotency_key,
                    attempt=delivery.attempt,
                    kind=DuplicateKind.DUPLICATE_DELIVERY_BLOCKED.value,
                    effect_id=None,
                    prevented=True,
                    detail=(
                        "Operation already COMPLETED; attempt %s is a retry with a "
                        "fresh timestamp/signature and is deduplicated by stable identity"
                        % delivery.attempt
                    ),
                ),
            )
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="receiver",
                code=RecoveryCode.RETURN_CACHED_RESULT,
                message="Return the cached result for %s without invoking any side effect."
                % dedup_key,
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
            )
            attempt_record.state = AttemptState.PROCESSED.value
            result.action = DecisionAction.REUSE_RESULT.value
            result.reason_code = "OPERATION_COMPLETED"
            result.accepted = True
            result.reuse = True
            result.operation_status = op.status
            result.result = self._build_result(op)
            result.message = "Duplicate delivery of a completed operation; cached result reused"
            return result

        if prior_attempt is not None and prior_attempt.state in (
            AttemptState.PROCESSED.value,
            AttemptState.ACKED.value,
        ):
            self._add_duplicate(
                result,
                DuplicateSideEffectRecord(
                    seq=seq,
                    at=at,
                    event_id=delivery.event_id,
                    idempotency_key=delivery.idempotency_key,
                    attempt=delivery.attempt,
                    kind=DuplicateKind.DUPLICATE_DELIVERY_BLOCKED.value,
                    effect_id=None,
                    prevented=True,
                    detail=(
                        "Attempt %s was already handled (redelivery_count=%s)"
                        % (delivery.attempt, attempt_record.redelivery_count)
                    ),
                ),
            )
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="receiver",
                code=RecoveryCode.RETURN_CACHED_RESULT,
                message="Same attempt number %s redelivered; reuse the current ledger result."
                % delivery.attempt,
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
            )
            result.action = DecisionAction.REUSE_RESULT.value
            result.reason_code = "SAME_ATTEMPT_ALREADY_PROCESSED"
            result.accepted = True
            result.reuse = True
            result.operation_status = op.status
            result.result = self._build_result(op)
            result.message = "Redelivery of processed attempt %s; current result reused" % delivery.attempt
            return result

        # A brand-new attempt overlapping an already-executed attempt that has
        # not been settled by ACK/timeout is deferred to avoid parallel
        # execution.  Attempts that were only verified and deferred (state
        # VERIFIED) did not run side effects and do not block later resumes.
        if prior_attempt is None:
            active_attempt_no = None  # type: Optional[int]
            for attempt_no, attempt_record in op.attempts.items():
                if attempt_record.state in (
                    AttemptState.PROCESSED.value,
                    AttemptState.ACKED.value,
                ):
                    if active_attempt_no is None or attempt_no > active_attempt_no:
                        active_attempt_no = attempt_no
            if active_attempt_no is not None:
                active_attempt = op.attempts[active_attempt_no]
                self._add_duplicate(
                    result,
                    DuplicateSideEffectRecord(
                        seq=seq,
                        at=at,
                        event_id=delivery.event_id,
                        idempotency_key=delivery.idempotency_key,
                        attempt=delivery.attempt,
                        kind=DuplicateKind.CONCURRENT_ATTEMPT_BLOCKED.value,
                        effect_id=None,
                        prevented=True,
                        detail=(
                            "Attempt %s arrived while attempt %s is outstanding "
                            "(state=%s)"
                            % (
                                delivery.attempt,
                                active_attempt_no,
                                active_attempt.state,
                            )
                        ),
                    ),
                )
                self._add_recovery(
                    result,
                    at=at,
                    seq=seq,
                    target="sender",
                    code=RecoveryCode.WAIT_FOR_ACK,
                    message=(
                        "Wait for ACK/timeout of attempt %s before sending another "
                        "attempt; the receiver serializes execution per identity."
                            % active_attempt_no
                    ),
                    event_id=delivery.event_id,
                    idempotency_key=delivery.idempotency_key,
                    attempt=delivery.attempt,
                )
                result.action = DecisionAction.WAIT_IN_FLIGHT.value
                result.reason_code = "PREVIOUS_ATTEMPT_OUTSTANDING"
                result.accepted = True
                result.executable = False
                result.operation_status = op.status
                result.message = "Concurrent attempt deferred; no side effect invoked"
                return result

        return self._run_effects(
            op, delivery, attempt_record, result, at, seq, first_run=False
        )

    # ------------------------------------------------------------- execution

    def _run_effects(
        self,
        op: OperationRecord,
        delivery: Delivery,
        attempt_record: AttemptRecord,
        result: ProcessResult,
        at: int,
        seq: int,
        first_run: bool,
    ) -> ProcessResult:
        result.accepted = True
        if first_run:
            result.action = DecisionAction.EXECUTE.value
            result.reason_code = "FIRST_VALID_DELIVERY"
            result.executable = True
            result.message = (
                "First valid delivery for %s; planning %d effect(s)"
                % (op.dedup_key, len(op.effect_order))
            )
        else:
            result.action = DecisionAction.RESUME_EFFECTS.value
            result.reason_code = "RETRY_RESUME_LEDGER"
            result.executable = True
            result.message = (
                "Retry delivery for %s; resuming the effect ledger" % op.dedup_key
            )

        for effect_id in op.effect_order:
            effect_record = op.effects[effect_id]
            if effect_record.status == EffectStatus.ACKED.value:
                result.skipped_acked_effects.append(effect_id)
                continue

            outcome = self._apply_effect(delivery, effect_record, result, seq)
            if outcome is None:
                continue

            effect_record.attempt = delivery.attempt
            effect_record.apply_count += 1
            if outcome.applied:
                effect_record.status = EffectStatus.DISPATCHED.value
                effect_record.output = outcome.output
                result.new_effects.append(effect_id)
            elif outcome.replayed:
                effect_record.status = EffectStatus.DISPATCHED.value
                if effect_record.output is None:
                    effect_record.output = outcome.output
                result.replayed_effects.append(effect_id)
                self._add_duplicate(
                    result,
                    DuplicateSideEffectRecord(
                        seq=seq,
                        at=at,
                        event_id=delivery.event_id,
                        idempotency_key=delivery.idempotency_key,
                        attempt=delivery.attempt,
                        kind=DuplicateKind.EFFECT_REPLAY_SUPPRESSED.value,
                        effect_id=effect_id,
                        prevented=True,
                        detail=(
                            "Effect %s was already applied; the idempotent executor "
                            "suppressed the duplicate side effect" % effect_id
                        ),
                    ),
                )
            else:
                self._add_duplicate(
                    result,
                    DuplicateSideEffectRecord(
                        seq=seq,
                        at=at,
                        event_id=delivery.event_id,
                        idempotency_key=delivery.idempotency_key,
                        attempt=delivery.attempt,
                        kind=DuplicateKind.SINK_DUPLICATE_DETECTED.value,
                        effect_id=effect_id,
                        prevented=False,
                        detail="Executor returned neither applied nor replayed for %s"
                        % effect_id,
                    ),
                )

        attempt_record.state = AttemptState.PROCESSED.value
        op.status = self._derive_status(op)
        result.operation_status = op.status
        result.result = self._build_result(op)
        return result

    def _apply_effect(
        self,
        delivery: Delivery,
        effect_record: EffectRecord,
        result: ProcessResult,
        seq: int,
    ) -> Optional[EffectApplyOutcome]:
        spec = EffectSpec(
            effect_id=effect_record.effect_id,
            name=effect_record.name,
            metadata=dict(effect_record.metadata),
        )
        try:
            return self.executor.apply(spec, delivery)
        except Exception as exc:  # keep the stream alive; effect stays pending
            self._add_recovery(
                result,
                at=result.at,
                seq=seq,
                target="receiver",
                code=RecoveryCode.EXECUTION_ERROR_RETRY,
                message=(
                    "Side effect %s raised %s: %s; it remains pending and the next "
                    "delivery resumes it."
                    % (effect_record.effect_id, type(exc).__name__, exc)
                ),
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
            )
            return None

    # -------------------------------------------------------------------- ACK

    def _handle_ack(self, ack: Ack, at: int, seq: int) -> ProcessResult:
        result = ProcessResult(
            seq=seq,
            event_type="ack",
            at=at,
            action=DecisionAction.ACK_RECORDED.value,
            event_id=ack.event_id,
            idempotency_key=ack.idempotency_key,
            attempt=ack.attempt,
        )
        dedup_key = DedupKey(ack.event_id, ack.idempotency_key)
        op = self.operations.get(dedup_key)
        if op is None:
            result.accepted = False
            result.reason_code = "ACK_FOR_UNKNOWN_OPERATION"
            result.message = "ACK for unknown operation %s" % dedup_key
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="operator",
                code=RecoveryCode.ACK_UNKNOWN_OPERATION,
                message="No delivery has been accepted for %s; reconcile the ACK source."
                % dedup_key,
                event_id=ack.event_id,
                idempotency_key=ack.idempotency_key,
                attempt=ack.attempt,
            )
            return result

        if ack.full or not ack.acked_effects:
            target_effects = list(op.effect_order)
        else:
            target_effects = list(ack.acked_effects)

        acknowledged = []  # type: List[str]
        for effect_id in target_effects:
            effect_record = op.effects.get(effect_id)
            if effect_record is None:
                self._add_recovery(
                    result,
                    at=at,
                    seq=seq,
                    target="receiver",
                    code=RecoveryCode.ACK_UNKNOWN_EFFECT,
                    message="ACK references unknown effect id %r" % effect_id,
                    event_id=ack.event_id,
                    idempotency_key=ack.idempotency_key,
                    attempt=ack.attempt,
                )
                continue
            if effect_record.status != EffectStatus.ACKED.value:
                effect_record.status = EffectStatus.ACKED.value
                effect_record.acked_at = ack.acked_at or at
            acknowledged.append(effect_id)

        result.acked_effects = acknowledged
        if ack.result is not None:
            op.ack_result = dict(ack.result)

        if ack.attempt is not None:
            attempt_record = op.attempts.get(ack.attempt)
            if attempt_record is not None:
                for effect_id in acknowledged:
                    if effect_id not in attempt_record.acked_effects:
                        attempt_record.acked_effects.append(effect_id)
                if ack.full:
                    attempt_record.state = AttemptState.ACKED.value

        op.status = self._derive_status(op)
        result.operation_status = op.status
        result.result = self._build_result(op)
        result.accepted = True

        if op.status == OperationStatus.COMPLETED.value:
            op.completed_at = at
            result.reason_code = "ALL_EFFECTS_ACKED"
            result.message = "All effects acknowledged; operation completed and result cached"
        elif acknowledged:
            result.reason_code = "PARTIAL_ACK_RECORDED"
            result.message = "Partial ACK recorded for %d effect(s)" % len(acknowledged)
        else:
            result.reason_code = "ACK_REDUNDANT"
            result.message = "ACK carried no new effect confirmations"
        return result

    # ---------------------------------------------------------------- timeout

    def _handle_timeout(
        self, timeout: DeliveryTimeout, at: int, seq: int
    ) -> ProcessResult:
        result = ProcessResult(
            seq=seq,
            event_type="timeout",
            at=at,
            action=DecisionAction.TIMEOUT_RECORDED.value,
            event_id=timeout.event_id,
            idempotency_key=timeout.idempotency_key,
            attempt=timeout.attempt,
        )
        dedup_key = DedupKey(timeout.event_id, timeout.idempotency_key)
        op = self.operations.get(dedup_key)
        if op is None:
            result.accepted = False
            result.reason_code = "TIMEOUT_FOR_UNKNOWN_OPERATION"
            result.message = "Timeout for unknown operation %s" % dedup_key
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="operator",
                code=RecoveryCode.RECONCILE_UNKNOWN_ATTEMPT,
                message="No operation known for %s; reconcile the timeout source." % dedup_key,
                event_id=timeout.event_id,
                idempotency_key=timeout.idempotency_key,
                attempt=timeout.attempt,
            )
            return result

        attempt_record = op.attempts.get(timeout.attempt)
        if attempt_record is None:
            result.accepted = False
            result.reason_code = "TIMEOUT_FOR_UNKNOWN_ATTEMPT"
            result.operation_status = op.status
            result.message = "Timeout references unknown attempt %s" % timeout.attempt
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="operator",
                code=RecoveryCode.RECONCILE_UNKNOWN_ATTEMPT,
                message=(
                    "Attempt %s of %s was never delivered to this machine; reconcile "
                    "the attempt log." % (timeout.attempt, dedup_key)
                ),
                event_id=timeout.event_id,
                idempotency_key=timeout.idempotency_key,
                attempt=timeout.attempt,
            )
            return result

        # A late timeout after completion must not trigger re-execution.
        if op.status == OperationStatus.COMPLETED.value or (
            attempt_record.state == AttemptState.ACKED.value
        ):
            attempt_record.timed_out_at = timeout.timeout_at or at
            result.accepted = True
            result.reason_code = "LATE_TIMEOUT_IGNORED"
            result.operation_status = op.status
            result.result = self._build_result(op)
            result.message = "Late timeout after completion; cached result will be reused"
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="receiver",
                code=RecoveryCode.IGNORE_LATE_TIMEOUT,
                message=(
                    "Attempt %s timed out after ACK/completion; ignore the timeout and "
                    "serve the cached result." % timeout.attempt
                ),
                event_id=timeout.event_id,
                idempotency_key=timeout.idempotency_key,
                attempt=timeout.attempt,
            )
            return result

        attempt_record.state = AttemptState.TIMED_OUT.value
        attempt_record.timed_out_at = timeout.timeout_at or at
        in_doubt = []  # type: List[str]
        for effect_id in op.effect_order:
            effect_record = op.effects[effect_id]
            if effect_record.status == EffectStatus.DISPATCHED.value:
                effect_record.status = EffectStatus.IN_DOUBT.value
                in_doubt.append(effect_id)

        result.accepted = True
        result.reason_code = "ATTEMPT_TIMED_OUT"
        result.operation_status = op.status
        result.extra["in_doubt_effects"] = in_doubt
        result.message = "Attempt %s timed out; %d effect(s) left in doubt" % (
            timeout.attempt,
            len(in_doubt),
        )
        self._add_recovery(
            result,
            at=at,
            seq=seq,
            target="sender",
            code=RecoveryCode.RETRY_WITH_STABLE_IDENTITY,
            message=(
                "Retry with the same event_id and idempotency_key; regenerating the "
                "timestamp and signature (including key rotation) is safe."
            ),
            event_id=timeout.event_id,
            idempotency_key=timeout.idempotency_key,
            attempt=timeout.attempt,
        )
        if in_doubt:
            self._add_recovery(
                result,
                at=at,
                seq=seq,
                target="receiver",
                code=RecoveryCode.RECONCILE_IN_DOUBT_EFFECTS,
                message=(
                    "Effects %s were dispatched without ACK; resume through the "
                    "idempotent effect ledger or reconcile with the downstream system."
                    % in_doubt
                ),
                event_id=timeout.event_id,
                idempotency_key=timeout.idempotency_key,
                attempt=timeout.attempt,
            )
        return result

    # --------------------------------------------------------------- rotation

    def _handle_rotation(
        self, rotation: KeyRotationEvent, at: int, seq: int
    ) -> ProcessResult:
        self.keyring.rotate(
            rotation.new_key_id, rotation.secret, rotation.retire_key_id
        )
        result = ProcessResult(
            seq=seq,
            event_type="key_rotation",
            at=at,
            action=DecisionAction.KEY_ROTATED.value,
            accepted=True,
            reason_code="KEY_ROTATED",
            message="Signing key ring now contains %s" % self.keyring.key_ids(),
            extra={
                "new_key_id": rotation.new_key_id,
                "retired_key_id": rotation.retire_key_id,
                "trusted_key_ids": self.keyring.key_ids(),
            },
        )
        return result

    # -------------------------------------------------------------- helpers

    @staticmethod
    def _derive_status(op: OperationRecord) -> str:
        if not op.effect_order:
            return OperationStatus.COMPLETED.value
        if all(
            op.effects[effect_id].status == EffectStatus.ACKED.value
            for effect_id in op.effect_order
        ):
            return OperationStatus.COMPLETED.value
        if any(
            op.effects[effect_id].status == EffectStatus.ACKED.value
            for effect_id in op.effect_order
        ):
            return OperationStatus.PARTIALLY_ACKED.value
        return OperationStatus.IN_PROGRESS.value

    @staticmethod
    def _build_result(op: OperationRecord) -> Dict[str, Any]:
        return {
            "event_id": op.dedup_key.event_id,
            "idempotency_key": op.dedup_key.idempotency_key,
            "payload_digest": op.payload_digest,
            "status": op.status,
            "effect_status": {
                effect_id: op.effects[effect_id].status
                for effect_id in op.effect_order
            },
            "effects": {
                effect_id: (
                    op.effects[effect_id].output
                    if op.effects[effect_id].output is not None
                    else {"status": op.effects[effect_id].status}
                )
                for effect_id in op.effect_order
            },
            "ack_result": op.ack_result,
            "completed_at": op.completed_at,
        }
