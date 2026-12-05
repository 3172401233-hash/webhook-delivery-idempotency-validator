"""Unit tests for the delivery idempotency state machine.

Run: ``python run_tests.py`` or ``python -m unittest discover -s tests -v``.
All tests are in-process; no webhook is ever sent.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from webhook_idempotency import (  # noqa: E402
    Ack,
    Delivery,
    DeliveryStateMachine,
    DeliveryTimeout,
    EffectSpec,
    FixedClock,
    IdempotentSideEffectExecutor,
    KeyRing,
    KeyRotationEvent,
    canonical_string,
    digest_payload,
    event_from_dict,
    sign_canonical,
    signed_delivery,
    verify_signature,
)

BASE_TS = 1_700_000_000
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
EVENT_ID = "evt-0001"
IDEM = "idem-order-1"


def build_machine(skew=300, plan_provider=None, executor=None, clock_value=BASE_TS):
    ring = KeyRing({"key-v1": "secret-v1"})
    clock = FixedClock(clock_value)
    machine = DeliveryStateMachine(
        keyring=ring,
        executor=executor,
        plan_provider=plan_provider,
        clock=clock,
        clock_skew_seconds=skew,
    )
    return machine, ring


def make_delivery(
    ring,
    *,
    event_id=EVENT_ID,
    idempotency_key=IDEM,
    attempt=1,
    timestamp=BASE_TS,
    payload_digest=DIGEST_A,
    key_id=None,
    key=None,
):
    signing_key = key or ring.get(key_id or "key-v1")
    return signed_delivery(
        signing_key,
        event_id,
        idempotency_key,
        attempt,
        timestamp,
        payload_digest,
        key_id=key_id or signing_key.key_id,
    )


class SecurityPrimitivesTests(unittest.TestCase):
    def test_canonical_format_and_hmac_roundtrip(self):
        canonical = canonical_string(
            key_id="k1",
            timestamp=100,
            event_id="e1",
            idempotency_key="i1",
            payload_digest="d1",
        )
        self.assertEqual(canonical.split("\n"), ["wsv1", "k1", "100", "e1", "i1", "d1"])
        signature = sign_canonical("secret", canonical)
        self.assertTrue(verify_signature("secret", canonical, signature))
        self.assertTrue(verify_signature("secret", canonical, signature.upper()))
        self.assertFalse(verify_signature("wrong-secret", canonical, signature))
        self.assertFalse(verify_signature("secret", canonical, None))
        self.assertFalse(verify_signature("secret", canonical, ""))

    def test_digest_payload_is_canonical_and_stable(self):
        self.assertEqual(
            digest_payload({"a": 1, "b": [1, 2]}),
            digest_payload({"b": [1, 2], "a": 1}),
        )
        self.assertEqual(
            digest_payload(b"abc"), hashlib.sha256(b"abc").hexdigest()
        )

    def test_keyring_rotation_and_retirement(self):
        ring = KeyRing({"v1": "s1"})
        self.assertEqual(ring.key_ids(), ["v1"])
        ring.rotate("v2", "s2")
        self.assertEqual(ring.key_ids(), ["v1", "v2"])
        ring.rotate("v3", "s3", retire_key_id="v1")
        self.assertIsNone(ring.get("v1"))
        self.assertIsNotNone(ring.get("v2"))
        self.assertIsNotNone(ring.get("v3"))


class FirstDeliveryTests(unittest.TestCase):
    def test_first_valid_delivery_executes_once(self):
        machine, ring = build_machine()
        delivery = make_delivery(ring)

        result = machine.process(delivery, now=BASE_TS + 1)

        self.assertEqual(result.action, "EXECUTE")
        self.assertTrue(result.accepted)
        self.assertTrue(result.executable)
        self.assertEqual(result.reason_code, "FIRST_VALID_DELIVERY")
        self.assertEqual(result.new_effects, [IDEM])
        self.assertEqual(machine.executor.real_execution_count(), 1)
        op = machine.operations[delivery.dedup_key()]
        self.assertEqual(op.status, "IN_PROGRESS")
        self.assertEqual(op.effects[IDEM].status, "DISPATCHED")

        ack = machine.process(Ack(EVENT_ID, IDEM, full=True), now=BASE_TS + 10)
        self.assertEqual(ack.action, "ACK_RECORDED")
        self.assertEqual(ack.reason_code, "ALL_EFFECTS_ACKED")
        self.assertEqual(machine.operations[delivery.dedup_key()].status, "COMPLETED")

    def test_empty_ack_lists_treated_as_full_ack(self):
        machine, ring = build_machine()
        machine.process(make_delivery(ring), now=BASE_TS)
        ack = machine.process(Ack(EVENT_ID, IDEM), now=BASE_TS + 1)
        self.assertEqual(ack.operation_status, "COMPLETED")

    def test_event_from_dict_roundtrip(self):
        event = event_from_dict(
            {
                "type": "delivery",
                "event_id": "e",
                "idempotency_key": "i",
                "signature": "sig",
                "attempt": 2,
                "timestamp": 123,
                "payload_digest": "d",
                "key_id": "k",
            }
        )
        self.assertIsInstance(event, Delivery)
        self.assertEqual(event.attempt, 2)

        ack = event_from_dict(
            {"type": "ack", "event_id": "e", "idempotency_key": "i", "acked_effects": ["x"]}
        )
        self.assertIsInstance(ack, Ack)
        self.assertEqual(ack.acked_effects, ("x",))

        with self.assertRaises(ValueError):
            event_from_dict({"type": "nope"})


class HeadlineRetryTests(unittest.TestCase):
    """The reported incident: new timestamp + new signature on retry."""

    def test_timeout_then_rotated_retry_then_ack_then_duplicate(self):
        machine, ring = build_machine()
        key_v1 = ring.get("key-v1")

        first = make_delivery(ring, attempt=1, timestamp=BASE_TS)
        r1 = machine.process(first, now=BASE_TS + 2)
        self.assertEqual(r1.action, "EXECUTE")
        self.assertEqual(machine.executor.real_execution_count(), 1)

        timeout = DeliveryTimeout(EVENT_ID, IDEM, attempt=1, timeout_at=BASE_TS + 30)
        rt = machine.process(timeout, now=BASE_TS + 31)
        self.assertEqual(rt.action, "TIMEOUT_RECORDED")
        self.assertEqual(rt.reason_code, "ATTEMPT_TIMED_OUT")
        self.assertEqual(rt.extra["in_doubt_effects"], [IDEM])
        recovery_codes = {item.code for item in rt.recovery_actions}
        self.assertIn("RETRY_WITH_STABLE_IDENTITY", recovery_codes)
        self.assertIn("RECONCILE_IN_DOUBT_EFFECTS", recovery_codes)

        rotation = KeyRotationEvent("key-v2", "secret-v2", rotated_at=BASE_TS + 40)
        machine.process(rotation, now=BASE_TS + 40)
        self.assertIn("key-v2", ring.key_ids())
        self.assertIn("key-v1", ring.key_ids())  # grace period: old key retained

        key_v2 = ring.get("key-v2")
        retry = make_delivery(
            ring,
            attempt=2,
            timestamp=BASE_TS + 45,  # regenerated timestamp
            key_id="key-v2",
            key=key_v2,
        )
        self.assertNotEqual(retry.signature, first.signature)  # signature changed
        r2 = machine.process(retry, now=BASE_TS + 46)

        self.assertEqual(r2.action, "RESUME_EFFECTS")
        self.assertEqual(r2.replayed_effects, [IDEM])
        self.assertEqual(
            machine.executor.apply_attempts(IDEM), 2
        )  # ledger re-drive attempt
        self.assertEqual(
            machine.executor.real_execution_count(IDEM), 1
        )  # but real side effect once
        self.assertTrue(
            any(
                item.kind == "EFFECT_REPLAY_SUPPRESSED" and item.prevented
                for item in machine.duplicate_side_effects
            )
        )

        ack = Ack(
            EVENT_ID,
            IDEM,
            acked_effects=(IDEM,),
            acked_at=BASE_TS + 60,
            result={"charge_id": "ch_1"},
        )
        ra = machine.process(ack, now=BASE_TS + 60)
        self.assertEqual(ra.operation_status, "COMPLETED")
        self.assertEqual(ra.result["ack_result"], {"charge_id": "ch_1"})

        final_retry = make_delivery(
            ring,
            attempt=3,
            timestamp=BASE_TS + 70,
            key_id="key-v2",
            key=key_v2,
        )
        r3 = machine.process(final_retry, now=BASE_TS + 71)
        self.assertEqual(r3.action, "REUSE_RESULT")
        self.assertTrue(r3.reuse)
        self.assertEqual(r3.reason_code, "OPERATION_COMPLETED")
        self.assertEqual(r3.result["status"], "COMPLETED")

        # The core invariant: three deliveries, two signatures/keys/timestamps,
        # exactly one real business side effect.
        self.assertEqual(machine.executor.real_execution_count(), 1)
        self.assertEqual(len(machine.invalid_signatures), 0)
        self.assertTrue(
            any(
                item.kind == "DUPLICATE_DELIVERY_BLOCKED" and item.attempt == 3
                for item in machine.duplicate_side_effects
            )
        )
        self.assertTrue(
            any(
                item.code == "RETURN_CACHED_RESULT"
                for item in r3.recovery_actions
            )
        )

        report = machine.report()
        self.assertEqual(report.summary["events_processed"], 6)
        self.assertGreaterEqual(report.summary["duplicate_side_effects"], 2)
        self.assertEqual(report.summary["invalid_signatures"], 0)
        json.dumps(report.to_dict())  # report is JSON serializable

    def test_completed_operation_reuses_result_on_plain_retry(self):
        machine, ring = build_machine()
        first = make_delivery(ring, attempt=1, timestamp=BASE_TS)
        machine.process(first, now=BASE_TS)
        machine.process(Ack(EVENT_ID, IDEM, full=True), now=BASE_TS + 5)

        retry = make_delivery(ring, attempt=2, timestamp=BASE_TS + 100)
        result = machine.process(retry, now=BASE_TS + 101)

        self.assertEqual(result.action, "REUSE_RESULT")
        self.assertTrue(result.reuse)
        self.assertEqual(machine.executor.real_execution_count(), 1)
        self.assertEqual(result.result["effects"][IDEM]["status"], "APPLIED")

    def test_late_timeout_after_completion_is_ignored(self):
        machine, ring = build_machine()
        machine.process(make_delivery(ring), now=BASE_TS)
        machine.process(Ack(EVENT_ID, IDEM, full=True), now=BASE_TS + 5)
        rt = machine.process(
            DeliveryTimeout(EVENT_ID, IDEM, attempt=1, timeout_at=BASE_TS + 99),
            now=BASE_TS + 100,
        )
        self.assertEqual(rt.reason_code, "LATE_TIMEOUT_IGNORED")
        self.assertIn("IGNORE_LATE_TIMEOUT", {a.code for a in rt.recovery_actions})
        self.assertEqual(machine.executor.real_execution_count(), 1)


class SignatureAndClockTests(unittest.TestCase):
    def test_tampered_signature_rejected_without_side_effect(self):
        machine, ring = build_machine()
        delivery = make_delivery(ring)
        tampered = dataclasses.replace(delivery, signature="0" * 64)

        result = machine.process(tampered, now=BASE_TS + 1)

        self.assertEqual(result.action, "REJECT_INVALID_SIGNATURE")
        self.assertEqual(result.reason_code, "BAD_SIGNATURE")
        self.assertFalse(result.accepted)
        self.assertEqual(len(machine.invalid_signatures), 1)
        self.assertEqual(machine.invalid_signatures[0].kind, "BAD_SIGNATURE")
        self.assertEqual(machine.executor.calls, [])
        self.assertEqual(
            {a.code for a in result.recovery_actions}, {"USE_CURRENT_SIGNING_KEY"}
        )
        self.assertEqual(machine.operations, {})

    def test_unknown_key_id_rejected(self):
        machine, ring = build_machine()
        old_key = ring.get("key-v1")
        delivery = signed_delivery(
            old_key,
            EVENT_ID,
            "idem-unknown-key",
            1,
            BASE_TS,
            DIGEST_A,
            key_id="key-attacker",
        )
        result = machine.process(delivery, now=BASE_TS)
        self.assertEqual(result.action, "REJECT_INVALID_SIGNATURE")
        self.assertEqual(result.reason_code, "UNKNOWN_KEY_ID")
        self.assertEqual(machine.invalid_signatures[0].kind, "UNKNOWN_KEY_ID")
        self.assertIn(
            "REGISTER_TRUSTED_KEY", {a.code for a in result.recovery_actions}
        )
        self.assertEqual(machine.executor.calls, [])

    def test_stale_and_future_timestamps_rejected(self):
        machine, ring = build_machine(skew=60)
        stale = make_delivery(
            ring, idempotency_key="idem-stale", timestamp=BASE_TS - 61
        )
        r_stale = machine.process(stale, now=BASE_TS)
        self.assertEqual(r_stale.action, "REJECT_TIMESTAMP")
        self.assertEqual(r_stale.reason_code, "TIMESTAMP_OUT_OF_WINDOW")
        self.assertIn(
            "RESEND_WITH_FRESH_TIMESTAMP",
            {a.code for a in r_stale.recovery_actions},
        )

        future = make_delivery(
            ring, idempotency_key="idem-future", timestamp=BASE_TS + 61
        )
        r_future = machine.process(future, now=BASE_TS)
        self.assertEqual(r_future.action, "REJECT_TIMESTAMP")

    def test_timestamp_at_window_boundary_accepted(self):
        machine, ring = build_machine(skew=60)
        boundary = make_delivery(
            ring, idempotency_key="idem-boundary", timestamp=BASE_TS - 60
        )
        result = machine.process(boundary, now=BASE_TS)
        self.assertEqual(result.action, "EXECUTE")

    def test_rotated_old_key_retired_is_rejected(self):
        machine, ring = build_machine()
        old_key = ring.get("key-v1")
        machine.process(make_delivery(ring, idempotency_key="idem-rotate"), now=BASE_TS)

        machine.process(
            KeyRotationEvent("key-v2", "secret-v2", retire_key_id="key-v1"),
            now=BASE_TS + 10,
        )
        expired_old = signed_delivery(
            old_key,
            EVENT_ID,
            "idem-rotate",
            attempt=2,
            timestamp=BASE_TS + 11,
            payload_digest=DIGEST_A,
            key_id="key-v1",
        )
        r_old = machine.process(expired_old, now=BASE_TS + 12)
        self.assertEqual(r_old.reason_code, "UNKNOWN_KEY_ID")

        new_key = ring.get("key-v2")
        new_delivery = signed_delivery(
            new_key,
            EVENT_ID,
            "idem-rotate",
            attempt=3,
            timestamp=BASE_TS + 13,
            payload_digest=DIGEST_A,
            key_id="key-v2",
        )
        r_new = machine.process(new_delivery, now=BASE_TS + 14)
        # Operation is IN_PROGRESS with attempt 1 processed; attempt 3 follows
        # an unknown attempt 2 rejection... attempt 2 was rejected at the
        # security gate so no attempt record exists; attempt 3 is a new
        # attempt while attempt 1 is outstanding (no timeout) -> deferred.
        self.assertEqual(r_new.action, "WAIT_IN_FLIGHT")
        self.assertEqual(machine.executor.real_execution_count(), 1)


class PartialAckTests(unittest.TestCase):
    EFFECT_IDS = ["ord-2002:reserve", "ord-2002:charge", "ord-2002:receipt"]

    def setUp(self):
        self.executor = IdempotentSideEffectExecutor()

        def plan_provider(delivery):
            return [
                EffectSpec(effect_id=eid, name=eid.split(":", 1)[1])
                for eid in self.EFFECT_IDS
            ]

        self.machine, self.ring = build_machine(
            plan_provider=plan_provider, executor=self.executor
        )
        self.digest = digest_payload({"order_id": "ord-2002", "items": 2})

    def test_partial_ack_timeout_resumes_only_unacked_effects(self):
        first = make_delivery(
            self.ring,
            event_id="evt-2002",
            idempotency_key="ord-2002",
            timestamp=BASE_TS,
            payload_digest=self.digest,
        )
        r1 = self.machine.process(first, now=BASE_TS + 1)
        self.assertEqual(r1.new_effects, self.EFFECT_IDS)
        self.assertEqual(self.executor.real_execution_count(), 3)
        for effect_id in self.EFFECT_IDS:
            self.assertEqual(self.executor.real_execution_count(effect_id), 1)

        partial = Ack(
            "evt-2002",
            "ord-2002",
            acked_effects=tuple(self.EFFECT_IDS[:2]),
            acked_at=BASE_TS + 10,
        )
        ra = self.machine.process(partial, now=BASE_TS + 10)
        self.assertEqual(ra.reason_code, "PARTIAL_ACK_RECORDED")
        self.assertEqual(ra.acked_effects, self.EFFECT_IDS[:2])
        self.assertEqual(
            self.machine.operations[first.dedup_key()].status, "PARTIALLY_ACKED"
        )

        timeout = DeliveryTimeout("evt-2002", "ord-2002", attempt=1, timeout_at=BASE_TS + 20)
        rt = self.machine.process(timeout, now=BASE_TS + 21)
        self.assertEqual(rt.extra["in_doubt_effects"], [self.EFFECT_IDS[2]])

        retry = make_delivery(
            self.ring,
            event_id="evt-2002",
            idempotency_key="ord-2002",
            attempt=2,
            timestamp=BASE_TS + 25,
            payload_digest=self.digest,
        )
        r2 = self.machine.process(retry, now=BASE_TS + 26)
        self.assertEqual(r2.action, "RESUME_EFFECTS")
        self.assertEqual(r2.skipped_acked_effects, self.EFFECT_IDS[:2])
        self.assertEqual(r2.replayed_effects, [self.EFFECT_IDS[2]])

        # ACKed effects are never re-invoked; the in-doubt effect is re-driven
        # through the idempotent executor which suppresses the real duplicate.
        self.assertEqual(self.executor.apply_attempts(self.EFFECT_IDS[0]), 1)
        self.assertEqual(self.executor.apply_attempts(self.EFFECT_IDS[1]), 1)
        self.assertEqual(self.executor.apply_attempts(self.EFFECT_IDS[2]), 2)
        for effect_id in self.EFFECT_IDS:
            self.assertEqual(self.executor.real_execution_count(effect_id), 1)
        self.assertEqual(self.executor.real_execution_count(), 3)
        self.assertTrue(
            any(
                item.kind == "EFFECT_REPLAY_SUPPRESSED"
                and item.effect_id == self.EFFECT_IDS[2]
                for item in self.machine.duplicate_side_effects
            )
        )

        remaining = Ack(
            "evt-2002",
            "ord-2002",
            acked_effects=(self.EFFECT_IDS[2],),
            acked_at=BASE_TS + 40,
        )
        rc = self.machine.process(remaining, now=BASE_TS + 40)
        self.assertEqual(rc.operation_status, "COMPLETED")

        duplicate = make_delivery(
            self.ring,
            event_id="evt-2002",
            idempotency_key="ord-2002",
            attempt=3,
            timestamp=BASE_TS + 50,
            payload_digest=self.digest,
        )
        r3 = self.machine.process(duplicate, now=BASE_TS + 51)
        self.assertEqual(r3.action, "REUSE_RESULT")
        self.assertEqual(r3.new_effects, [])
        self.assertEqual(self.executor.real_execution_count(), 3)

    def test_ack_unknown_effect_emits_recovery(self):
        first = make_delivery(
            self.ring,
            event_id="evt-2002",
            idempotency_key="ord-2002",
            payload_digest=self.digest,
        )
        self.machine.process(first, now=BASE_TS)
        ra = self.machine.process(
            Ack("evt-2002", "ord-2002", acked_effects=("does-not-exist",)),
            now=BASE_TS + 1,
        )
        self.assertIn("ACK_UNKNOWN_EFFECT", {a.code for a in ra.recovery_actions})


class ConcurrencyAndConflictTests(unittest.TestCase):
    def test_overlapping_new_attempt_is_deferred(self):
        machine, ring = build_machine()
        d1 = make_delivery(ring, attempt=1, timestamp=BASE_TS)
        r1 = machine.process(d1, now=BASE_TS + 1)
        self.assertEqual(r1.action, "EXECUTE")

        d2 = make_delivery(ring, attempt=2, timestamp=BASE_TS + 5)
        r2 = machine.process(d2, now=BASE_TS + 6)
        self.assertEqual(r2.action, "WAIT_IN_FLIGHT")
        self.assertEqual(r2.reason_code, "PREVIOUS_ATTEMPT_OUTSTANDING")
        self.assertFalse(r2.executable)
        self.assertEqual(r2.duplicates[0].kind, "CONCURRENT_ATTEMPT_BLOCKED")
        self.assertIn("WAIT_FOR_ACK", {a.code for a in r2.recovery_actions})
        self.assertEqual(machine.executor.real_execution_count(), 1)

        machine.process(
            DeliveryTimeout(EVENT_ID, IDEM, attempt=1), now=BASE_TS + 20
        )
        d3 = make_delivery(ring, attempt=3, timestamp=BASE_TS + 25)
        r3 = machine.process(d3, now=BASE_TS + 26)
        self.assertEqual(r3.action, "RESUME_EFFECTS")
        self.assertEqual(machine.executor.real_execution_count(), 1)

    def test_same_attempt_redelivery_reuses_current_result(self):
        machine, ring = build_machine()
        delivery = make_delivery(ring)
        machine.process(delivery, now=BASE_TS)
        r_redelivery = machine.process(delivery, now=BASE_TS + 3)
        self.assertEqual(r_redelivery.action, "REUSE_RESULT")
        self.assertEqual(r_redelivery.reason_code, "SAME_ATTEMPT_ALREADY_PROCESSED")
        self.assertEqual(machine.executor.real_execution_count(), 1)

    def test_payload_digest_conflict_blocks_and_asks_reconciliation(self):
        machine, ring = build_machine()
        d1 = make_delivery(ring, idempotency_key="idem-conflict", payload_digest=DIGEST_A)
        r1 = machine.process(d1, now=BASE_TS)
        self.assertEqual(r1.action, "EXECUTE")

        d2 = make_delivery(
            ring,
            idempotency_key="idem-conflict",
            attempt=2,
            timestamp=BASE_TS + 10,
            payload_digest=DIGEST_B,
        )
        r2 = machine.process(d2, now=BASE_TS + 11)
        self.assertEqual(r2.action, "REJECT_PAYLOAD_CONFLICT")
        self.assertEqual(r2.reason_code, "PAYLOAD_DIGEST_MISMATCH")
        self.assertEqual(r2.duplicates[0].kind, "PAYLOAD_DIVERGENCE_BLOCKED")
        self.assertTrue(r2.duplicates[0].prevented)
        self.assertIn(
            "RECONCILE_PAYLOAD_CONFLICT", {a.code for a in r2.recovery_actions}
        )
        self.assertEqual(machine.executor.real_execution_count(), 1)
        self.assertEqual(
            machine.operations[d1.dedup_key()].status, "CONFLICT"
        )

        # Even the original digest is now rejected until reconciliation.
        d3 = make_delivery(
            ring,
            idempotency_key="idem-conflict",
            attempt=3,
            timestamp=BASE_TS + 20,
            payload_digest=DIGEST_A,
        )
        r3 = machine.process(d3, now=BASE_TS + 21)
        self.assertEqual(r3.reason_code, "OPERATION_IN_CONFLICT")
        self.assertEqual(machine.executor.real_execution_count(), 1)

    def test_ack_and_timeout_for_unknown_identity_emit_recovery(self):
        machine, _ = build_machine()
        ra = machine.process(Ack("ghost-event", "ghost-key"), now=BASE_TS)
        self.assertFalse(ra.accepted)
        self.assertEqual(ra.reason_code, "ACK_FOR_UNKNOWN_OPERATION")
        self.assertIn("ACK_UNKNOWN_OPERATION", {a.code for a in ra.recovery_actions})

        rt = machine.process(
            DeliveryTimeout("ghost-event", "ghost-key", attempt=1), now=BASE_TS
        )
        self.assertEqual(rt.reason_code, "TIMEOUT_FOR_UNKNOWN_OPERATION")

    def test_timeout_for_known_operation_unknown_attempt(self):
        machine, ring = build_machine()
        machine.process(make_delivery(ring), now=BASE_TS)
        rt = machine.process(DeliveryTimeout(EVENT_ID, IDEM, attempt=42), now=BASE_TS + 1)
        self.assertEqual(rt.reason_code, "TIMEOUT_FOR_UNKNOWN_ATTEMPT")
        self.assertIn(
            "RECONCILE_UNKNOWN_ATTEMPT", {a.code for a in rt.recovery_actions}
        )


class BatchAndClockTests(unittest.TestCase):
    def test_run_processes_event_stream_and_aggregates_report(self):
        machine, ring = build_machine()
        events = [
            make_delivery(ring, attempt=1),
            Ack(EVENT_ID, IDEM, full=True),
            make_delivery(ring, attempt=2, timestamp=BASE_TS + 10),
        ]
        report = machine.run(events)
        self.assertEqual(report.summary["events_processed"], 3)
        self.assertEqual(report.summary["action:REUSE_RESULT"], 1)
        self.assertEqual(machine.executor.real_execution_count(), 1)
        self.assertIn("duplicate_side_effects", report.to_dict())

    def test_fixed_clock_advances(self):
        clock = FixedClock(10)
        self.assertEqual(clock(), 10)
        self.assertEqual(clock.advance(5), 15)
        self.assertEqual(clock(), 15)


if __name__ == "__main__":
    unittest.main(verbosity=2)
