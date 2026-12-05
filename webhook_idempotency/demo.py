"""Executable, in-process demonstration of the delivery state machine.

Run with::

    python -m webhook_idempotency.demo
    python -m webhook_idempotency.demo --json

The script constructs signed deliveries, ACK/timeout and key-rotation events
and prints the decisions plus the three output categories requested by the
task.  It does NOT open sockets, call HTTP endpoints or send real webhooks;
the side-effect executor is an in-memory ledger.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from .executor import EffectSpec, IdempotentSideEffectExecutor
from .machine import DeliveryStateMachine, FixedClock, MachineReport
from .models import Ack, Delivery, DeliveryTimeout, KeyRotationEvent
from .security import KeyRing, digest_payload, signed_delivery

BASE_TS = 1_700_000_000
EVENT_ID = "evt-2026-0001"
IDEMPOTENCY_KEY = "ord-1001:charge"
PAYLOAD = {"order_id": "ord-1001", "amount_cents": 1999, "currency": "CNY"}
PAYLOAD_DIGEST = digest_payload(PAYLOAD)


def _header(title: str) -> None:
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def _print_result(result: Any) -> None:
    flags = []
    if result.executable:
        flags.append("EXECUTABLE")
    if result.reuse:
        flags.append("REUSE")
    flag_text = ",".join(flags) if flags else "-"
    print(
        "#{seq:>2} {event_type:<13} {action:<28} {reason:<32} {flags:<12} {msg}".format(
            seq=result.seq,
            event_type=result.event_type,
            action=result.action or "-",
            reason=result.reason_code or "-",
            flags=flag_text,
            msg=result.message,
        )
    )
    for dup in result.duplicates:
        print(
        "      [DUPLICATE SIDE EFFECT] kind={kind} effect={effect} prevented={prevented}\n"
        "                             {detail}".format(
                kind=dup.kind,
                effect=dup.effect_id or "-",
                prevented=dup.prevented,
                detail=dup.detail,
            )
        )
    for invalid in result.invalid_signatures:
        print(
            "      [INVALID SIGNATURE] kind={kind} key={key} ts={ts}\n"
            "                           {detail}".format(
                kind=invalid.kind,
                key=invalid.key_id,
                ts=invalid.timestamp,
                detail=invalid.detail,
            )
        )
    for recovery in result.recovery_actions:
        print(
            "      [RECOVERY] target={target:<8} code={code}\n"
            "                 {message}".format(
                target=recovery.target, code=recovery.code, message=recovery.message
            )
        )


def _print_report_summary(title: str, report: MachineReport, machine: DeliveryStateMachine) -> None:
    _header(title + " — summary")
    print(json.dumps(report.summary, ensure_ascii=False, indent=2))
    print("operation snapshot:")
    for key, state in machine.snapshot().items():
        print("  {} -> {}".format(key, json.dumps(state, ensure_ascii=False)))
    print(
        "real side-effect executions: {}".format(
            machine.executor.real_execution_count()
        )
    )


def headline_scenario() -> MachineReport:
    """The reported bug: retries regenerate timestamp/signature + rotate key."""
    _header("Scenario 1: retried delivery with fresh timestamp, new signature, key rotation")
    clock = FixedClock(BASE_TS)
    ring = KeyRing({"key-v1": "rotation-secret-v1"})
    machine = DeliveryStateMachine(keyring=ring, clock=clock, clock_skew_seconds=300)

    key_v1 = ring.get("key-v1")
    first = signed_delivery(
        key_v1,
        EVENT_ID,
        IDEMPOTENCY_KEY,
        attempt=1,
        timestamp=BASE_TS,
        payload_digest=PAYLOAD_DIGEST,
        key_id="key-v1",
    )
    events = [
        first,
        DeliveryTimeout(EVENT_ID, IDEMPOTENCY_KEY, attempt=1, timeout_at=BASE_TS + 30),
        KeyRotationEvent("key-v2", "rotation-secret-v2", rotated_at=BASE_TS + 40),
    ]
    for event in events:
        now = getattr(event, "timestamp", None) or getattr(event, "timeout_at", None) or getattr(
            event, "rotated_at", None
        ) or BASE_TS
        _print_result(machine.process(event, now=now + 1))

    key_v2 = ring.get("key-v2")
    retry = signed_delivery(
        key_v2,
        EVENT_ID,
        IDEMPOTENCY_KEY,
        attempt=2,
        timestamp=BASE_TS + 45,  # regenerated on retry -> signature differs
        payload_digest=PAYLOAD_DIGEST,  # stable business payload digest
        key_id="key-v2",
    )
    _print_result(machine.process(retry, now=BASE_TS + 46))

    ack = Ack(
        EVENT_ID,
        IDEMPOTENCY_KEY,
        acked_effects=(IDEMPOTENCY_KEY,),
        acked_at=BASE_TS + 60,
        result={"order_id": "ord-1001", "charge_id": "ch_9001"},
    )
    _print_result(machine.process(ack, now=BASE_TS + 60))

    final_retry = signed_delivery(
        key_v2,
        EVENT_ID,
        IDEMPOTENCY_KEY,
        attempt=3,
        timestamp=BASE_TS + 70,
        payload_digest=PAYLOAD_DIGEST,
        key_id="key-v2",
    )
    _print_result(machine.process(final_retry, now=BASE_TS + 71))

    report = machine.report()
    _print_report_summary("Scenario 1", report, machine)
    return report


def security_scenario() -> MachineReport:
    """Invalid signatures, unknown key and stale timestamp are rejected."""
    _header("Scenario 2: invalid signature / unknown key / clock window")
    ring = KeyRing({"key-v1": "rotation-secret-v1"})
    machine = DeliveryStateMachine(keyring=ring, clock_skew_seconds=60)
    key_v1 = ring.get("key-v1")

    tampered = signed_delivery(
        key_v1, "evt-sec", "idem-sec", attempt=1, timestamp=BASE_TS,
        payload_digest=digest_payload({"x": 1}),
    )
    tampered = Delivery(
        event_id=tampered.event_id,
        idempotency_key=tampered.idempotency_key,
        signature="0" * len(tampered.signature),
        attempt=tampered.attempt,
        timestamp=tampered.timestamp,
        payload_digest=tampered.payload_digest,
        key_id=tampered.key_id,
    )
    unknown_key = signed_delivery(
        key_v1, "evt-sec", "idem-sec-2", attempt=1, timestamp=BASE_TS,
        payload_digest=digest_payload({"x": 2}), key_id="key-attacker",
    )
    stale = signed_delivery(
        key_v1, "evt-sec", "idem-sec-3", attempt=1, timestamp=BASE_TS - 10_000,
        payload_digest=digest_payload({"x": 3}),
    )

    for delivery, now in (
        (tampered, BASE_TS + 1),
        (unknown_key, BASE_TS + 1),
        (stale, BASE_TS),
    ):
        _print_result(machine.process(delivery, now=now))

    report = machine.report()
    _print_report_summary("Scenario 2", report, machine)
    return report


def partial_ack_scenario() -> MachineReport:
    """Three effects, partial ACK, timeout, resume and final reuse."""
    _header("Scenario 3: partial ACK + timeout + idempotent effect resume")
    ring = KeyRing({"key-v1": "rotation-secret-v1"})
    executor = IdempotentSideEffectExecutor()
    effect_ids = ["ord-2002:reserve", "ord-2002:charge", "ord-2002:receipt"]

    def plan_provider(delivery: Delivery) -> List[EffectSpec]:
        return [EffectSpec(effect_id=eid, name=eid.split(":")[1]) for eid in effect_ids]

    machine = DeliveryStateMachine(
        keyring=ring, executor=executor, plan_provider=plan_provider, clock_skew_seconds=300
    )
    key_v1 = ring.get("key-v1")
    digest = digest_payload({"order_id": "ord-2002", "items": 2})

    first = signed_delivery(key_v1, "evt-2026-0002", "ord-2002", 1, BASE_TS, digest)
    _print_result(machine.process(first, now=BASE_TS + 1))

    partial = Ack("evt-2026-0002", "ord-2002", acked_effects=tuple(effect_ids[:2]), acked_at=BASE_TS + 10)
    _print_result(machine.process(partial, now=BASE_TS + 10))

    timeout = DeliveryTimeout("evt-2026-0002", "ord-2002", attempt=1, timeout_at=BASE_TS + 20)
    _print_result(machine.process(timeout, now=BASE_TS + 21))

    retry = signed_delivery(key_v1, "evt-2026-0002", "ord-2002", 2, BASE_TS + 25, digest)
    _print_result(machine.process(retry, now=BASE_TS + 26))

    remaining_ack = Ack("evt-2026-0002", "ord-2002", acked_effects=(effect_ids[2],), acked_at=BASE_TS + 40)
    _print_result(machine.process(remaining_ack, now=BASE_TS + 40))

    duplicate = signed_delivery(key_v1, "evt-2026-0002", "ord-2002", 3, BASE_TS + 50, digest)
    _print_result(machine.process(duplicate, now=BASE_TS + 51))

    report = machine.report()
    _print_report_summary("Scenario 3", report, machine)
    print("effect apply attempts / real executions:")
    for eid in effect_ids:
        print(
            "  {eid:<22} apply_calls={calls} real_executions={real}".format(
                eid=eid,
                calls=executor.apply_attempts(eid),
                real=executor.real_execution_count(eid),
            )
        )
    return report


def run_demo() -> Dict[str, MachineReport]:
    _header("Webhook delivery idempotency state machine — in-process demo")
    print(
        "This demo runs entirely inside the Python process. It does not send "
        "any real webhook, open sockets or perform HTTP requests."
    )
    return {
        "headline": headline_scenario(),
        "security": security_scenario(),
        "partial_ack": partial_ack_scenario(),
    }


def main(argv: Any = None) -> int:
    argv = list(argv if argv is not None else __import__("sys").argv[1:])
    reports = run_demo()
    if "--json" in argv:
        print()
        print("JSON report for the headline scenario:")
        print(reports["headline"].to_json())
    print()
    print("Done. All scenarios are simulated; no real webhook was sent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
