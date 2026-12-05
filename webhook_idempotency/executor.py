"""Side-effect boundary with idempotent effect keys.

``IdempotentSideEffectExecutor`` is an in-process stand-in for the real
business operations (payment, inventory, notifications, ...).  It records
every invocation but performs the "real" effect only once per stable
``effect_id``.  In production replace it with an adapter that calls the
downstream system using the same stable idempotency/effect key; the state
machine's ledger is the first line of defence, this executor is the second.

No network or webhook delivery happens here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Sequence

from .models import Delivery, EffectSpec


@dataclass
class EffectCall:
    effect_id: str
    event_id: str
    idempotency_key: str
    attempt: int
    replayed: bool
    name: str = ""


@dataclass
class EffectApplyOutcome:
    effect_id: str
    applied: bool
    replayed: bool
    output: Any = None


class IdempotentSideEffectExecutor:
    """Deterministic, thread-unsafe (single event loop) effect executor.

    The state machine processes events one at a time.  ``calls`` contains
    every ``apply`` invocation (including suppressed replays); use
    :meth:`real_execution_count` to assert the number of actual side effects.
    """

    def __init__(self) -> None:
        self.calls: List[EffectCall] = []
        self._outputs: Dict[str, Dict[str, Any]] = {}

    def apply(self, effect: EffectSpec, delivery: Delivery) -> EffectApplyOutcome:
        prior = self._outputs.get(effect.effect_id)
        if prior is not None:
            self.calls.append(
                EffectCall(
                    effect_id=effect.effect_id,
                    event_id=delivery.event_id,
                    idempotency_key=delivery.idempotency_key,
                    attempt=delivery.attempt,
                    replayed=True,
                    name=effect.name,
                )
            )
            return EffectApplyOutcome(
                effect_id=effect.effect_id, applied=False, replayed=True, output=prior
            )

        output = {
            "effect_id": effect.effect_id,
            "name": effect.name or effect.effect_id,
            "status": "APPLIED",
            "event_id": delivery.event_id,
            "idempotency_key": delivery.idempotency_key,
        }
        self._outputs[effect.effect_id] = output
        self.calls.append(
            EffectCall(
                effect_id=effect.effect_id,
                event_id=delivery.event_id,
                idempotency_key=delivery.idempotency_key,
                attempt=delivery.attempt,
                replayed=False,
                name=effect.name,
            )
        )
        return EffectApplyOutcome(
            effect_id=effect.effect_id, applied=True, replayed=False, output=output
        )

    def real_execution_count(self, effect_id: str = None) -> int:
        """Number of genuinely performed side effects (replays excluded)."""
        if effect_id is None:
            return sum(1 for call in self.calls if not call.replayed)
        return sum(
            1
            for call in self.calls
            if call.effect_id == effect_id and not call.replayed
        )

    def apply_attempts(self, effect_id: str) -> int:
        return sum(1 for call in self.calls if call.effect_id == effect_id)

    def reset(self) -> None:
        self.calls.clear()
        self._outputs.clear()


def default_plan(delivery: Delivery) -> Sequence[EffectSpec]:
    """Default recipe: one business effect keyed by the idempotency key."""
    return [
        EffectSpec(
            effect_id=delivery.idempotency_key,
            name="business_operation",
            metadata={"event_id": delivery.event_id},
        )
    ]


PlanProvider = Callable[[Delivery], Sequence[EffectSpec]]
