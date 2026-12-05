"""Signature canonicalization, HMAC verification and a rotation-aware keyring.

The signature is an authentication gate only.  It is intentionally *not*
used as the deduplication key: retries regenerate the envelope timestamp,
which changes the canonical string and therefore the signature.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Union

from .models import Delivery

CANONICAL_VERSION = "wsv1"


def canonical_string(
    *,
    key_id: str,
    timestamp: Union[int, str],
    event_id: str,
    idempotency_key: str,
    payload_digest: str,
    version: str = CANONICAL_VERSION,
) -> str:
    """Build the deterministic string covered by the signature.

    Field order is part of the contract between sender and receiver.
    """
    return "\n".join(
        [
            version,
            str(key_id),
            str(int(timestamp)),
            str(event_id),
            str(idempotency_key),
            str(payload_digest),
        ]
    )


def canonical_string_for_delivery(delivery: Delivery) -> str:
    return canonical_string(
        key_id=delivery.key_id,
        timestamp=delivery.timestamp,
        event_id=delivery.event_id,
        idempotency_key=delivery.idempotency_key,
        payload_digest=delivery.payload_digest,
    )


def sign_canonical(secret: Union[str, bytes], canonical: str) -> str:
    """Return the lowercase hex HMAC-SHA256 signature for ``canonical``."""
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    return hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(
    secret: Union[str, bytes], canonical: str, signature: Optional[str]
) -> bool:
    """Constant-time signature verification.

    Returns ``False`` instead of raising for malformed/empty signatures.
    """
    if not isinstance(signature, str) or not signature:
        return False
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    expected = sign_canonical(secret, canonical)
    provided = signature.strip().lower()
    try:
        return hmac.compare_digest(expected, provided)
    except TypeError:
        return False


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_payload(payload: Any) -> str:
    """Stable SHA-256 digest of the *business* payload.

    For mappings/sequences the payload is canonicalized with sorted keys and
    compact separators.  The digest must cover the stable business body; do
    not include the per-retry envelope timestamp in it (or normalize it
    before digesting), otherwise retries would look like different payloads.
    """
    if isinstance(payload, (bytes, bytearray)):
        return sha256_hex(bytes(payload))
    if isinstance(payload, str):
        return sha256_hex(payload.encode("utf-8"))
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return sha256_hex(encoded)


@dataclass(frozen=True)
class SigningKey:
    key_id: str
    secret: bytes
    active: bool = True


class KeyRing:
    """Trusted signing keys with runtime rotation support.

    Every key currently present in the ring is trusted.  Rotation adds the
    new key and may optionally remove (retire) the old key; keeping the old
    key for a grace period lets in-flight deliveries signed with it verify.
    """

    def __init__(
        self, keys: Optional[Mapping[str, Union[str, bytes, SigningKey]]] = None
    ) -> None:
        self._keys = {}  # type: Dict[str, SigningKey]
        if keys:
            for key_id, secret in keys.items():
                if isinstance(secret, SigningKey):
                    self._keys[key_id] = secret
                else:
                    self.add_key(key_id, secret)

    def add_key(
        self, key_id: str, secret: Union[str, bytes], active: bool = True
    ) -> SigningKey:
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        key = SigningKey(key_id=key_id, secret=bytes(secret), active=active)
        self._keys[key_id] = key
        return key

    def get(self, key_id: str) -> Optional[SigningKey]:
        return self._keys.get(key_id)

    def require(self, key_id: str) -> SigningKey:
        key = self.get(key_id)
        if key is None:
            raise KeyError("unknown signing key_id: %r" % key_id)
        return key

    def rotate(
        self,
        new_key_id: str,
        secret: Union[str, bytes],
        retire_key_id: Optional[str] = None,
    ) -> SigningKey:
        """Add a new key; optionally remove the previous key id."""
        new_key = self.add_key(new_key_id, secret)
        if retire_key_id and retire_key_id != new_key_id:
            self._keys.pop(retire_key_id, None)
        return new_key

    def key_ids(self) -> list:  # pragma: no cover - trivial
        return sorted(self._keys.keys())

    def sign(self, key_id: str, canonical: str) -> str:
        return sign_canonical(self.require(key_id).secret, canonical)


def sign_delivery(delivery: Delivery, key: SigningKey) -> str:
    """Sign a delivery using ``key`` (the key id must match the delivery)."""
    return sign_canonical(key.secret, canonical_string_for_delivery(delivery))


def signed_delivery(
    key: SigningKey,
    event_id: str,
    idempotency_key: str,
    attempt: int,
    timestamp: int,
    payload_digest: str,
    key_id: Optional[str] = None,
    delivery_id: Optional[str] = None,
) -> Delivery:
    """Build a ``Delivery`` with a valid signature for ``key``."""
    delivery = Delivery(
        event_id=event_id,
        idempotency_key=idempotency_key,
        signature="",
        attempt=attempt,
        timestamp=int(timestamp),
        payload_digest=payload_digest,
        key_id=key_id or key.key_id,
        delivery_id=delivery_id,
    )
    signature = sign_delivery(delivery, key)
    return Delivery(
        event_id=delivery.event_id,
        idempotency_key=delivery.idempotency_key,
        signature=signature,
        attempt=delivery.attempt,
        timestamp=delivery.timestamp,
        payload_digest=delivery.payload_digest,
        key_id=delivery.key_id,
        delivery_id=delivery.delivery_id,
    )
