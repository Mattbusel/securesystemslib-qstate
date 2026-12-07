"""Post-quantum hybrid signer and key for the securesystemslib Signer API, backed by qstate.

Importing this package registers :class:`QstateSigner` (private key URI scheme ``qstate``)
and :class:`QstateKey` (key type ``qstate-hybrid``, one scheme per qstate suite), so
``Signer.from_priv_key_uri`` and ``Key.from_dict`` load them like the built-in signers.

The signature scheme is qstate's, not standard ML-DSA. qstate signs a qstate-bound message
under the FIPS context string :data:`CONTEXT`, and with a hybrid suite a signature verifies
only if both its ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) halves do. Standard ML-DSA
verifiers, including securesystemslib's own ``ml-dsa`` keys (TUF TAP 21), do not accept
these signatures, and this key does not accept theirs. Use it where every verifier
installs this package.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any
from urllib.parse import unquote

import qstate_pq
from securesystemslib.exceptions import (
    KeyMismatchError,
    UnverifiedSignatureError,
    VerificationError,
)
from securesystemslib.formats import encode_canonical
from securesystemslib.signer import (
    KEY_FOR_TYPE_AND_SCHEME,
    SIGNER_FOR_URI_SCHEME,
    Key,
    SecretsHandler,
    Signature,
    Signer,
)

__version__ = "0.1.0"

#: Key type of every qstate key. The scheme is the qstate suite name.
KEY_TYPE_QSTATE = "qstate-hybrid"

#: FIPS 204/205 context string every signature is made under (domain separation).
CONTEXT = b"securesystemslib-qstate/v1"

#: Suite used by :meth:`QstateSigner.generate` and :meth:`QstateSigner.import_` when none
#: is given: ML-DSA-65 + SLH-DSA-SHAKE-128s (1,986-byte public key, 11,167-byte signature).
DEFAULT_SUITE = "mldsa65+slh-shake-128s"

#: Every qstate suite: hybrid ML-DSA + SLH-DSA pairs, and ML-DSA or SLH-DSA alone.
SUITES: tuple[str, ...] = tuple(qstate_pq.suites())

__all__ = [
    "CONTEXT",
    "DEFAULT_SUITE",
    "KEY_TYPE_QSTATE",
    "SUITES",
    "QstateKey",
    "QstateSigner",
    "register",
]


class QstateKey(Key):
    """Public qstate key: ``keytype`` "qstate-hybrid", ``scheme`` the suite name and
    ``keyval["public"]`` the hex of qstate's canonical public key encoding."""

    @classmethod
    def from_dict(cls, keyid: str, key_dict: dict[str, Any]) -> QstateKey:
        keytype, scheme, keyval = cls._from_dict(key_dict)
        return cls(keyid, keytype, scheme, keyval, key_dict)

    @classmethod
    def from_public_key(cls, public_key: qstate_pq.PublicKey) -> QstateKey:
        """Wrap a ``qstate_pq.PublicKey``. The keyid is securesystemslib's default: the
        SHA-256 of the canonical JSON of keytype, scheme and keyval."""
        keyval = {"public": public_key.to_bytes().hex()}
        canonical = encode_canonical(
            {"keytype": KEY_TYPE_QSTATE, "scheme": public_key.suite, "keyval": keyval}
        )
        keyid = hashlib.sha256(str(canonical).encode()).hexdigest()
        return cls(keyid, KEY_TYPE_QSTATE, public_key.suite, keyval)

    def to_dict(self) -> dict[str, Any]:
        return self._to_dict()

    def _public(self) -> qstate_pq.PublicKey:
        public = qstate_pq.PublicKey.from_bytes(bytes.fromhex(self.keyval["public"]))
        if public.suite != self.scheme:
            raise ValueError(f"key encodes suite {public.suite}, scheme says {self.scheme}")
        return public

    def verify_signature(self, signature: Signature, data: bytes) -> None:
        try:
            if signature.keyid != self.keyid:
                raise ValueError(
                    f"keyid mismatch: 'key id: {self.keyid} != signature keyid: {signature.keyid}'"
                )
            valid = self._public().verify(data, bytes.fromhex(signature.signature), context=CONTEXT)
        except Exception as e:
            raise VerificationError(f"Unknown failure to verify signature by {self.keyid}") from e
        if not valid:
            raise UnverifiedSignatureError(f"Failed to verify signature by {self.keyid}")


def _read_seed(location: str) -> bytes:
    """Read a 32-byte seed from ``env:NAME`` or ``file:PATH`` (raw bytes or hex text)."""
    kind, _, where = location.partition(":")
    if kind == "env":
        raw = os.environ.get(where)
        if raw is None:
            raise ValueError(f"environment variable {where} is not set")
        data = raw.encode()
    elif kind == "file":
        with open(unquote(where), "rb") as f:
            data = f.read()
    else:
        raise ValueError(f"qstate key location must be env:NAME or file:PATH, got {location!r}")
    if len(data) == 32:
        return data
    try:
        seed = bytes.fromhex(data.decode().strip())
    except ValueError as e:
        raise ValueError("seed must be 32 raw bytes or 64 hex characters") from e
    if len(seed) != 32:
        raise ValueError("seed must be 32 raw bytes or 64 hex characters")
    return seed


class QstateSigner(Signer):
    """Signs with a qstate secret key derived from a 32-byte seed.

    Private key URIs: ``qstate:env:NAME`` (seed in an environment variable) or
    ``qstate:file:PATH`` (seed file). The seed is 32 raw bytes or 64 hex characters; the
    suite comes from the public key's scheme. Setup::

        seed = qstate_pq.generate_seed()             # keep it secret
        uri, public_key = QstateSigner.import_("file:/secure/qstate.seed")
        signer = Signer.from_priv_key_uri(uri, public_key)
        signature = signer.sign(b"payload")
        public_key.verify_signature(signature, b"payload")
    """

    SCHEME = "qstate"

    def __init__(self, secret_key: qstate_pq.SecretKey, public_key: QstateKey):
        if secret_key.public_key.to_bytes().hex() != public_key.keyval.get("public"):
            raise KeyMismatchError("secret key does not match the public key")
        self._secret_key = secret_key
        self._public_key = public_key

    @property
    def public_key(self) -> QstateKey:
        return self._public_key

    @classmethod
    def from_seed(cls, seed: bytes, suite: str = DEFAULT_SUITE) -> QstateSigner:
        secret = qstate_pq.SecretKey.from_seed(seed, suite)
        return cls(secret, QstateKey.from_public_key(secret.public_key))

    @classmethod
    def generate(cls, suite: str = DEFAULT_SUITE) -> QstateSigner:
        """New in-memory signer with a random key (not recoverable: use a seed to keep one)."""
        secret = qstate_pq.SecretKey.generate(suite)
        return cls(secret, QstateKey.from_public_key(secret.public_key))

    @classmethod
    def import_(cls, location: str, suite: str = DEFAULT_SUITE) -> tuple[str, QstateKey]:
        """Return the private key URI and public key for a seed at ``env:NAME`` or ``file:PATH``."""
        signer = cls.from_seed(_read_seed(location), suite)
        return f"{cls.SCHEME}:{location}", signer.public_key

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: SecretsHandler | None = None,
    ) -> QstateSigner:
        scheme, _, location = priv_key_uri.partition(":")
        if scheme != cls.SCHEME:
            raise ValueError(f"QstateSigner does not support {priv_key_uri}")
        if not isinstance(public_key, QstateKey):
            raise ValueError(f"expected QstateKey for {priv_key_uri}")
        secret = qstate_pq.SecretKey.from_seed(_read_seed(location), public_key.scheme)
        return cls(secret, public_key)

    def sign(self, payload: bytes) -> Signature:
        raw = self._secret_key.sign(payload, context=CONTEXT)
        return Signature(self.public_key.keyid, raw.hex())


def register() -> None:
    """Add QstateSigner and every QstateKey suite to securesystemslib's lookup tables
    (done on import; call again if the tables were reset)."""
    SIGNER_FOR_URI_SCHEME[QstateSigner.SCHEME] = QstateSigner
    for suite in SUITES:
        KEY_FOR_TYPE_AND_SCHEME[(KEY_TYPE_QSTATE, suite)] = QstateKey


register()
