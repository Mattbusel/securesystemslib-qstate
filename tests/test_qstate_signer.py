import copy

import pytest
import qstate_pq
from securesystemslib.dsse import Envelope
from securesystemslib.exceptions import (
    KeyMismatchError,
    UnverifiedSignatureError,
    VerificationError,
)
from securesystemslib.signer import KEY_FOR_TYPE_AND_SCHEME, SIGNER_FOR_URI_SCHEME, Key, Signer

from securesystemslib_qstate import (
    CONTEXT,
    DEFAULT_SUITE,
    KEY_TYPE_QSTATE,
    SUITES,
    QstateKey,
    QstateSigner,
    register,
)

SEED = bytes(range(32))
FAST_SUITES = ["mldsa44", "mldsa65+slh-shake-128f", "mldsa87+slh-sha2-128f", "slh-shake-128f"]


def test_import_registers_signer_and_every_suite():
    assert SIGNER_FOR_URI_SCHEME["qstate"] is QstateSigner
    assert len(SUITES) == 51
    assert all(KEY_FOR_TYPE_AND_SCHEME[(KEY_TYPE_QSTATE, s)] is QstateKey for s in SUITES)


@pytest.mark.parametrize("suite", FAST_SUITES)
def test_sign_and_verify(suite):
    signer = QstateSigner.from_seed(SEED, suite)
    sig = signer.sign(b"payload")
    assert sig.keyid == signer.public_key.keyid
    signer.public_key.verify_signature(sig, b"payload")
    with pytest.raises(UnverifiedSignatureError):
        signer.public_key.verify_signature(sig, b"other payload")


def test_default_suite_is_hybrid():
    signer = QstateSigner.generate()
    assert signer.public_key.scheme == DEFAULT_SUITE == "mldsa65+slh-shake-128s"
    sig = signer.sign(b"x")
    assert len(bytes.fromhex(sig.signature)) == qstate_pq.suite_info(DEFAULT_SUITE)[4]
    signer.public_key.verify_signature(sig, b"x")


def test_key_dict_round_trip_through_the_generic_loader():
    key = QstateSigner.from_seed(SEED, "mldsa44").public_key
    data = key.to_dict()
    assert data["keytype"] == "qstate-hybrid" and data["scheme"] == "mldsa44"
    loaded = Key.from_dict(key.keyid, copy.deepcopy(data))
    assert isinstance(loaded, QstateKey) and loaded == key


def test_keyid_is_the_default_securesystemslib_keyid():
    from securesystemslib.signer._utils import compute_default_keyid

    key = QstateSigner.from_seed(SEED, "mldsa44").public_key
    assert key.keyid == compute_default_keyid(key.keytype, key.scheme, key.keyval)


def test_signature_is_qstate_context_bound_not_plain():
    signer = QstateSigner.from_seed(SEED, "mldsa44")
    raw = bytes.fromhex(signer.sign(b"payload").signature)
    public = qstate_pq.PublicKey.from_bytes(bytes.fromhex(signer.public_key.keyval["public"]))
    assert public.verify(b"payload", raw, context=CONTEXT)
    assert not public.verify(b"payload", raw, context=b"")


def test_priv_key_uri_from_env(monkeypatch):
    monkeypatch.setenv("QSTATE_TEST_SEED", SEED.hex())
    uri, public_key = QstateSigner.import_("env:QSTATE_TEST_SEED", "mldsa44")
    assert uri == "qstate:env:QSTATE_TEST_SEED"
    signer = Signer.from_priv_key_uri(uri, public_key)
    assert isinstance(signer, QstateSigner)
    public_key.verify_signature(signer.sign(b"data"), b"data")


@pytest.mark.parametrize("raw", [True, False])
def test_priv_key_uri_from_file(tmp_path, raw):
    path = tmp_path / "qstate.seed"
    path.write_bytes(SEED if raw else (SEED.hex() + "\n").encode())
    uri, public_key = QstateSigner.import_(f"file:{path}", "mldsa65+slh-shake-128f")
    signer = Signer.from_priv_key_uri(uri, Key.from_dict(public_key.keyid, public_key.to_dict()))
    public_key.verify_signature(signer.sign(b"data"), b"data")


def test_seed_for_another_key_is_refused(monkeypatch):
    monkeypatch.setenv("QSTATE_TEST_SEED", SEED.hex())
    _, public_key = QstateSigner.import_("env:QSTATE_TEST_SEED", "mldsa44")
    monkeypatch.setenv("QSTATE_TEST_SEED", bytes(32).hex())
    with pytest.raises(KeyMismatchError):
        Signer.from_priv_key_uri("qstate:env:QSTATE_TEST_SEED", public_key)


@pytest.mark.parametrize("location", ["env:QSTATE_UNSET_SEED", "vault:x", "env:QSTATE_SHORT_SEED"])
def test_bad_key_locations(monkeypatch, location):
    monkeypatch.delenv("QSTATE_UNSET_SEED", raising=False)
    monkeypatch.setenv("QSTATE_SHORT_SEED", "abcd")
    with pytest.raises(ValueError):
        QstateSigner.import_(location)


def test_wrong_keyid_or_malformed_signature_is_a_verification_error():
    signer = QstateSigner.from_seed(SEED, "mldsa44")
    sig = signer.sign(b"data")
    other = QstateSigner.from_seed(bytes(32), "mldsa44").public_key
    with pytest.raises(VerificationError):
        other.verify_signature(sig, b"data")
    sig.signature = "zz"
    with pytest.raises(VerificationError):
        signer.public_key.verify_signature(sig, b"data")


def test_scheme_must_match_the_encoded_suite():
    key = QstateSigner.from_seed(SEED, "mldsa44").public_key
    sig = QstateSigner.from_seed(SEED, "mldsa44").sign(b"data")
    forged = QstateKey(key.keyid, key.keytype, "mldsa87", dict(key.keyval))
    with pytest.raises(VerificationError):
        forged.verify_signature(sig, b"data")


def test_dsse_envelope_as_in_toto_uses_it():
    signer = QstateSigner.from_seed(SEED, "mldsa65+slh-shake-128f")
    envelope = Envelope(
        payload=b'{"_type": "https://in-toto.io/Statement/v1"}',
        payload_type="application/vnd.in-toto+json",
        signatures={},
    )
    envelope.sign(signer)
    restored = Envelope.from_dict(envelope.to_dict())
    verified = restored.verify([signer.public_key], threshold=1)
    assert list(verified) == [signer.public_key.keyid]


def test_register_restores_cleared_tables():
    SIGNER_FOR_URI_SCHEME.pop("qstate")
    KEY_FOR_TYPE_AND_SCHEME.pop((KEY_TYPE_QSTATE, "mldsa44"))
    register()
    assert SIGNER_FOR_URI_SCHEME["qstate"] is QstateSigner
    assert KEY_FOR_TYPE_AND_SCHEME[(KEY_TYPE_QSTATE, "mldsa44")] is QstateKey


def test_python_tuf_root_signed_and_verified():
    metadata = pytest.importorskip("tuf.api.metadata")
    signer = QstateSigner.from_seed(SEED, "mldsa44")
    root = metadata.Metadata(metadata.Root())
    root.signed.add_key(signer.public_key, "root")
    root.sign(signer)
    restored = metadata.Metadata.from_bytes(root.to_bytes())
    restored.verify_delegate("root", restored)
    restored.signatures[signer.public_key.keyid].signature = (
        QstateSigner.from_seed(bytes(32), "mldsa44").sign(b"x").signature
    )
    with pytest.raises(Exception, match="signed by 0/1 keys"):
        restored.verify_delegate("root", restored)
