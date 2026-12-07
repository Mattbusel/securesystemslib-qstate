# securesystemslib-qstate

Post-quantum hybrid signer and key for the
[securesystemslib](https://github.com/secure-systems-lab/securesystemslib) Signer API,
the signing layer of python-tuf and in-toto. Backed by
[qstate](https://github.com/Mattbusel/qstate) through
[qstate-pq](https://pypi.org/project/qstate-pq/).

- Signs with ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in one signature; it verifies only
  if both halves do. 51 suites, hybrid or single.
- Registers on import: `Signer.from_priv_key_uri` and `Key.from_dict` load it like the
  built-in signers.
- Works with DSSE envelopes (`securesystemslib.dsse`), as in-toto attestations use them.

**Not standard ML-DSA.** qstate signs a qstate-bound message under the context string
`securesystemslib-qstate/v1`. Standard ML-DSA verifiers, including securesystemslib's own
`ml-dsa` keys (TUF TAP 21), do not accept these signatures. Use it where every verifier
installs this package.

## Install

```
pip install securesystemslib-qstate
```

## Use

```python
import qstate_pq
from securesystemslib.signer import Key, Signer
from securesystemslib_qstate import QstateSigner

# one-time setup: a 32-byte seed, kept secret
open("qstate.seed", "w").write(qstate_pq.generate_seed().hex())
uri, public_key = QstateSigner.import_("file:qstate.seed")  # default suite mldsa65+slh-shake-128s
# store uri ("qstate:file:qstate.seed") and public_key.to_dict()

signer = Signer.from_priv_key_uri(uri, public_key)
signature = signer.sign(b"data")
Key.from_dict(public_key.keyid, public_key.to_dict()).verify_signature(signature, b"data")
```

- Private key URIs: `qstate:file:PATH` or `qstate:env:NAME`. The seed is 32 raw bytes or
  64 hex characters.
- Public key: `keytype` `qstate-hybrid`, `scheme` the suite name, `keyval.public` the hex of
  qstate's public key encoding. Suites: `securesystemslib_qstate.SUITES`.
- Default suite `mldsa65+slh-shake-128s`: 1,986-byte public key, 11,167-byte signature.
  `mldsa44` alone: 2,422-byte signature.

qstate and the RustCrypto ML-DSA and SLH-DSA crates it builds on have not been
independently audited.
