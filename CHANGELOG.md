# Changelog

## 0.1.0

- `QstateSigner` (private key URIs `qstate:env:NAME` and `qstate:file:PATH`) and `QstateKey`
  (key type `qstate-hybrid`, one scheme per qstate suite) for the securesystemslib Signer API,
  registered on import. Signatures are qstate's hybrid ML-DSA + SLH-DSA scheme under the context
  string `securesystemslib-qstate/v1`, not standard ML-DSA.
