### Added

- `ClassifyClassical` judges TLS and SSL protocol versions (SSL 2.0 and 3.0 `broken`, TLS 1.0 and
  1.1 `deprecated`), also when the finding states nothing else. The new `Component` field says
  which version decided.
- A protocol version names no key exchange, so like a TLS 1.3 suite it is `unassessed` to PQC unless
  another entry states one; `ClassifyClassical` still judges it, also when written `TLS 1.0`.
- A version keyword in a cipher list (`TLSv1.2`) selects suites and states no version.
- A bare `protocolVersion` is read with `protocolName` before `protocolType`, so `SSL` and `3.0` is
  SSL 3.0 (`broken`). DTLS 1.0 is `deprecated` and DTLS 1.2 and 1.3 are `acceptable`, each by its
  own rule, not as the TLS version of the same number.
- A version joined to other words by spaces in `algorithmName` (`TLS1.2 PRF`) states no version and
  no longer makes a finding a TLS finding.
