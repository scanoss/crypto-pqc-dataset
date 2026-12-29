### Added

- TLS cipher suite names (IANA and OpenSSL forms) are classified through their components: a
  quantum-vulnerable key exchange makes a suite `vulnerable`, and a TLS 1.3 suite names no key
  exchange, so it is `unassessed` unless another entry of the finding states one.
- In a TLS finding, a cipher or hash alone (`AES-128-GCM`) is `unassessed` like a TLS 1.3 suite,
  not `not_applicable`, unless another entry states the key exchange.
- A TLS finding is read as one list of entries from all its fields, including lists written as code
  and rustls suite names, and judged by its worst entry on both axes. Results for TLS findings change,
  mostly stricter (a PSK suite becomes `not_applicable`, a suite's MAC hash is judged as a keyed
  use); other findings, including other `protocolType`s, read as before.
