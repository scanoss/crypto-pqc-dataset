### Added

- Static RSA cipher suites (`TLS_RSA_WITH_*`, `TLS_RSA_PSK_WITH_*`, `AES128-GCM-SHA256`, `kRSA`) are
  `deprecated` for their lack of forward secrecy (RFC 9325 Sec. 4.1), reported as the `static-rsa`
  component. They were `unassessed`; a suite already broken stays broken.
