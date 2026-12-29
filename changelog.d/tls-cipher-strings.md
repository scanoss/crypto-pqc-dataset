### Added

- A cipher-list keyword that names a key exchange or authentication (`kRSA`, `EECDH+AESGCM`) reads
  as that family; keywords such as `HIGH` stay `unassessed`, and an entry the list switches off
  (`!RC4`, `-RC4`) is skipped. The RFC 8998 SM suites (`TLS_SM4_GCM_SM3`) are read too.
