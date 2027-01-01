### Fixed

- `NISTDeadline`, `DeadlinesOf` and `MigrationPriority` with `Finding.Asset` read the key size in
  `keyLengthCapture` when it is a plain number of bits. RSA 1024 stated only there is now `disallowed`;
  it was `approved` until 2028, inferred. RSA of 2048 bits or more keeps its years and is no longer
  inferred. Other text in that key still leaves the size unknown.
