### Fixed

- `NISTDeadline`, `DeadlinesOf` and `MigrationPriority` with `Finding.Asset` read an RSA key size stated
  only in `keyLengthCapture`. RSA 1024 is now `disallowed`; it was `approved` until 2028, inferred. RSA
  2048, 3072 and 4096 keep their years and are no longer inferred. Only a plain number counts, 1024 or
  more and a multiple of 8, on a finding that is RSA and nothing else. Other sizes, such as 512 or
  2049, other text and other algorithms give the same dates as before.
