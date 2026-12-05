# python-opentimestamps release notes

## Unreleased

* `Timestamp.merge(other, atomic=True)` merges proofs all-or-nothing:
  the other timestamp is fully validated first (same root message, no
  cycles, every child message matching the op on its parent's message),
  and any `TypeError`/`ValueError` leaves both timestamps unchanged.
  Previously a failing merge could leave partial changes - extra
  attestations - in the target. Attestations on the same operation path
  are unioned and re-merging is idempotent. Omitting `atomic` or passing
  `False` preserves the previous behavior exactly.
* `RemoteCalendar.get_timestamp(commitment, timeout=None, *,
  merge_into=None)` can now update an existing proof in place: the
  calendar proof is merged into every node whose message is the
  commitment and whose `PendingAttestation` URI is exactly the
  calendar's URL, and `merge_into` itself is returned. A non-`Timestamp`
  `merge_into` raises `ValueError` before any request, and no matching
  node raises `KeyError`.
* Atomic merges and calendar updates on the same timestamp are
  serialized against each other, and `Timestamp.all_attestations()` and
  `Timestamp.serialize()` (including via
  `DetachedTimestampFile.serialize()`) always observe a single
  consistent version of the tree without blocking concurrent merges
  while writing.
* `GitTreeTimestamper` now accepts `bind_paths=True`. With path binding enabled
  the root commits to both file contents and their paths relative to the tree
  root: identical trees produce the same root regardless of the cache used,
  while merely moving a file changes the root. The new
  `GitTreeTimestamper.export_path(path)` method exports a self-contained
  `(ots, proof)` pair for a single regular git blob, and
  `DetachedTimestampFile.verify_git_path(path, fd, proof, root)` verifies that
  blob against an independently obtained 32-byte trusted root without access to
  the repository. The exported artifacts contain no other file's contents or
  paths. Path binding requires the default SHA256 hash ops; omitting
  `bind_paths` or passing `False` preserves the previous behavior exactly.

## v0.5.0

### Security Related Changes

* Redirects from remote calendars are now only followed to the same host, with
  http or https. Previously any redirect was followed, even to non-http
  protocols such as `file:`.
* URL whitelist handling fixed; previously the whitelist could be bypassed.
* Repeated ops after a fork are no longer silently ignored, and will now raise
  a `DeserializationError`.
* Variable int lengths are now bounded to 63 bits, and block heights are
  bounded to 32 bits. Otherwise `DeserializationError` was raised.

### Other Changes

* Python 3.11 or later is now required.
* Oversized responses from remote calendars now raise a specific error rather
  than being silently truncated.
* RIPEMD160 now works on recent Python versions that left it out.
* Using KECCAK256 as a file hash op now raises a proper error message.
* Removed incomplete `TimestampLog` feature.

## v0.4.5

* Fix broken upload on pypi

## v0.4.4

* Update requirements to mark python-bitcoinlib v0.12.x as compatible.

v0.12.x has breaking changes. But they don't affect us.

## v0.4.3

* Replaced pysha3 dependency with pycryptodomex. The former was not compatible
  with Python 3.11

## v0.4.2

* Latest python-bitcoinlib marked as compatible; no other changes.

## v0.4.1

* Latest python-bitcoinlib marked as compatible; no other changes.


## v0.4.0

* Breaking change: Timestamp equality comparison now also checks attestations,
  not just operations.
* Fixed issues with timestamp less than/greater than comparisons, (e.g. `ts1 < ts2`)
* Fixed `str_tree()` crash


## v0.3.0

* New calendar server! Thanks to Vincent Cloutier from Catallaxy.
* URL handling in calendar code now handles tailing slashes.
* New attestation: `LitecoinBlockHeaderAttestation`.


## v0.2.1

Fixed `make_timestamp_from_block()` w/ blocks containing segwit transactions.


## v0.2.0.1

Actually get that right...


## v0.2.0

`python-bitcoinlib` version required bumped to 0.9.0 for segwit compatibility.


## v0.1.0

Initial release.
