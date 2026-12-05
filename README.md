# python-opentimestamps

Python3 library for creating and verifying OpenTimestamps proofs.

## Installation

From the PyPi repository:

    pip3 install opentimestamps

## Structure

Similar to the author's `python-bitcoinlib`, the codebase is split between the
consensus-critical `opentimestamps.core.*` modules, and the
non-consensus-critical `opentimestamps.*` modules. The distinction between the
two is whether or not changes to that code are likely to lead to permanent
incompatibilities between versions that could lead to timestamp validation
returning inconsistent results between versions.

## Unit tests

    python3 -m unittest discover -v

## Merging proofs and upgrading from calendars

Two proofs for the same message can be combined into one. With
`atomic=True` the merge is all-or-nothing: the other proof is validated
first, and any error leaves both proofs unchanged. Attestations on the
same operation path are unioned, so merging the same proof again adds
nothing:

```python
from opentimestamps.core.serialize import BytesDeserializationContext
from opentimestamps.core.timestamp import Timestamp

other = Timestamp.deserialize(BytesDeserializationContext(other_bytes), digest)
detached.timestamp.merge(other, atomic=True)   # returns None
```

A proof that still has pending attestations can be upgraded straight
from its calendar with `merge_into`: every node whose message is the
commitment and whose `PendingAttestation` URI is exactly the calendar's
URL receives the calendar proof, atomically:

```python
from opentimestamps.calendar import RemoteCalendar

calendar = RemoteCalendar('https://a.pool.opentimestamps.org')
calendar.get_timestamp(commitment, merge_into=detached.timestamp)  # returns detached.timestamp
```

Both operations are serialized against each other on the same timestamp,
and `all_attestations()` and `serialize()` always observe a single
consistent version of the tree, even while another thread merges.

## Git tree path proofs

`GitTreeTimestamper(tree, bind_paths=True)` binds both file contents and their
paths into the timestamp root, so a single file can be handed to a reviewer who
only has a trusted 32-byte root, without giving away the rest of the tree.

Exporting a proof for one blob (the root needs at least one attestation):

```python
import dbm
from opentimestamps.core.git import GitTreeTimestamper
from opentimestamps.core.notary import PendingAttestation

stamper = GitTreeTimestamper(tree, db=dbm.open('cache.dbm', 'c'), bind_paths=True)
stamper.timestamp.attestations.add(PendingAttestation('https://example.com'))

root = stamper.timestamp.msg          # the 32-byte root to share out-of-band
ots, proof = stamper.export_path('docs/spec.txt')   # two byte strings
```

Verifying it later, outside the repository:

```python
from opentimestamps.core.serialize import BytesDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile

detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(ots))
with open('spec.txt', 'rb') as fd:
    detached.verify_git_path('docs/spec.txt', fd, proof, root)  # None on success
```

The check raises `opentimestamps.core.notary.VerificationError` if the file
contents, the path, the ots, or the proof don't match the trusted root. Neither
the ots nor the proof contains any other file's contents or path in plaintext.

## SSL Root Certificates

On some MacOS setups SSL certificates may be missing. The following commands
could be of use to resolve this error (the below example assumes a user is
running Python "3.7", and is using Certifi package):

```
cd /Applications/Python\ 3.7
Install\ Certificates.command
```

