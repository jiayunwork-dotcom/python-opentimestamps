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

## Reorg-aware Bitcoin audit

`opentimestamps.bitcoin.BitcoinAudit` keeps a versioned chain of trusted
`CBlockHeader` objects and binds watched `DetachedTimestampFile` proofs to
immutable snapshots. After a Bitcoin reorganization the audit moves to the new
chain with an optimistic revision token, while every old snapshot still re-checks
the old chain's conclusions.

```python
import hashlib, io
from bitcoin.core import CBlockHeader
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.timestamp import DetachedTimestampFile
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.bitcoin import BitcoinAudit, make_timestamp_from_block

# 1) Start from one trusted header; the chain revision is 0.
audit = BitcoinAudit(height=100, header=trusted_header_at_100)

# 2) Replace the suffix after fork_height (inclusive) with a linked header
#    sequence (may be empty). Each header's hashPrevBlock must match the
#    previous header's hash; proof-of-work is the caller's responsibility.
#    Returns the new revision; stale revisions / bad forks raise
#    VerificationError without touching the chain or revision.
revision = audit.replace_suffix(revision=0, fork_height=100, headers=[h101, h102, ...])

# 3) Register a timestamped file. `proof` is the DetachedTimestampFile (or its
#    serialized .ots bytes); fd is the file's binary stream at the start.
#    The stream digest must equal proof.file_digest.
file_bytes = open('contract.pdf', 'rb').read()
proof = DetachedTimestampFile(OpSHA256(), timestamp_from_contract)  # from a .ots
audit.watch(key='contract.pdf', proof=proof, fd=io.BytesIO(file_bytes))

# 4) Pin the chain and registrations at one instant.
view = audit.snapshot()
view.revision                 # chain revision at snapshot time
view.depth('contract.pdf')     # max confirmations of matching Bitcoin proofs;
                               # tip_height - attestation_height + 1; 0 if none;
                               # KeyError for an unknown key.
```

Generation and verification can be bound to a snapshot. When `view` is given,
the supplied block/header hash at the relevant height must equal the header
pinned in the view at that height; a missing height, a hash mismatch, or a
non-snapshot `view` raises `VerificationError`. Omitting `view` keeps the
original behavior:

```python
# Generate a proof from a block only if the block belongs to the pinned chain.
stamp = make_timestamp_from_block(digest, block, blockheight=103, view=view)

# Verify an attestation against the supplied header, additionally binding it
# to the snapshot's header at the attestation height.
attestation = BitcoinBlockHeaderAttestation(103)
block_time = attestation.verify_against_blockheader(digest, header, view=view)
```

After a reorg, install the alternative suffix with the current revision and take
a new snapshot; the old `view` is unaffected by later replacements, proof
mutation, or new registrations and never blocks `replace_suffix`. `view.depth`
uses a frozen index extracted at snapshot time, so queries neither re-read
watched files nor walk the original timestamp trees. Concurrent replacements
against the same revision have at most one winner. A complete runnable
walkthrough with synthetic headers is at
`examples/bitcoin_audit_reorg.py`.

## SSL Root Certificates

On some MacOS setups SSL certificates may be missing. The following commands
could be of use to resolve this error (the below example assumes a user is
running Python "3.7", and is using Certifi package):

```
cd /Applications/Python\ 3.7
Install\ Certificates.command
```

