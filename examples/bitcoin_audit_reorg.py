#!/usr/bin/env python3
"""Reorg-aware Bitcoin audit: register, replace the chain, generate, verify.

This self-contained example builds synthetic block headers and blocks (no
network, and no proof-of-work is checked: the caller is responsible for PoW).
It demonstrates the full workflow from the task specification:

  1. Start a BitcoinAudit from one trusted header (revision 0).
  2. Register a watched file with its DetachedTimestampFile proof.
  3. Extend / reorganize the header chain with compare-and-swap revisions.
  4. Take immutable snapshots and read confirmation depths.
  5. Generate a timestamp from a block bound to a snapshot view.
  6. Verify a BitcoinBlockHeaderAttestation against a header with a view.
  7. After a reorg, use the new chain while the old snapshot still re-checks
     the old conclusion.

Run from a checkout:

    python3 examples/bitcoin_audit_reorg.py
"""

import hashlib
import io
import os
import sys

# Allow running directly from a source checkout without installing the package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bitcoin.core import CBlock, CBlockHeader, CTransaction, CTxIn, CTxOut, COutPoint
from bitcoin.core.script import CScript, OP_RETURN

from opentimestamps.core.op import OpSHA256
from opentimestamps.core.timestamp import DetachedTimestampFile
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, VerificationError
from opentimestamps.bitcoin import BitcoinAudit, make_timestamp_from_block


def header(prev_hash, merkle_root, ntime, nonce=0):
    """A block header; PoW validity is deliberately not checked here."""
    return CBlockHeader(1, prev_hash, merkle_root, ntime, 0x1D00FFFF, nonce)


def block_embedding(digest, prev_hash, ntime, label=b"example"):
    """A real one-transaction block with `digest` in an OP_RETURN output."""
    tx = CTransaction(
        [CTxIn(COutPoint(), CScript([label]), 0xFFFFFFFF)],
        [CTxOut(0, CScript([OP_RETURN, digest]))],
    )
    # Zero merkle root -> CBlock computes it from the single txid.
    return CBlock(1, prev_hash, b"\x00" * 32, ntime, 0x1D00FFFF, 0, [tx])


def main():
    # ------------------------------------------------------------------
    # Chain A: heights 100..105, with the timestamped block at height 103.
    # ------------------------------------------------------------------
    h100 = header(b"\x00" * 32, b"\x10" * 32, ntime=1_700_000_100)
    h101 = header(h100.GetHash(), b"\x11" * 32, ntime=1_700_000_101)
    h102 = header(h101.GetHash(), b"\x12" * 32, ntime=1_700_000_102)

    file_bytes = b"contract-v1.pdf contents (simulated)\n"
    file_digest = hashlib.sha256(file_bytes).digest()

    b103 = block_embedding(file_digest, h102.GetHash(), ntime=1_700_000_103)
    h103 = b103.get_header()
    h104 = header(h103.GetHash(), b"\x14" * 32, ntime=1_700_000_104)
    h105 = header(h104.GetHash(), b"\x15" * 32, ntime=1_700_000_105)

    # 1) Start the audit from the trusted anchor header; revision is 0.
    audit = BitcoinAudit(height=100, header=h100)
    revision = audit.replace_suffix(
        revision=0,
        fork_height=100,                 # keep the anchor and everything after
        headers=[h101, h102, h103, h104, h105],
    )
    print(f"[chain] initial chain installed; new revision = {revision}")

    # 2) Build the OTS proof for the watched file from the block, then register
    #    it. watch() hashes the fd with the proof's file hash op and requires
    #    the digest to match; failures raise VerificationError and do not
    #    register the key.
    timestamp = make_timestamp_from_block(file_digest, b103, blockheight=103)
    proof = DetachedTimestampFile(OpSHA256(), timestamp)
    audit.watch(key="contract-v1", proof=proof, fd=io.BytesIO(file_bytes))
    print("[watch] registered key 'contract-v1' after digest check")

    # 3) Snapshot the chain + registrations at one instant.
    view = audit.snapshot()
    print(f"[view] snapshot revision={view.revision}, tip={view.tip_height}")
    print(f"[depth] contract-v1 confirmations on chain A = {view.depth('contract-v1')}"
          f"  (tip {view.tip_height} - proof height 103 + 1)")

    # 4) Verification against the pinned view: the supplied header must be the
    #    exact header pinned at the attestation height, and the digest must be
    #    its merkle root. Returns the block time.
    attestation = BitcoinBlockHeaderAttestation(103)
    block_time = attestation.verify_against_blockheader(
        digest=h103.hashMerkleRoot, header=b103, view=view)
    print(f"[verify] chain A header at 103 verified; block nTime={block_time}")

    # Generating a fresh proof for the same block is also view-bound.
    stamp = make_timestamp_from_block(file_digest, b103, 103, view=view)
    root_msg, root_attestation = tuple(stamp.all_attestations())[0]
    print(f"[generate] proof root={root_msg.hex()[:16]}... "
          f"attestation height={root_attestation.height}")

    # ------------------------------------------------------------------
    # Reorg: an alternative chain forks at height 102 and replaces 103..105.
    # ------------------------------------------------------------------
    alt_b103 = block_embedding(file_digest, h102.GetHash(),
                               ntime=1_700_000_203, label=b"alt-chain")
    alt_h103 = alt_b103.get_header()
    alt_h104 = header(alt_h103.GetHash(), b"\x24" * 32, ntime=1_700_000_204)
    alt_h105 = header(alt_h104.GetHash(), b"\x25" * 32, ntime=1_700_000_205)

    new_revision = audit.replace_suffix(
        revision=view.revision,        # CAS token: the revision we based on
        fork_height=102,               # keep heights <= 102 from chain A
        headers=[alt_h103, alt_h104, alt_h105],
    )
    print(f"[reorg] suffix replaced; new revision = {new_revision}")

    new_view = audit.snapshot()
    print(f"[view] new snapshot revision={new_view.revision}, "
          f"depth on chain B = {new_view.depth('contract-v1')}")

    # Generation and verification now follow chain B.
    alt_stamp = make_timestamp_from_block(
        file_digest, alt_b103, 103, view=new_view)
    alt_root, _ = tuple(alt_stamp.all_attestations())[0]
    alt_time = BitcoinBlockHeaderAttestation(103).verify_against_blockheader(
        alt_root, alt_b103, view=new_view)
    print(f"[verify] chain B header at 103 verified; block nTime={alt_time}")

    # The old view is immutable: the chain-A conclusion is still re-checkable.
    old_time = attestation.verify_against_blockheader(
        h103.hashMerkleRoot, b103, view=view)
    print(f"[review] old view still re-checks chain A at 103; nTime={old_time}; "
          f"old depth={view.depth('contract-v1')}")

    # The original chain-A header is rejected by the new view.
    try:
        attestation.verify_against_blockheader(h103.hashMerkleRoot, b103, view=new_view)
    except VerificationError as exc:
        print(f"[review] new view rejects old chain-A header as expected: {exc}")

    # Stale revision / off-chain fork failures leave state untouched.
    before = (audit.revision, audit.tip_height)
    try:
        audit.replace_suffix(revision=0, fork_height=102, headers=[])
    except VerificationError as exc:
        print(f"[cas] stale revision rejected as expected: {exc}")
    assert (audit.revision, audit.tip_height) == before
    print("[done] usage demonstration completed successfully")


if __name__ == "__main__":
    main()
