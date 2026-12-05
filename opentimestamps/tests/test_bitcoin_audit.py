# Copyright (C) 2016-2026 The OpenTimestamps developers
#
# This file is part of python-opentimestamps.
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of python-opentimestamps including this file, may be copied,
# modified, propagated, or distributed except according to the terms contained
# in the LICENSE file.

"""Tests for reorg-aware BitcoinAudit chain/views and view-bound verification."""

import hashlib
import io
import os
import tempfile
import threading
import unittest

from bitcoin.core import (
    CBlock,
    CBlockHeader,
    CTransaction,
    CTxIn,
    CTxOut,
    COutPoint,
)
from bitcoin.core.script import CScript, OP_RETURN

from opentimestamps.core.op import OpSHA256
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, VerificationError
from opentimestamps.core.serialize import BytesSerializationContext
from opentimestamps.bitcoin import (
    BitcoinAudit,
    BitcoinAuditView,
    BitcoinAuditSnapshot,
    make_timestamp_from_block,
)


def make_header(prev_hash, merkle_root, ntime=1000, n_nonce=0):
    """Build a CBlockHeader with no proof-of-work requirement."""
    return CBlockHeader(1, prev_hash, merkle_root, ntime, 0x1D00FFFF, n_nonce)


def make_opreturn_block(digest, prev_hash, ntime, coinbase_label=b"test-coinbase"):
    """Build a one-transaction block whose OP_RETURN output embeds digest."""
    script_pubkey = CScript([OP_RETURN, digest])
    coinbase_in = CTxIn(COutPoint(), CScript([coinbase_label]), 0xFFFFFFFF)
    output = CTxOut(0, script_pubkey)
    tx = CTransaction([coinbase_in], [output])
    # Passing the zero merkle root makes CBlock derive it from the txids.
    return CBlock(1, prev_hash, b"\x00" * 32, ntime, 0x1D00FFFF, 0, [tx])


def build_linked_headers(specs, start_prev):
    """Build linked headers from (height, merkle, ntime) specs.

    Returns a dict height -> CBlockHeader; the first header links to
    start_prev.
    """
    headers = {}
    previous = start_prev
    for height, merkle, ntime in specs:
        header = make_header(previous, merkle, ntime=ntime, n_nonce=height)
        headers[height] = header
        previous = header.GetHash()
    return headers


class TestBitcoinAuditChain(unittest.TestCase):
    def setUp(self):
        self.anchor = make_header(b"\x00" * 32, b"\x10" * 32, ntime=1000)
        self.h101 = make_header(self.anchor.GetHash(), b"\x11" * 32, 1001)
        self.h102 = make_header(self.h101.GetHash(), b"\x12" * 32, 1002)

    def test_initial_state(self):
        audit = BitcoinAudit(100, self.anchor)
        self.assertEqual(audit.revision, 0)
        self.assertEqual(audit.base_height, 100)
        self.assertEqual(audit.tip_height, 100)
        self.assertIsInstance(audit.snapshot(), BitcoinAuditView)
        self.assertIsInstance(audit.snapshot(), BitcoinAuditSnapshot)

    def test_constructor_rejects_bad_arguments(self):
        with self.assertRaises(VerificationError):
            BitcoinAudit("100", self.anchor)
        with self.assertRaises(VerificationError):
            BitcoinAudit(-1, self.anchor)
        with self.assertRaises(VerificationError):
            BitcoinAudit(100, object())
        with self.assertRaises(VerificationError):
            BitcoinAudit(True, self.anchor)

    def test_replace_suffix_appends_and_bumps_revision(self):
        audit = BitcoinAudit(100, self.anchor)
        new_revision = audit.replace_suffix(0, 100, [self.h101, self.h102])
        self.assertEqual(new_revision, 1)
        self.assertEqual(audit.revision, 1)
        self.assertEqual(audit.tip_height, 102)

        view = audit.snapshot()
        self.assertEqual(view.revision, 1)
        self.assertIs(view.header_at(100), self.anchor)
        self.assertIs(view.header_at(101), self.h101)
        self.assertIs(view.header_at(102), self.h102)
        self.assertIsNone(view.header_at(99))
        self.assertIsNone(view.header_at(103))

    def test_replace_suffix_empty_headers(self):
        audit = BitcoinAudit(100, self.anchor)
        self.assertEqual(audit.replace_suffix(0, 100, []), 1)
        # Empty suffix at the current tip is a successful no-extend revision.
        self.assertEqual(audit.replace_suffix(1, 100, []), 2)
        self.assertEqual(audit.tip_height, 100)

    def test_replace_suffix_can_shorten_chain(self):
        audit = BitcoinAudit(100, self.anchor)
        audit.replace_suffix(0, 100, [self.h101, self.h102])
        # Fork back at 101: keep anchor + h101, drop h102.
        self.assertEqual(audit.replace_suffix(1, 101, []), 2)
        self.assertEqual(audit.tip_height, 101)
        view = audit.snapshot()
        self.assertIsNotNone(view.header_at(101))
        self.assertIsNone(view.header_at(102))

    def test_stale_revision_does_not_change_chain(self):
        audit = BitcoinAudit(100, self.anchor)
        audit.replace_suffix(0, 100, [self.h101])
        with self.assertRaises(VerificationError):
            audit.replace_suffix(0, 100, [self.h102])
        self.assertEqual(audit.revision, 1)
        self.assertEqual(audit.tip_height, 101)

    def test_fork_height_off_chain(self):
        audit = BitcoinAudit(100, self.anchor)
        audit.replace_suffix(0, 100, [self.h101, self.h102])
        for bad_fork in (99, 103, -1, "100", None):
            with self.assertRaises(VerificationError):
                audit.replace_suffix(1, bad_fork, [])
        self.assertEqual(audit.revision, 1)
        self.assertEqual(audit.tip_height, 102)

    def test_invalid_parameters(self):
        audit = BitcoinAudit(100, self.anchor)
        with self.assertRaises(VerificationError):
            audit.replace_suffix("0", 100, [])
        with self.assertRaises(VerificationError):
            audit.replace_suffix(0, 100, 1234)
        with self.assertRaises(VerificationError):
            audit.replace_suffix(0, 100, [object()])
        with self.assertRaises(VerificationError):
            audit.replace_suffix(0, 100, [b"not a header"])
        self.assertEqual(audit.revision, 0)
        self.assertEqual(audit.tip_height, 100)

    def test_broken_header_links_rejected_atomically(self):
        audit = BitcoinAudit(100, self.anchor)

        wrong_first = make_header(b"\x99" * 32, b"\x11" * 32, 1001)
        with self.assertRaises(VerificationError):
            audit.replace_suffix(0, 100, [wrong_first])
        self.assertEqual(audit.revision, 0)
        self.assertEqual(audit.tip_height, 100)

        # First link is fine; the link between appended headers is broken.
        broken_second = make_header(b"\x88" * 32, b"\x12" * 32, 1002)
        with self.assertRaises(VerificationError):
            audit.replace_suffix(0, 100, [self.h101, broken_second])
        self.assertEqual(audit.revision, 0)
        self.assertEqual(audit.tip_height, 100)

    def test_generator_headers_accepted(self):
        audit = BitcoinAudit(100, self.anchor)

        def headers():
            yield self.h101
            yield self.h102

        self.assertEqual(audit.replace_suffix(0, 100, headers()), 1)
        self.assertEqual(audit.tip_height, 102)

    def test_concurrent_same_revision_single_winner(self):
        audit = BitcoinAudit(0, make_header(b"\x00" * 32, b"\x00" * 32, ntime=1))
        n_threads = 16
        barrier = threading.Barrier(n_threads)
        outcomes = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            try:
                new_rev = audit.replace_suffix(0, 0, [])
                with lock:
                    outcomes.append(("won", new_rev))
            except VerificationError:
                with lock:
                    outcomes.append(("lost", None))

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        winners = [rev for kind, rev in outcomes if kind == "won"]
        self.assertEqual(winners, [1])
        self.assertEqual(len(outcomes), n_threads)
        self.assertEqual(audit.revision, 1)


class TestBitcoinAuditWatch(unittest.TestCase):
    def setUp(self):
        self.audit = BitcoinAudit(0, make_header(b"\x00" * 32, b"\x00" * 32))
        self.content = b"the file watched by the audit\n"
        self.digest = hashlib.sha256(self.content).digest()
        self.proof = DetachedTimestampFile.from_fd(
            OpSHA256(), io.BytesIO(self.content))

    def test_watch_bytes_stream_and_snapshot(self):
        self.audit.watch("doc", self.proof, io.BytesIO(self.content))
        view = self.audit.snapshot()
        self.assertIn("doc", view.keys())
        self.assertIs(view.proof("doc"), self.proof)

    def test_watch_real_file_fd_and_serialized_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "data.bin")
            with open(path, "wb") as fd:
                fd.write(self.content)

            # A proof carrying an attestation is serializable (a bare
            # from_fd timestamp has no ops/attestations and can't be).
            stamp = Timestamp(self.digest)
            stamp.attestations.add(BitcoinBlockHeaderAttestation(0))
            provable_proof = DetachedTimestampFile(OpSHA256(), stamp)
            ctx = BytesSerializationContext()
            provable_proof.serialize(ctx)
            ots_bytes = ctx.getbytes()

            with open(path, "rb") as fd:
                self.audit.watch("file-key", ots_bytes, fd)

        view = self.audit.snapshot()
        self.assertEqual(view.keys(), ("file-key",))
        # The registered proof is a freshly deserialized DetachedTimestampFile.
        self.assertIsInstance(view.proof("file-key"), DetachedTimestampFile)
        self.assertEqual(view.proof("file-key").file_digest, self.digest)

    def test_watch_rewinds_seekable_fd(self):
        # A BytesIO advanced past the start is still read from the beginning.
        fd = io.BytesIO(self.content)
        fd.read(5)
        self.audit.watch("doc", self.proof, fd)
        self.assertIn("doc", self.audit.snapshot().keys())

    def test_invalid_key(self):
        for bad_key in ("", None, 1, 1.5, b"bytes-key"):
            with self.assertRaises(VerificationError):
                self.audit.watch(bad_key, self.proof, io.BytesIO(self.content))
        self.assertEqual(self.audit.snapshot().keys(), ())

    def test_duplicate_key_rejected(self):
        self.audit.watch("doc", self.proof, io.BytesIO(self.content))
        with self.assertRaises(VerificationError):
            self.audit.watch("doc", self.proof, io.BytesIO(self.content))
        self.assertEqual(len(self.audit.snapshot().keys()), 1)

    def test_invalid_proof(self):
        with self.assertRaises(VerificationError):
            self.audit.watch("doc", b"not a detached timestamp", io.BytesIO(self.content))
        with self.assertRaises(VerificationError):
            self.audit.watch("doc", object(), io.BytesIO(self.content))
        self.assertEqual(self.audit.snapshot().keys(), ())

    def test_digest_mismatch_not_registered(self):
        with self.assertRaises(VerificationError):
            self.audit.watch("doc", self.proof, io.BytesIO(b"different contents"))
        self.assertEqual(self.audit.snapshot().keys(), ())
        with self.assertRaises(KeyError):
            self.audit.snapshot().depth("doc")

    def test_read_failure_not_registered(self):
        class BrokenFD:
            def seek(self, offset=0, whence=0):
                raise OSError("seek unsupported")

            def read(self, size=-1):
                raise OSError("read failed")

        with self.assertRaises(VerificationError):
            self.audit.watch("doc", self.proof, BrokenFD())
        self.assertEqual(self.audit.snapshot().keys(), ())

    def test_non_stream_fd_rejected(self):
        with self.assertRaises(VerificationError):
            self.audit.watch("doc", self.proof, "not a stream")
        with self.assertRaises(VerificationError):
            self.audit.watch("doc", self.proof, None)


class TestBitcoinAuditDepth(unittest.TestCase):
    def _audit_with_chain(self, specs, anchor_prev=b"\x00" * 32):
        anchor_height = specs[0][0]
        anchor_merkle = specs[0][1]
        anchor = make_header(anchor_prev, anchor_merkle, ntime=1000 + anchor_height)
        audit = BitcoinAudit(anchor_height, anchor)
        headers = build_linked_headers(specs[1:], anchor.GetHash())
        audit.replace_suffix(0, anchor_height,
                             [headers[h] for h, _, _ in specs[1:]])
        return audit

    def test_depth_confirmations_and_max(self):
        content = b"depth test file"
        digest = hashlib.sha256(content).digest()
        # The proof root node is the file digest; attach two Bitcoin
        # attestations whose same-height headers carry that same merkle root.
        proof_stamp = Timestamp(digest)
        proof_stamp.attestations.add(BitcoinBlockHeaderAttestation(101))
        proof_stamp.attestations.add(BitcoinBlockHeaderAttestation(104))
        proof = DetachedTimestampFile(OpSHA256(), proof_stamp)

        specs = [
            (100, b"\x00" * 32, 1000),
            (101, digest, 1001),
            (102, b"\x32" * 32, 1002),
            (103, b"\x33" * 32, 1003),
            (104, digest, 1004),
            (105, b"\x35" * 32, 1005),
        ]
        audit = self._audit_with_chain(specs)
        audit.watch("multi", proof, io.BytesIO(content))
        view = audit.snapshot()
        # matches at 101 -> 105-101+1 = 5; at 104 -> 2; max is 5.
        self.assertEqual(view.depth("multi"), 5)

    def test_depth_no_match_returns_zero(self):
        content = b"unmatched file"
        digest = hashlib.sha256(content).digest()
        proof_stamp = Timestamp(digest)
        proof_stamp.attestations.add(BitcoinBlockHeaderAttestation(103))
        proof = DetachedTimestampFile(OpSHA256(), proof_stamp)

        specs = [
            (100, b"\x00" * 32, 1000),
            (101, b"\x11" * 32, 1001),
            (102, b"\x12" * 32, 1002),
            (103, b"\x99" * 32, 1003),
        ]
        audit = self._audit_with_chain(specs)
        audit.watch("missing-match", proof, io.BytesIO(content))
        view = audit.snapshot()
        self.assertEqual(view.depth("missing-match"), 0)

    def test_depth_unknown_key_raises_keyerror(self):
        view = BitcoinAudit(0, make_header(b"\x00" * 32, b"\x00" * 32)).snapshot()
        with self.assertRaises(KeyError):
            view.depth("nope")

    def test_depth_from_real_block_proof(self):
        content = b"embedded in a synthetic block\n"
        file_digest = hashlib.sha256(content).digest()

        h100 = make_header(b"\x00" * 32, b"\x10" * 32, 1000)
        h101 = make_header(h100.GetHash(), b"\x11" * 32, 1001)
        h102 = make_header(h101.GetHash(), b"\x12" * 32, 1002)
        block103 = make_opreturn_block(file_digest, h102.GetHash(), 1003)
        h103 = block103.get_header()
        h104 = make_header(h103.GetHash(), b"\x14" * 32, 1004)
        h105 = make_header(h104.GetHash(), b"\x15" * 32, 1005)

        audit = BitcoinAudit(100, h100)
        audit.replace_suffix(0, 100, [h101, h102, h103, h104, h105])

        timestamp = make_timestamp_from_block(file_digest, block103, 103)
        proof = DetachedTimestampFile(OpSHA256(), timestamp)
        audit.watch("block-doc", proof, io.BytesIO(content))

        view = audit.snapshot()
        self.assertEqual(view.revision, 1)
        self.assertEqual(view.depth("block-doc"), 3)

    def test_old_view_survives_reorg_and_proof_mutation(self):
        content = b"reorg pinning file\n"
        digest = hashlib.sha256(content).digest()

        h100 = make_header(b"\x00" * 32, b"\x10" * 32, 1000)
        h101 = make_header(h100.GetHash(), b"\x11" * 32, 1001)
        h102 = make_header(h101.GetHash(), b"\x12" * 32, 1002)
        block103 = make_opreturn_block(digest, h102.GetHash(), 1003)
        h103 = block103.get_header()
        h104 = make_header(h103.GetHash(), b"\x14" * 32, 1004)
        h105 = make_header(h104.GetHash(), b"\x15" * 32, 1005)

        audit = BitcoinAudit(100, h100)
        audit.replace_suffix(0, 100, [h101, h102, h103, h104, h105])
        timestamp = make_timestamp_from_block(digest, block103, 103)
        proof = DetachedTimestampFile(OpSHA256(), timestamp)
        audit.watch("doc", proof, io.BytesIO(content))

        old_view = audit.snapshot()
        self.assertEqual(old_view.depth("doc"), 3)

        # Reorg forks at 102 with a different block at height 103.
        alt_block103 = make_opreturn_block(digest, h102.GetHash(), 1003,
                                           coinbase_label=b"alt-coinbase")
        alt_h103 = alt_block103.get_header()
        alt_h104 = make_header(alt_h103.GetHash(), b"\x24" * 32, 1104)
        alt_h105 = make_header(alt_h104.GetHash(), b"\x25" * 32, 1105)
        self.assertNotEqual(alt_h103.GetHash(), h103.GetHash())

        audit.replace_suffix(1, 102, [alt_h103, alt_h104, alt_h105])
        new_view = audit.snapshot()

        # New chain invalidates the old proof; the old view stays frozen.
        self.assertEqual(new_view.revision, 2)
        self.assertEqual(new_view.depth("doc"), 0)
        self.assertEqual(old_view.revision, 1)
        self.assertEqual(old_view.depth("doc"), 3)
        self.assertEqual(old_view.header_at(103).GetHash(), h103.GetHash())
        self.assertEqual(new_view.header_at(103).GetHash(), alt_h103.GetHash())

        # Mutating the registered proof after the old snapshot cannot change it.
        proof.timestamp.attestations.add(BitcoinBlockHeaderAttestation(105))
        self.assertEqual(old_view.depth("doc"), 3)
        # A fresh snapshot picks the mutation up (root msg is the file digest,
        # which does not equal h105's merkle here, so depth stays 0 on new chain).
        self.assertEqual(audit.snapshot().depth("doc"), 0)


class TestViewBoundGenerationAndVerification(unittest.TestCase):
    def setUp(self):
        self.content = b"view-bound generation file\n"
        self.digest = hashlib.sha256(self.content).digest()

        self.h0 = make_header(b"\x00" * 32, b"\x00" * 32, ntime=1)
        self.h1 = make_header(self.h0.GetHash(), b"\x01" * 32, ntime=2)
        self.block2 = make_opreturn_block(self.digest, self.h1.GetHash(), ntime=3)
        self.h2 = self.block2.get_header()
        self.h3 = make_header(self.h2.GetHash(), b"\x03" * 32, ntime=4)

        self.audit = BitcoinAudit(0, self.h0)
        self.audit.replace_suffix(0, 0, [self.h1, self.h2, self.h3])
        self.view = self.audit.snapshot()
        self.attestation = BitcoinBlockHeaderAttestation(2)

    def test_make_timestamp_with_matching_view(self):
        stamp = make_timestamp_from_block(self.digest, self.block2, 2, view=self.view)
        self.assertIsNotNone(stamp)
        node_msg, attestation = tuple(stamp.all_attestations())[0]
        self.assertEqual(node_msg, self.h2.hashMerkleRoot)
        self.assertEqual(attestation.height, 2)

    def test_make_timestamp_view_hash_mismatch(self):
        # A validly linked alternative chain that pins a different header at 2.
        alt_block2 = make_opreturn_block(self.digest, self.h1.GetHash(), ntime=99)
        alt_h2 = alt_block2.get_header()
        alt_h3 = make_header(alt_h2.GetHash(), b"\x03" * 32, ntime=4)
        other = BitcoinAudit(0, self.h0)
        other.replace_suffix(0, 0, [self.h1, alt_h2, alt_h3])
        wrong_view = other.snapshot()
        with self.assertRaises(VerificationError):
            make_timestamp_from_block(self.digest, self.block2, 2, view=wrong_view)

    def test_make_timestamp_view_missing_height(self):
        with self.assertRaises(VerificationError):
            make_timestamp_from_block(self.digest, self.block2, 99, view=self.view)

    def test_make_timestamp_wrong_view_type(self):
        for bad_view in (object(), 42, "view", None):
            if bad_view is None:
                continue
            with self.assertRaises(VerificationError):
                make_timestamp_from_block(self.digest, self.block2, 2, view=bad_view)

    def test_make_timestamp_without_view_unchanged(self):
        stamp = make_timestamp_from_block(self.digest, self.block2, 2)
        self.assertIsNotNone(stamp)
        # Digest absent still returns None, as before.
        self.assertIsNone(make_timestamp_from_block(b"not embedded", self.block2, 2))

    def test_attestation_verify_with_matching_view(self):
        n_time = self.attestation.verify_against_blockheader(
            self.h2.hashMerkleRoot, self.block2, view=self.view)
        self.assertEqual(n_time, self.block2.nTime)

    def test_attestation_verify_header_keyword_alias(self):
        # The spec spells the argument `header`; both keyword names work.
        n_time = self.attestation.verify_against_blockheader(
            digest=self.h2.hashMerkleRoot, header=self.block2, view=self.view)
        self.assertEqual(n_time, self.block2.nTime)
        n_time = self.attestation.verify_against_blockheader(
            digest=self.h2.hashMerkleRoot, block_header=self.block2)
        self.assertEqual(n_time, self.block2.nTime)

    def test_attestation_verify_view_hash_mismatch(self):
        # A header with the right merkle root for the legacy check but the
        # wrong header hash at height 2 is rejected by the view binding.
        different_header_same_merkle = CBlockHeader(
            self.h2.nVersion, self.h2.hashPrevBlock, self.h2.hashMerkleRoot,
            self.h2.nTime + 1, self.h2.nBits, self.h2.nNonce)
        with self.assertRaises(VerificationError):
            self.attestation.verify_against_blockheader(
                self.h2.hashMerkleRoot, different_header_same_merkle, view=self.view)

    def test_attestation_verify_view_missing_height(self):
        att99 = BitcoinBlockHeaderAttestation(99)
        with self.assertRaises(VerificationError):
            att99.verify_against_blockheader(b"\x00" * 32, self.h0, view=self.view)

    def test_attestation_verify_wrong_view_type(self):
        for bad_view in (object(), 42, "view"):
            with self.assertRaises(VerificationError):
                self.attestation.verify_against_blockheader(
                    self.h2.hashMerkleRoot, self.block2, view=bad_view)

    def test_attestation_verify_without_view_legacy_rules(self):
        n_time = self.attestation.verify_against_blockheader(
            self.h2.hashMerkleRoot, self.block2)
        self.assertEqual(n_time, self.block2.nTime)
        with self.assertRaises(VerificationError):
            self.attestation.verify_against_blockheader(
                b"\x00" * 32, self.block2)
        with self.assertRaises(VerificationError):
            self.attestation.verify_against_blockheader(
                b"\x00" * 16, self.block2)

    def test_end_to_end_reorg_generate_and_verify_on_both_chains(self):
        # Original chain proof and registration.
        original_stamp = make_timestamp_from_block(
            self.digest, self.block2, 2, view=self.view)
        original_root, original_att = tuple(original_stamp.all_attestations())[0]
        self.assertEqual(original_root, self.h2.hashMerkleRoot)

        proof = DetachedTimestampFile(OpSHA256(), original_stamp)
        self.audit.watch("doc", proof, io.BytesIO(self.content))
        old_view = self.audit.snapshot()
        self.assertEqual(old_view.depth("doc"), 2)  # tip height 3 - 2 + 1

        # Reorg at height 1: keep h0/h1, replace height 2 with an alt block.
        alt_block2 = make_opreturn_block(
            self.digest, self.h1.GetHash(), ntime=22,
            coinbase_label=b"reorg-alt-coinbase")
        alt_h2 = alt_block2.get_header()
        alt_h3 = make_header(alt_h2.GetHash(), b"\x03" * 32, ntime=24)
        self.audit.replace_suffix(1, 1, [alt_h2, alt_h3])
        new_view = self.audit.snapshot()

        # Generation and verification follow the new chain.
        alt_stamp = make_timestamp_from_block(
            self.digest, alt_block2, 2, view=new_view)
        alt_root, _ = tuple(alt_stamp.all_attestations())[0]
        self.assertEqual(alt_root, alt_h2.hashMerkleRoot)
        self.assertEqual(
            BitcoinBlockHeaderAttestation(2).verify_against_blockheader(
                alt_root, alt_block2, view=new_view),
            alt_block2.nTime)
        self.assertEqual(new_view.depth("doc"), 0)

        # The old chain conclusion remains re-checkable through the old view.
        self.assertEqual(
            original_att.verify_against_blockheader(
                original_root, self.block2, view=old_view),
            self.block2.nTime)
        self.assertEqual(old_view.depth("doc"), 2)
        with self.assertRaises(VerificationError):
            original_att.verify_against_blockheader(
                original_root, self.block2, view=new_view)


if __name__ == "__main__":
    unittest.main()
