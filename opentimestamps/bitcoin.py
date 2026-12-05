# Copyright (C) 2016-2018 The OpenTimestamps developers
#
# This file is part of python-opentimestamps.
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of python-opentimestamps including this file, may be copied,
# modified, propagated, or distributed except according to the terms contained
# in the LICENSE file.

"""Bitcoin block timestamp creation and reorg-aware chain auditing

``make_timestamp_from_block`` builds an OpenTimestamps proof for a digest
embedded in a Bitcoin block. ``BitcoinAudit`` keeps a trusted, versioned chain
of ``CBlockHeader`` objects: a suffix can be replaced after a reorganization
with an optimistic revision token, and ``BitcoinAudit.snapshot`` pins the
chain and the watched ``DetachedTimestampFile`` registrations so that old
conclusions stay re-checkable after the chain moves on.
"""

import io
import threading

from bitcoin.core import CBlockHeader

from opentimestamps.core.timestamp import Timestamp, cat_sha256d, DetachedTimestampFile
from opentimestamps.core.op import OpPrepend
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, VerificationError
from opentimestamps.core.serialize import BytesDeserializationContext

__all__ = [
    "BitcoinAudit",
    "BitcoinAuditView",
    "BitcoinAuditSnapshot",
    "AuditView",
    "AuditSnapshot",
    "make_timestamp_from_block",
    "VerificationError",
]


def __make_btc_block_merkle_tree(blk_txids):
    assert len(blk_txids) > 0

    digests = blk_txids
    while len(digests) > 1:
        # The famously broken Satoshi algorithm: if the # of digests at this
        # level is odd, double the last one.
        if len(digests) % 2:
            digests.append(digests[-1].msg)

        next_level = []
        for i in range(0,len(digests), 2):
            next_level.append(cat_sha256d(digests[i], digests[i + 1]))

        digests = next_level

    return digests[0]


def _is_block_height(value):
    """A real Bitcoin block height: a non-bool int in the consensus range."""
    return (isinstance(value, int) and not isinstance(value, bool)
            and 0 <= value <= BitcoinBlockHeaderAttestation.MAX_HEIGHT)


def _is_revision(value):
    """An audit chain revision: a non-bool non-negative int."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _coerce_proof(proof):
    """Accept a DetachedTimestampFile, its serialized bytes, or a proof fd."""
    if isinstance(proof, DetachedTimestampFile):
        return proof

    if isinstance(proof, (bytes, bytearray)):
        raw_proof = bytes(proof)
    elif hasattr(proof, "read"):
        try:
            raw_proof = proof.read()
        except Exception as exp:
            raise VerificationError("Could not read timestamp proof: %r" % (exp,)) from exp
        if not isinstance(raw_proof, (bytes, bytearray)):
            raise VerificationError("Proof stream must yield bytes; got %r"
                                    % (type(raw_proof).__name__,))
        raw_proof = bytes(raw_proof)
    else:
        raise VerificationError(
            "proof must be a DetachedTimestampFile instance; got %r" % (type(proof).__name__,))

    try:
        return DetachedTimestampFile.deserialize(BytesDeserializationContext(raw_proof))
    except Exception as exp:
        raise VerificationError("Malformed DetachedTimestampFile proof: %r" % (exp,)) from exp


def _coerce_file_fd(fd):
    """Accept a binary stream, or raw bytes wrapped in an in-memory stream."""
    if isinstance(fd, (bytes, bytearray)):
        return io.BytesIO(bytes(fd))
    if fd is None or not hasattr(fd, "read"):
        raise VerificationError("fd must be a binary stream opened for reading; got %r"
                                % (type(fd).__name__,))
    return fd


def make_timestamp_from_block(digest, block, blockheight, view=None, *, max_tx_size=1000):
    """Make a timestamp for a message in a block

    Every transaction within the block is serialized and checked to see if the
    raw serialized bytes contain the message. If one or more transactions do,
    the smallest transaction is used to create a timestamp proof for that
    specific message to the block header.

    To limit the maximum size of proof, transactions larger than `max_tx_size`
    are ignored.

    If `view` is a :class:`BitcoinAuditView` snapshot, the hash of `block`'s
    header at `blockheight` must equal the header hash pinned in that view at
    the same height; otherwise :class:`VerificationError` is raised. Passing
    no view (the default) preserves the historical behavior exactly.

    Returns a timestamp for that message on success, None on failure (digest
    not found or the size limit excludes every matching transaction).
    """

    if view is not None:
        if not isinstance(view, BitcoinAuditView):
            raise VerificationError(
                "view must be a BitcoinAudit snapshot returned by BitcoinAudit.snapshot(); "
                "got %r" % (type(view).__name__,))
        view.verify_header_at(blockheight, block)

    # Note how strategy changes if we add SHA256 midstate support
    len_smallest_tx_found = max_tx_size + 1
    commitment_tx = None
    prefix = None
    suffix = None
    for tx in block.vtx:
        serialized_tx = tx.serialize(params={'include_witness':False})

        if len(serialized_tx) > len_smallest_tx_found:
            continue

        try:
            i = serialized_tx.index(digest)
        except ValueError:
            continue

        # Found it!
        commitment_tx = tx
        prefix = serialized_tx[0:i]
        suffix = serialized_tx[i + len(digest):]

        len_smallest_tx_found = len(serialized_tx)

    if len_smallest_tx_found > max_tx_size:
        return None

    digest_timestamp = Timestamp(digest)

    # Add the commitment ops necessary to go from the digest to the txid op
    prefix_stamp = digest_timestamp.ops.add(OpPrepend(prefix))
    txid_stamp = cat_sha256d(prefix_stamp, suffix)

    assert commitment_tx.GetTxid() == txid_stamp.msg

    # Create the txid list, with our commitment txid op in the appropriate
    # place
    block_txid_stamps = []
    for tx in block.vtx:
        if tx.GetTxid() != txid_stamp.msg:
            block_txid_stamps.append(Timestamp(tx.GetTxid()))
        else:
            block_txid_stamps.append(txid_stamp)

    # Build the merkle tree
    merkleroot_stamp = __make_btc_block_merkle_tree(block_txid_stamps)
    assert merkleroot_stamp.msg == block.hashMerkleRoot

    attestation = BitcoinBlockHeaderAttestation(blockheight)
    merkleroot_stamp.attestations.add(attestation)

    return digest_timestamp


class BitcoinAuditView:
    """An immutable, point-in-time view of a :class:`BitcoinAudit`.

    Created by :meth:`BitcoinAudit.snapshot`. A view pins three things at the
    same instant:

    * the chain revision (``revision``);
    * the contiguous sequence of trusted ``CBlockHeader`` objects;
    * the registered ``DetachedTimestampFile`` proofs, reduced to a frozen
      index of ``(attestation height, node digest)`` Bitcoin attestations.

    Because the index is extracted at snapshot time, :meth:`depth` never walks
    the original timestamp trees and never re-reads watched files. Mutating a
    registered proof, registering new keys, or replacing the audit chain after
    the snapshot has no effect on the view. The view holds no reference to the
    audit lock, so old views never block a chain replacement.
    """

    def __init__(self, revision, base_height, headers, proof_index, registrations):
        self._revision = revision
        self._base_height = base_height
        self._headers = tuple(headers)
        self._proof_index = {key: tuple(entries) for key, entries in proof_index.items()}
        self._registrations = dict(registrations)

    @property
    def revision(self):
        """Chain revision of the audit when this snapshot was taken."""
        return self._revision

    @property
    def version(self):
        """Alias for :attr:`revision` (the pinned chain version)."""
        return self._revision

    @property
    def base_height(self):
        """Height of the first pinned header (the audit's trusted anchor)."""
        return self._base_height

    @property
    def tip_height(self):
        """Height of the last pinned header."""
        return self._base_height + len(self._headers) - 1

    def header_at(self, height):
        """Return the pinned ``CBlockHeader`` at ``height``, or ``None``.

        Heights outside the pinned contiguous range (including below the
        trusted anchor) have no header.
        """
        if not _is_block_height(height):
            return None
        index = height - self._base_height
        if 0 <= index < len(self._headers):
            return self._headers[index]
        return None

    def verify_header_at(self, height, header):
        """Check that ``header`` is exactly the pinned header at ``height``.

        Raises :class:`VerificationError` if there is no pinned header at the
        height, if the supplied header's hash differs, or if ``header`` does
        not look like a block header.
        """
        pinned = self.header_at(height)
        if pinned is None:
            raise VerificationError(
                "Audit view (revision %d) has no block header at height %r"
                % (self._revision, height))

        try:
            supplied_hash = header.GetHash()
            pinned_hash = pinned.GetHash()
        except AttributeError as exp:
            raise VerificationError(
                "Expected a CBlockHeader-like object at height %r; got %r"
                % (height, type(header).__name__)) from exp

        if supplied_hash != pinned_hash:
            raise VerificationError(
                "Header hash at height %d does not match the header pinned by "
                "audit view revision %d" % (height, self._revision))

        return True

    def keys(self):
        """Return the tuple of registered keys visible in this snapshot."""
        return tuple(self._proof_index.keys())

    def proof(self, key):
        """Return the registered ``DetachedTimestampFile`` for ``key``.

        The returned object is the one registered at snapshot time; the
        :meth:`depth` result itself is computed from the frozen index and is
        unaffected by later mutation of this object.
        """
        return self._registrations[key]

    def depth(self, key):
        """Maximum Bitcoin confirmation depth for a watched key.

        Every ``BitcoinBlockHeaderAttestation`` in the key's registered proof
        is considered. A proof matches when the digest of the timestamp node
        carrying the attestation equals the ``hashMerkleRoot`` of the pinned
        header at the attestation's height. For each match the confirmation
        count is ``tip_height - attestation_height + 1``; this method returns
        the largest such count.

        Returns ``0`` when the key is known but no attestation matches the
        pinned chain. Raises ``KeyError`` if ``key`` was not registered at
        snapshot time.
        """
        try:
            entries = self._proof_index[key]
        except KeyError:
            raise KeyError(key)

        tip_height = self.tip_height
        best = 0
        for attestation_height, node_digest in entries:
            header = self.header_at(attestation_height)
            if header is not None and header.hashMerkleRoot == node_digest:
                confirmations = tip_height - attestation_height + 1
                if confirmations > best:
                    best = confirmations
        return best


# Convenience aliases for callers that prefer a snapshot-specific name; all
# refer to the same immutable view class.
BitcoinAuditSnapshot = BitcoinAuditView
AuditView = BitcoinAuditView
AuditSnapshot = BitcoinAuditView


class BitcoinAudit:
    """A reorg-aware, versioned Bitcoin header chain with watched proofs.

    Constructed from a single trusted header at ``height``; the initial chain
    revision is ``0``. Use :meth:`replace_suffix` to atomically replace the
    chain suffix after a reorganization (optimistic concurrency via the
    expected revision), :meth:`watch` to bind a ``DetachedTimestampFile`` to a
    key after checking its file digest, and :meth:`snapshot` to obtain an
    immutable :class:`BitcoinAuditView` for queries and verification.

    All state transitions that can fail raise :class:`VerificationError` and
    leave the chain, revision and registry unchanged.
    """

    def __init__(self, height, header):
        if not _is_block_height(height):
            raise VerificationError(
                "height must be a non-negative block height <= %d; got %r"
                % (BitcoinBlockHeaderAttestation.MAX_HEIGHT, height))
        if not isinstance(header, CBlockHeader):
            raise VerificationError(
                "header must be a bitcoin.core.CBlockHeader instance; got %r"
                % (type(header).__name__,))

        self._lock = threading.Lock()
        self._base_height = height
        self._headers = (header,)
        self._revision = 0
        self._registry = {}

    @property
    def revision(self):
        """Current chain revision (incremented on every successful replacement)."""
        with self._lock:
            return self._revision

    @property
    def version(self):
        """Alias for :attr:`revision`."""
        with self._lock:
            return self._revision

    @property
    def base_height(self):
        with self._lock:
            return self._base_height

    @property
    def tip_height(self):
        with self._lock:
            return self._base_height + len(self._headers) - 1

    def _header_at_locked(self, height):
        index = height - self._base_height
        if 0 <= index < len(self._headers):
            return self._headers[index]
        return None

    def replace_suffix(self, revision, fork_height, headers):
        """Replace the suffix after ``fork_height`` with ``headers``.

        The current chain headers at heights ``<= fork_height`` are retained
        (inclusive); ``headers`` is a contiguous sequence of
        ``CBlockHeader`` objects appended at ``fork_height + 1`` and onwards,
        and may be empty. Every appended header's ``hashPrevBlock`` must equal
        the hash of the preceding header (the retained fork header for the
        first one). Proof-of-work validity is the caller's responsibility;
        this method only checks the hash linkage.

        ``revision`` is the caller's expected current revision, providing
        compare-and-swap semantics: concurrent replacements against the same
        revision have at most one winner. On success the revision is
        incremented and the new revision is returned.

        Raises :class:`VerificationError` for a stale revision, a fork height
        that is not on the current chain, a broken header link, or invalid
        arguments. In every failure case the chain and revision are left
        untouched.
        """
        if not _is_revision(revision):
            raise VerificationError("revision must be a non-negative integer; got %r" % (revision,))
        if not _is_block_height(fork_height):
            raise VerificationError("fork_height must be a valid block height; got %r" % (fork_height,))

        try:
            new_headers = tuple(headers)
        except TypeError as exp:
            raise VerificationError(
                "headers must be an iterable sequence of CBlockHeader objects; got %r"
                % (type(headers).__name__,)) from exp

        for index, header in enumerate(new_headers):
            if not isinstance(header, CBlockHeader):
                raise VerificationError(
                    "headers[%d] must be a CBlockHeader instance; got %r"
                    % (index, type(header).__name__))

        with self._lock:
            # Compare-and-swap on the revision inside the lock so that
            # concurrent same-revision replacements have exactly one winner.
            if revision != self._revision:
                raise VerificationError(
                    "Stale revision %d; current chain revision is %d"
                    % (revision, self._revision))

            fork_header = self._header_at_locked(fork_height)
            if fork_header is None:
                raise VerificationError(
                    "fork_height %d is not on the current chain (pinned heights %d..%d)"
                    % (fork_height, self._base_height,
                       self._base_height + len(self._headers) - 1))

            fork_index = fork_height - self._base_height
            candidate_headers = list(self._headers[:fork_index + 1])

            previous_header = fork_header
            next_height = fork_height + 1
            for header in new_headers:
                if header.hashPrevBlock != previous_header.GetHash():
                    raise VerificationError(
                        "Broken header link at height %d: hashPrevBlock does not equal "
                        "the previous header's hash" % next_height)
                candidate_headers.append(header)
                previous_header = header
                next_height += 1

            # All validation succeeded; commit the new chain state and bump
            # the revision atomically.
            self._headers = tuple(candidate_headers)
            self._revision += 1
            return self._revision

    def watch(self, key, proof, fd):
        """Register a timestamped file under ``key`` after verifying its digest.

        ``key`` must be a non-empty string that has not been registered
        before. ``proof`` is the :class:`DetachedTimestampFile` for the file
        (its serialized bytes or a binary proof stream are also accepted).
        ``fd`` is a binary stream of the file contents, read from the
        beginning (seekable streams are rewound first). The digest computed
        with the proof's file hash operation must equal ``proof.file_digest``.

        On any failure -- invalid key/proof/fd, a read error, or a digest
        mismatch -- :class:`VerificationError` is raised and nothing is
        registered.
        """
        if not isinstance(key, str) or len(key) == 0:
            raise VerificationError("watch key must be a non-empty string; got %r" % (key,))

        proof = _coerce_proof(proof)
        fd = _coerce_file_fd(fd)

        with self._lock:
            if key in self._registry:
                raise VerificationError("key %r is already registered" % key)

            # The contract says fd is read from the start; rewind seekable
            # streams so a caller that already advanced the pointer cannot
            # cause a silent truncation.
            try:
                fd.seek(0)
            except (OSError, AttributeError, ValueError):
                pass

            try:
                actual_digest = proof.file_hash_op.hash_fd(fd)
            except Exception as exp:
                raise VerificationError(
                    "Failed to read or hash the file for key %r: %r" % (key, exp)) from exp

            if actual_digest != proof.file_digest:
                raise VerificationError(
                    "File digest for key %r does not match the digest in the "
                    "DetachedTimestampFile proof" % key)

            self._registry[key] = proof

    def snapshot(self):
        """Return an immutable :class:`BitcoinAuditView` of this instant.

        The chain revision/headers and the registry are captured under one
        lock, and each registered proof is reduced to its frozen Bitcoin
        attestation index so the returned view is stable and cheap to query.
        """
        with self._lock:
            proof_index = {}
            for key, proof in self._registry.items():
                entries = []
                for node_digest, attestation in proof.timestamp.all_attestations():
                    if isinstance(attestation, BitcoinBlockHeaderAttestation):
                        entries.append((attestation.height, bytes(node_digest)))
                proof_index[key] = tuple(entries)

            return BitcoinAuditView(
                revision=self._revision,
                base_height=self._base_height,
                headers=self._headers,
                proof_index=proof_index,
                registrations=self._registry,
            )
