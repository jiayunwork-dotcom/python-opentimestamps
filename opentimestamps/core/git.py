# Copyright (C) 2016 The OpenTimestamps developers
#
# This file is part of python-opentimestamps.
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of python-opentimestamps including this file, may be copied,
# modified, propagated, or distributed except according to the terms contained
# in the LICENSE file.

"""Git integration"""

import dbm
import git
import io
import os
import stat

from opentimestamps.core.timestamp import Timestamp, DetachedTimestampFile, make_merkle_tree
from opentimestamps.core.op import OpAppend, OpPrepend, OpSHA256
from opentimestamps.core.notary import VerificationError
from opentimestamps.core.serialize import (BytesSerializationContext,
                                          BytesDeserializationContext,
                                          DeserializationError)

# Tag making the per-path-segment append operation unique to this construction;
# consensus-critical, do not change.
_PATH_BIND_TAG = b'\x00ots-git-path-bind\x00'

# Header magic for the serialized path proofs. Designed to be recognizable in
# a hexdump while being identified as 'data' by the file utility.
_PATH_PROOF_MAGIC = b'\x00OpenTimestamps\x00\x00GitPathProof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94'
_PATH_PROOF_MAJOR_VERSION = 1

# Maximum number of path segments in a proof, and maximum length of a segment.
_MAX_PATH_DEPTH = 256
_MAX_PATH_SEGMENT_LENGTH = 4096


def _item_name(item):
    """The single path segment naming item within its parent tree

    Submodule objects may not expose .name directly in all GitPython
    versions, so fall back to the final segment of the tree-relative path.
    """
    return getattr(item, 'name', None) or item.path.rsplit('/', 1)[-1]


def _validate_path(path):
    """Validate a /-separated path relative to the root of a git tree

    Returns the tuple of non-empty path segments. Raises ValueError if the
    path is not a string, is empty, absolute, or contains empty, '.', or '..'
    segments.
    """
    if not isinstance(path, str):
        raise ValueError("Path must be a string; got %r" % path.__class__)

    if not path:
        raise ValueError("Path can't be empty")

    segments = path.split('/')
    for segment in segments:
        if not segment:
            raise ValueError("Path %r contains an empty segment" % path)
        elif segment == '.':
            raise ValueError("Path %r contains a '.' segment" % path)
        elif segment == '..':
            raise ValueError("Path %r contains a '..' segment" % path)

    if len(segments) > _MAX_PATH_DEPTH:
        raise ValueError("Path %r exceeds maximum depth of %d segments" % (path, _MAX_PATH_DEPTH))

    return tuple(segments)


def _encode_path_segment(segment):
    """Deterministically encode a single path segment for path binding"""
    encoded = segment.encode('utf-8')
    if len(encoded) > _MAX_PATH_SEGMENT_LENGTH:
        raise ValueError("Path segment %r too long" % segment)
    return len(encoded).to_bytes(2, byteorder='big') + encoded


class _MerkleLevel:
    """One level of the per-tree merkle path

    If prepend is False the sibling hash was appended to our message
    (OpAppend); otherwise it was prepended (OpPrepend).
    """
    __slots__ = ['sibling', 'prepend']

    def __init__(self, sibling, prepend):
        assert isinstance(sibling, bytes) and len(sibling) == 32
        self.sibling = sibling
        self.prepend = bool(prepend)

    def __eq__(self, other):
        return (isinstance(other, _MerkleLevel) and
                self.sibling == other.sibling and self.prepend == other.prepend)


class GitPathProof:
    """Proof binding the path and contents of a git blob to a tree root

    The proof is self-contained: it contains nothing but the exported file's
    own path segments, the per-tree nonces, and 32-byte merkle sibling hashes.
    No other file's contents or path are ever included.

    Along with a DetachedTimestampFile (the ots), it allows anyone with a
    trusted 32-byte tree root to verify, outside the repository, that a given
    file occupies a given path in the tree the root commits to.
    """

    def __init__(self, levels):
        """levels is a tuple of (segment, nonce2_or_None, nonce_prepend,
        merkle_levels) tuples

        The levels are ordered from the deepest directory up to the root of
        the timestamped tree. For each level:
          segment: the path segment (str) the file had at that directory
          nonce2: the 32-byte nonce mixed in by that tree's all-or-nothing
                  transform, or None if that tree contained a single item and
                  hence had no nonce transform
          nonce_prepend: whether the nonce was prepended (True) or appended
                  (False); meaningless when nonce2 is None
          merkle_levels: tuple of _MerkleLevel from the leaf to that tree's
                         root (empty for the single-item case)
        """
        self.levels = tuple(levels)

    def __eq__(self, other):
        return isinstance(other, GitPathProof) and self.levels == other.levels

    def __repr__(self):
        return 'GitPathProof(<%d levels>)' % len(self.levels)

    def serialize(self, ctx):
        ctx.write_bytes(_PATH_PROOF_MAGIC)
        ctx.write_uint8(_PATH_PROOF_MAJOR_VERSION)

        ctx.write_varuint(len(self.levels))
        for segment, nonce2, nonce_prepend, merkle_levels in self.levels:
            ctx.write_varbytes(segment.encode('utf-8'))

            if nonce2 is None:
                ctx.write_bool(False)
            else:
                ctx.write_bool(True)
                ctx.write_bool(nonce_prepend)
                ctx.write_bytes(nonce2)

            ctx.write_varuint(len(merkle_levels))
            for level in merkle_levels:
                ctx.write_bytes(level.sibling)
                ctx.write_bool(level.prepend)

    @classmethod
    def deserialize(cls, ctx):
        ctx.assert_magic(_PATH_PROOF_MAGIC)

        major = ctx.read_uint8()
        if major != _PATH_PROOF_MAJOR_VERSION:
            raise DeserializationError("Version %d git path proofs are not supported" % major)

        num_levels = ctx.read_varuint()
        if num_levels == 0 or num_levels > _MAX_PATH_DEPTH:
            raise DeserializationError("Invalid number of path-proof levels: %d" % num_levels)

        levels = []
        for _ in range(num_levels):
            segment_bytes = ctx.read_varbytes(_MAX_PATH_SEGMENT_LENGTH, min_len=1)
            try:
                segment = segment_bytes.decode('utf-8')
            except UnicodeDecodeError as exp:
                raise DeserializationError("Invalid UTF-8 in path segment: %r" % exp)

            if ctx.read_bool():
                nonce_prepend = ctx.read_bool()
                nonce2 = ctx.read_bytes(32)
            else:
                nonce_prepend = False
                nonce2 = None

            num_merkle = ctx.read_varuint()
            merkle_levels = []
            for _ in range(num_merkle):
                sibling = ctx.read_bytes(32)
                prepend = ctx.read_bool()
                merkle_levels.append(_MerkleLevel(sibling, prepend))
            levels.append((segment, nonce2, nonce_prepend, tuple(merkle_levels)))

        ctx.assert_eof()
        return GitPathProof(tuple(levels))


class GitTreeTimestamper:
    """Efficient, privacy-preserving, git tree timestamping

    Unfortunately, the way git calculates commit hashes is less than ideal for
    timestamping. The first problem is of course the fact that they're SHA1
    hashes: still good enough for timestamping, but all the same a dubious
    choice of hash algorithm.

    The second problem is more subtle: What if I want to extract a timestamp
    proof for an individual file in the commit? Since git hashes tree objects
    as linear blobs of data, the proof will contain a significant amount of
    extraneous metadata about files other than the one you want - inefficient
    and a privacy risk.

    This class solves these problems by recursively re-hashing a git tree and all blobs
    in it with SHA256, using a cache of previously calculated hashes for
    efficiency. Each git tree is hashed as a merkle tree, allowing paths to
    individual blobs to be extracted efficiently.

    For privacy, we guarantee that given a timestamp for a single item in a
    given tree, an attacker trying to guess the contents of any other item in
    the tree can only do so by brute-forcing all other content in the tree
    simultaneously. We achieve this by deterministically generating nonces for
    each item in the tree based on the item's hash, and the contents of the
    rest of the tree.

    However, note how we do _not_ prevent the attacker from learning about the
    directly structure of the repository, including the number of items in each
    directory.

    If bind_paths is True, the path of every item relative to the root is
    cryptographically bound into the timestamp: merely moving a file to a
    different path changes the root, and the root of identical trees is
    independent of the cache used. This makes it possible to export
    self-contained proofs for individual files (see export_path()) that can be
    verified against a trusted root without access to the repository. Path
    binding requires the default SHA256 file and tree hash ops.

    """

    def __init__(self, tree, db=None, file_hash_op=OpSHA256(),
                 tree_hash_op=OpSHA256(), bind_paths=False):
        self.tree = tree
        self.bind_paths = bool(bind_paths)

        if self.bind_paths:
            # The path-binding construction is only defined for SHA256; the
            # fixed 32-byte digests are part of the proof format.
            if not isinstance(file_hash_op, OpSHA256) or not isinstance(tree_hash_op, OpSHA256):
                raise ValueError("Path binding requires the default SHA256 file and tree hash ops")

        if db is None:
            os.makedirs(tree.repo.git_dir + '/ots', exist_ok=True)

            # WARNING: change the version number if any of the following is
            # changed; __init__() is consensus-critical!
            db = dbm.open(tree.repo.git_dir + '/ots/tree-hash-cache-v3', 'c')

        self.db = db
        self.file_hash_op = file_hash_op
        self.tree_hash_op = tree_hash_op

        # Cache namespace, so the bound and unbound constructions never share
        # cached timestamp messages.
        db_prefix = b'bind:' if self.bind_paths else b''

        def do_item(item):
            db_key = db_prefix + item.hexsha.encode('utf-8')
            try:
                return (item, Timestamp(db[db_key]))
            except KeyError:
                timestamp = None
                if isinstance(item, git.Blob):
                    timestamp = Timestamp(file_hash_op.hash_fd(item.data_stream[3]))

                elif isinstance(item, git.Tree):
                    stamper = GitTreeTimestamper(item, db=db,
                                                  file_hash_op=file_hash_op,
                                                  tree_hash_op=tree_hash_op,
                                                  bind_paths=bind_paths)
                    timestamp = stamper.timestamp

                elif isinstance(item, git.Submodule):
                    # A submodule is just a git commit hash.
                    #
                    # Unfortunately we're not guaranteed to have the repo
                    # behind it, so all we can do is timestamp that SHA1 hash.
                    #
                    # We do run it through the tree_hash_op to make it
                    # indistinguishable from other things; consider the
                    # degenerate case where the only thing in a git repo was a
                    # submodule.
                    timestamp = Timestamp(tree_hash_op(item.binsha))

                else:
                    raise NotImplementedError("Don't know what to do with %r" % item)

                db[db_key] = timestamp.msg
                return (item, timestamp)

        self.contents = tuple(do_item(item) for item in self.tree)

        # For path binding, map each item's private stamp to the path proof
        # levels needed to get from that stamp to this tree's timestamp.
        self._path_proofs = {}

        if self.bind_paths:
            bound_contents = []
            for item, stamp in self.contents:
                bound_stamp = stamp.ops.add(
                    OpAppend(_PATH_BIND_TAG + _encode_path_segment(_item_name(item))))
                bound_stamp = bound_stamp.ops.add(tree_hash_op)
                bound_contents.append((item, stamp, bound_stamp))
        else:
            bound_contents = [(item, stamp, stamp) for item, stamp in self.contents]

        if len(bound_contents) > 1:
            # Deterministically nonce contents in an all-or-nothing transform. As
            # mentioned in the class docstring, we want to ensure that the the
            # siblings of any leaf in the merkle tree don't give the attacker any
            # information about what else is in the tree, unless the attacker
            # already knows (or can brute-force) the entire contents of the tree.
            #
            # While not perfect - a user-provided persistant key would prevent the
            # attacker from being able to brute-force the contents - this option
            # has the advantage of being possible to calculate deterministically
            # using only the tree itself, removing the need to keep secret keys
            # that can easily be lost.
            #
            # First, calculate a nonce_key that depends on the entire contents of
            # the tree. The 8-byte tag ensures the key calculated is unique for
            # this purpose.
            contents_sum = b''.join(bound_stamp.msg
                                    for item, private_stamp, bound_stamp in bound_contents) \
                           + b'\x01\x89\x08\x0c\xfb\xd0\xe8\x08'
            nonce_key = tree_hash_op.hash_fd(io.BytesIO(contents_sum))

            # Second, calculate per-item nonces deterministically from that key,
            # and add those nonces to the timestamps of every item in the tree.
            #
            # While we usually use 128-bit nonces, here we're using full-length
            # nonces. Additionally, we pick append/prepend pseudo-randomly. This
            # helps obscure the directory structure, as a commitment for a git tree
            # is indistinguishable from a inner node in the per-git-tree merkle
            # tree.
            def deterministically_nonce_stamp(private_stamp):
                nonce1 = tree_hash_op(private_stamp.msg + nonce_key)
                nonce2 = tree_hash_op(nonce1)

                side = OpPrepend if nonce1[0] & 0b1 else OpAppend
                nonce_added = private_stamp.ops.add(side(nonce2))
                return nonce_added.ops.add(tree_hash_op), nonce2, side is OpPrepend

            nonced = []
            for item, private_stamp, bound_stamp in bound_contents:
                nonced_stamp, nonce2, nonce_prepend = deterministically_nonce_stamp(bound_stamp)
                nonced.append((item, private_stamp, nonced_stamp, nonce2, nonce_prepend))

            if self.bind_paths:
                # Build the merkle tree exactly as make_merkle_tree() does,
                # while keeping track of the sibling hashes on each leaf's
                # path to the root. The timestamp DAG built here is
                # structurally identical to what make_merkle_tree() would
                # produce.
                #
                # Each working entry is (stamp, leaf_entries), with
                # leaf_entries a list of (private_stamp, merkle_levels) still
                # alive at this point in the reduction.
                cur_level = [(nonced_stamp, [(private_stamp, [])])
                             for item, private_stamp, nonced_stamp, nonce2, nonce_prepend in nonced]
                while len(cur_level) > 1:
                    next_level = []
                    i = 0
                    while i + 1 < len(cur_level):
                        left_stamp, left_leaves = cur_level[i]
                        right_stamp, right_leaves = cur_level[i + 1]

                        pair_stamp = self._cat_sha256(left_stamp, right_stamp)
                        next_level.append((pair_stamp, left_leaves + right_leaves))

                        # Left leaves: the right sibling is appended.
                        for leaf_private, leaf_merkle in left_leaves:
                            leaf_merkle.append(_MerkleLevel(right_stamp.msg, False))
                        # Right leaves: the left sibling is prepended.
                        for leaf_private, leaf_merkle in right_leaves:
                            leaf_merkle.append(_MerkleLevel(left_stamp.msg, True))
                        i += 2

                    if i < len(cur_level):
                        # Odd one out carries straight to the next level
                        # without any new operation or sibling.
                        next_level.append(cur_level[i])

                    cur_level = next_level

                assert len(cur_level) == 1
                self.timestamp = cur_level[0][0]

                for item, private_stamp, nonced_stamp, nonce2, nonce_prepend in nonced:
                    # Recover the merkle levels collected for this leaf.
                    for leaf_private, leaf_merkle in cur_level[0][1]:
                        if leaf_private is private_stamp:
                            break
                    else:
                        raise AssertionError("Missing merkle path for item %r" % _item_name(item))
                    self._path_proofs[id(private_stamp)] = (_item_name(item), nonce2,
                                                             nonce_prepend,
                                                             tuple(leaf_merkle))
                    # The leaf's own timestamp chain ends at the tree root.
                    assert private_stamp is not self.timestamp
            else:
                self.timestamp = make_merkle_tree(nonced_stamp
                                                  for item, private_stamp, nonced_stamp,
                                                      nonce2, nonce_prepend in nonced)

        elif len(bound_contents) == 1:
            # If there's only one item in the tree, the fancy all-or-nothing
            # transform above is just a waste of ops, so use the tree contents
            # directly instead. Note that with path binding enabled the
            # append/hash binding the item's name is still part of the chain,
            # so moving the sole file still changes the root.
            item, private_stamp, bound_stamp = bound_contents[0]
            self.timestamp = bound_stamp
            if self.bind_paths:
                self._path_proofs[id(private_stamp)] = (_item_name(item), None, False, ())

        else:
            raise AssertionError("Empty git tree")

    @staticmethod
    def _cat_sha256(left_stamp, right_stamp):
        """Concatenate two stamps and hash, returning the pair timestamp"""
        left_append_stamp = left_stamp.ops.add(OpAppend(right_stamp.msg))
        right_prepend_stamp = right_stamp.ops.add(OpPrepend(left_stamp.msg))
        assert left_append_stamp == right_prepend_stamp
        return right_prepend_stamp.ops.add(OpSHA256())

    def _resolve_path(self, segments):
        """Resolve segments to an item and its full path-proof levels

        Returns (item, item_stamp, proof_levels); proof_levels is ordered from
        the deepest directory up to (and including) this tree's level. Raises
        ValueError if the path doesn't resolve or path binding isn't enabled.
        """
        name = segments[0]
        rest = segments[1:]

        for item, item_stamp in self.contents:
            if _item_name(item) != name:
                continue

            try:
                our_level = self._path_proofs[id(item_stamp)]
            except KeyError:
                # _path_proofs is only populated when path binding is enabled.
                raise ValueError("Path proofs require bind_paths=True")

            if not rest:
                return item, item_stamp, [our_level]

            if not isinstance(item, git.Tree):
                # A blob or submodule can't have anything below it.
                raise ValueError("Path %r not found; prefix %r is not a tree"
                                 % ('/'.join(segments), name))

            sub_stamper = GitTreeTimestamper(item, db=self.db,
                                             file_hash_op=self.file_hash_op,
                                             tree_hash_op=self.tree_hash_op,
                                             bind_paths=self.bind_paths)
            sub_item, sub_stamp, sub_levels = sub_stamper._resolve_path(rest)
            sub_levels.append(our_level)
            return sub_item, sub_stamp, sub_levels

        raise ValueError("Path %r not found" % '/'.join(segments))

    def _build_export_timestamp(self, digest, proof_levels):
        """Build a fresh timestamp DAG from digest along proof_levels

        The returned timestamp's message is digest (the blob hash), and its
        operation chain reproduces exactly the operations the stamper applied,
        ending at this tree's root with all of the root's attestations
        attached. A fresh DAG is built rather than reusing the stamper's
        shared object graph: that graph's sub-tree branches terminate at
        separate root objects and can't be serialized as a single chain.
        """
        root_stamp = Timestamp(digest)
        stamp = root_stamp
        hash_op = self.tree_hash_op

        for segment, nonce2, nonce_prepend, merkle_levels in proof_levels:
            # Path binding.
            stamp = stamp.ops.add(
                OpAppend(_PATH_BIND_TAG + _encode_path_segment(segment)))
            stamp = stamp.ops.add(hash_op)

            if nonce2 is not None:
                # All-or-nothing nonce transform.
                side = OpPrepend if nonce_prepend else OpAppend
                stamp = stamp.ops.add(side(nonce2))
                stamp = stamp.ops.add(hash_op)

            for merkle_level in merkle_levels:
                if merkle_level.prepend:
                    stamp = stamp.ops.add(OpPrepend(merkle_level.sibling))
                else:
                    stamp = stamp.ops.add(OpAppend(merkle_level.sibling))
                stamp = stamp.ops.add(hash_op)

        if stamp.msg != self.timestamp.msg:
            raise AssertionError("Internal error: reconstructed root does not match stamper root")

        stamp.attestations.update(self.timestamp.attestations)
        return root_stamp

    def export_path(self, path):
        """Export (ots, proof) bytes for the blob at path

        The returned ots is a serialized DetachedTimestampFile containing the
        timestamp operations from the blob's digest up to this tree's root,
        including every attestation made on that root. The returned proof is a
        serialized GitPathProof binding the blob's contents and path to that
        root.

        Neither item contains the contents or paths of any other file in the
        tree.

        Raises ValueError if path binding isn't enabled, the path is invalid,
        the entry is missing or isn't a regular git blob, or the root has no
        attestations.
        """
        if not self.bind_paths:
            raise ValueError("export_path() requires bind_paths=True")

        segments = _validate_path(path)

        item, item_stamp, proof_levels = self._resolve_path(segments)

        if not isinstance(item, git.Blob) or not stat.S_ISREG(item.mode):
            raise ValueError("Path %r is not a regular git blob" % path)

        if not len(self.timestamp.attestations):
            raise ValueError("Root timestamp has no attestations to export")

        # The blob's digest is the private stamp's message, calculated when
        # the stamper was built. Re-reading the blob's data_stream here isn't
        # safe: GitPython reuses a stream object that construction already
        # consumed.
        digest = item_stamp.msg
        if len(digest) != self.file_hash_op.DIGEST_LENGTH:
            raise AssertionError("Unexpected blob digest length")

        export_stamp = self._build_export_timestamp(digest, proof_levels)
        detached = DetachedTimestampFile(self.file_hash_op, export_stamp)

        proof = GitPathProof(tuple(proof_levels))

        ots_ctx = BytesSerializationContext()
        detached.serialize(ots_ctx)

        proof_ctx = BytesSerializationContext()
        proof.serialize(proof_ctx)

        return ots_ctx.getbytes(), proof_ctx.getbytes()

    def __getitem__(self, path):
        """Get a DetachedTimestampFile for blob at path

        The timestamp object returned will refer to self.timestamp, so
        modifying self.timestamp will modify the timestamp returned.

        If path does not exist, FileNotFound error will be raised.
        If path exists, but is not a blob, ValueError will be raised.
        """
        for item, item_stamp in self.contents:
            if item.path == path:
                if isinstance(item, git.Blob):
                    return DetachedTimestampFile(self.file_hash_op, item_stamp)

                else:
                    raise ValueError("Path %r is not a blob" % item.path)

            elif path.startswith(item.path + '/'):
                if isinstance(item, git.Tree):
                    # recurse
                    tree_stamper = GitTreeTimestamper(item, db=self.db,
                                                       file_hash_op=self.file_hash_op,
                                                       tree_hash_op=self.tree_hash_op,
                                                       bind_paths=self.bind_paths)
                    tree_stamper.timestamp.merge(item_stamp)
                    return tree_stamper[path]

                else:
                    raise FileNotFoundError(
                        "Path %r not found; prefix %r is a blob" % (path, item.path))
        else:
            raise FileNotFoundError("Path %r not found" % path)


def _require_op(stamp, expected_op, what):
    """Require exactly expected_op among stamp's ops, returning the next stamp"""
    try:
        next_stamp = stamp.ops[expected_op]
    except KeyError:
        raise VerificationError("Timestamp does not contain expected %s operation" % what)
    return next_stamp


def verify_git_path(detached, path, fd, proof, root):
    """Verify a git path proof against a trusted tree root

    detached is a DetachedTimestampFile previously deserialized from the
    exported ots bytes. fd is a binary file positioned at the start of the
    file whose contents were exported. proof is the serialized GitPathProof
    bytes returned by export_path(). root is the independently obtained
    32-byte root the verification is against.

    Returns None on success; raises VerificationError if the path is invalid,
    the data is malformed, or the file contents, path, ots, or proof don't
    match the root.
    """
    if not isinstance(root, bytes) or len(root) != 32:
        raise VerificationError("Trusted root must be exactly 32 bytes")

    try:
        segments = _validate_path(path)
    except ValueError as exp:
        raise VerificationError(str(exp))

    try:
        if not isinstance(proof, (bytes, bytearray)):
            raise DeserializationError("Proof must be bytes")
        git_proof = GitPathProof.deserialize(BytesDeserializationContext(bytes(proof)))
    except DeserializationError as exp:
        raise VerificationError("Malformed git path proof: %r" % exp)

    if len(git_proof.levels) != len(segments):
        raise VerificationError("Proof depth %d does not match path depth %d"
                                % (len(git_proof.levels), len(segments)))

    if not isinstance(detached, DetachedTimestampFile):
        raise VerificationError("Detached timestamp file required")

    try:
        # The proof's deepest-to-root order matches the path's root-to-deep
        # order reversed: proof level 0 covers segments[-1], etc.
        for level, segment in zip(git_proof.levels, reversed(segments)):
            proof_segment = level[0]
            if proof_segment != segment:
                raise VerificationError("Proof path segment %r does not match %r"
                                        % (proof_segment, segment))

        # Start from the actual file contents. The contract says fd is
        # positioned at the start; rewind seekable fds so a caller that
        # already touched the stream can't cause a silent truncation.
        try:
            fd.seek(0)
        except (OSError, AttributeError):
            pass
        try:
            digest = detached.file_hash_op.hash_fd(fd)
        except (OSError, ValueError) as exp:
            raise VerificationError("Could not hash file: %r" % exp)

        if digest != detached.file_digest:
            raise VerificationError("File contents do not match the timestamped file digest")

        stamp = detached.timestamp
        hash_op = detached.file_hash_op

        # Walk the exact operation chain the proof commits us to, one
        # directory level at a time.
        for segment, level in zip(reversed(segments), git_proof.levels):
            _, nonce2, nonce_prepend, merkle_levels = level

            # Path binding: append(domain tag || length-prefixed segment),
            # then hash.
            bind_arg = _PATH_BIND_TAG + _encode_path_segment(segment)
            stamp = _require_op(stamp, OpAppend(bind_arg), "path-binding append")
            stamp = _require_op(stamp, hash_op, "path-binding hash")

            if nonce2 is not None:
                # All-or-nothing nonce transform: a single append or prepend
                # of nonce2, then the tree hash op. The side is fixed by the
                # proof.
                if nonce_prepend:
                    stamp = _require_op(stamp, OpPrepend(nonce2), "nonce prepend")
                else:
                    stamp = _require_op(stamp, OpAppend(nonce2), "nonce append")
                stamp = _require_op(stamp, hash_op, "nonce hash")
            else:
                # A single-item tree has no nonce transform; the proof must
                # not claim merkle levels for it either.
                if merkle_levels:
                    raise VerificationError(
                        "Single-item proof level unexpectedly contains merkle levels")

            for merkle_level in merkle_levels:
                if merkle_level.prepend:
                    op = OpPrepend(merkle_level.sibling)
                else:
                    op = OpAppend(merkle_level.sibling)
                stamp = _require_op(stamp, op, "merkle sibling")
                stamp = _require_op(stamp, hash_op, "merkle hash")

        if stamp.msg != root:
            raise VerificationError("Derived root does not match the trusted root")

        if not len(stamp.attestations):
            raise VerificationError("Timestamp at the trusted root has no attestations")

    except VerificationError:
        raise
    except (ValueError, TypeError, DeserializationError) as exp:
        # Malformed proof/ots data, oversized arguments, and similar.
        raise VerificationError("Malformed git path proof or timestamp: %r" % exp)

    return None
