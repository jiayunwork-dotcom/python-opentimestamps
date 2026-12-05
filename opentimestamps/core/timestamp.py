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

import binascii
import threading

from bitcoin.core import CTransaction, SerializationError, b2lx, b2x

from opentimestamps.core.op import Op, CryptOp, OpSHA256, OpAppend, OpPrepend, MsgValueError
from opentimestamps.core.notary import TimeAttestation, BitcoinBlockHeaderAttestation, LitecoinBlockHeaderAttestation

import opentimestamps.core.serialize

_structure_lock = threading.RLock()
"""Serializes structural changes to and consistent reads of timestamps

Atomic merges and calendar updates hold this reentrant lock for their
whole duration, so they can always be put in a serial order with respect
to each other. Timestamp.serialize() and Timestamp.all_attestations()
hold it only while taking a snapshot of the timestamp, so they observe a
single version of the tree. The lock is never held while doing I/O; in
particular it is always released before any ctx.write_bytes() call, so a
caller paused in write_bytes() doesn't stop another thread from
completing a merge.
"""

class OpSet(dict):
    """Set of operations"""
    __slots__ = ['__make_timestamp']
    def __init__(self, make_timestamp_func):
        self.__make_timestamp = make_timestamp_func

    def add(self, key):
        """Add key

        Returns the value associated with that key
        """
        try:
            return self[key]
        except KeyError:
            value = self.__make_timestamp(key)
            self[key] = value
            return value

    def __setitem__(self, op, new_timestamp):
        try:
            existing_timestamp = self[op]
        except KeyError:
            dict.__setitem__(self, op, new_timestamp)
            return

        if existing_timestamp.msg != new_timestamp.msg:
            raise ValueError("Can't change existing result timestamp: timestamps are for different messages")

        dict.__setitem__(self, op, new_timestamp)

def _build_merge_plan(other, expected_msg):
    """Validate other's structure and return an immutable plan for merging it

    The returned plan is a (attestations, ops) tuple, with attestations a
    frozenset and ops a tuple of (op, child plan) tuples.

    Raises TypeError if other, or one of the timestamps it refers to,
    isn't a Timestamp. Raises ValueError if other's message isn't
    expected_msg, if the message of a timestamp in other isn't the result
    of the op on the message of its parent, or if other contains a cycle.
    """
    if not isinstance(other, Timestamp):
        raise TypeError("Can only merge Timestamps together")

    if other.msg != expected_msg:
        raise ValueError("Can't merge timestamps for different messages together")

    # Iterative rather than recursive so that deeply nested timestamps
    # can't overflow the stack. Each stack frame is
    # [timestamp, op towards its parent, remaining ops iterator,
    #  attestations, child plans]
    stack = [[other, None, iter(other.ops.items()), frozenset(other.attestations), []]]
    active = set((id(other),)) # ids of the timestamps on the stack, to detect cycles
    completed = None
    while stack:
        node, op, remaining_ops, attestations, child_plans = stack[-1]
        if completed is not None:
            child_plans.append(completed)
            completed = None

        next_item = next(remaining_ops, None)
        if next_item is None:
            stack.pop()
            active.discard(id(node))
            completed = (op, (attestations, tuple(child_plans)))
            continue

        child_op, child = next_item
        if not isinstance(child, Timestamp):
            raise TypeError("Can only merge Timestamps together")

        try:
            expected_child_msg = child_op(node.msg)
        except MsgValueError as exp:
            raise ValueError("Invalid timestamp; message invalid for op %r: %r" % (child_op, exp)) from exp

        if child.msg != expected_child_msg:
            raise ValueError("Invalid timestamp; result of op %r doesn't match the message of the timestamp it points to" % (child_op,))

        if id(child) in active:
            raise ValueError("Can't merge a timestamp containing a cycle")

        active.add(id(child))
        stack.append([child, child_op, iter(child.ops.items()), frozenset(child.attestations), []])

    return completed[1]

def _apply_merge_plan(target, plan):
    """Apply a merge plan returned by _build_merge_plan() to target

    Never fails: the plan was validated against a message equal to
    target's, so every op applies cleanly.
    """
    stack = [(target, plan)]
    while stack:
        node, (attestations, child_plans) = stack.pop()
        node.attestations.update(attestations)
        for op, child_plan in child_plans:
            stack.append((node.ops.add(op), child_plan))

class Timestamp:
    """Proof that one or more attestations commit to a message

    The proof is in the form of a tree, with each node being a message, and the
    edges being operations acting on those messages. The leafs of the tree are
    attestations that attest to the time that messages in the tree existed prior.
    """
    __slots__ = ['__msg', 'attestations', 'ops']

    @property
    def msg(self):
        return self.__msg

    def __init__(self, msg):
        if not isinstance(msg, bytes):
            raise TypeError("Expected msg to be bytes; got %r" % msg.__class__)

        elif len(msg) > Op.MAX_MSG_LENGTH:
            raise ValueError("Message exceeds Op length limit; %d > %d" % (len(msg), Op.MAX_MSG_LENGTH))

        self.__msg = bytes(msg)
        self.attestations = set()
        self.ops = OpSet(lambda op: Timestamp(op(msg)))

    def __eq__(self, other):
        if isinstance(other, Timestamp):
            return self.__msg == other.__msg and self.attestations == other.attestations and self.ops == other.ops
        else:
            return False

    def __repr__(self):
        return 'Timestamp(<%s>)' % binascii.hexlify(self.__msg).decode('utf8')

    def merge(self, other, atomic=False):
        """Add all operations and attestations from another timestamp to this one

        Raises ValueError if the other timestamp isn't for the same message

        With atomic=True the merge is all-or-nothing and returns None:
        other is validated before anything is changed, and TypeError
        (other isn't a Timestamp) or ValueError (different messages, a
        cycle in other, or an op result not matching the message of the
        timestamp it points to) leaves both timestamps unchanged.
        Attestations on the same operation path are unioned, so merging
        the same timestamp again adds nothing. Atomic merges are
        serialized against each other and against calendar updates, and
        serialize()/all_attestations() observe the tree either entirely
        before or entirely after one. Omitting atomic or passing False
        preserves the previous behavior exactly.
        """
        if atomic:
            Timestamp._atomic_merge((self,), other)
            return None

        if not isinstance(other, Timestamp):
            raise TypeError("Can only merge Timestamps together")

        if self.__msg != other.__msg:
            raise ValueError("Can't merge timestamps for different messages together")

        self.attestations.update(other.attestations)

        for other_op, other_op_stamp in other.ops.items():
            our_op_stamp = self.ops.add(other_op)
            our_op_stamp.merge(other_op_stamp)

    @staticmethod
    def _atomic_merge(targets, other):
        """Merge other into every one of targets, atomically

        Every target's message must equal other's. Raises TypeError or
        ValueError like merge(atomic=True) does; on error no target is
        modified, and neither is other.
        """
        targets = tuple(targets)
        with _structure_lock:
            if not targets:
                return

            plan = _build_merge_plan(other, targets[0].msg)

            for target in targets[1:]:
                if target.msg != other.msg:
                    raise ValueError("Can't merge timestamps for different messages together")

            for target in targets:
                _apply_merge_plan(target, plan)

    def _merge_matching(self, other, matches):
        """Merge other into every timestamp in this tree that matches

        matches(node) is called under the structure lock and must not
        mutate anything; every node it returns true for must have the
        same message as other. The selection and the merge are a single
        critical section with respect to other atomic merges and calendar
        updates.

        Returns the matched nodes. Raises TypeError/ValueError like
        merge(atomic=True) does, leaving this tree and other unchanged.
        """
        with _structure_lock:
            targets = []
            visited = set()
            stack = [self]
            while stack:
                node = stack.pop()
                if id(node) in visited:
                    continue
                visited.add(id(node))
                if matches(node):
                    targets.append(node)
                stack.extend(node.ops.values())

            if targets:
                Timestamp._atomic_merge(targets, other)

            return targets

    def _snapshot(self):
        """An immutable copy of this timestamp's structure

        Returns a (msg, attestations, ops) tuple, with attestations a
        frozenset and ops a tuple of (op, child snapshot) tuples. The
        snapshot is taken atomically with respect to atomic merges and
        calendar updates.
        """
        with _structure_lock:
            # Same iterative traversal as _build_merge_plan()
            stack = [[self, None, iter(self.ops.items()), frozenset(self.attestations), []]]
            active = set((id(self),))
            completed = None
            while stack:
                node, op, remaining_ops, attestations, children = stack[-1]
                if completed is not None:
                    children.append(completed)
                    completed = None

                next_item = next(remaining_ops, None)
                if next_item is None:
                    stack.pop()
                    active.discard(id(node))
                    completed = (op, (node.msg, attestations, tuple(children)))
                    continue

                child_op, child = next_item
                if id(child) in active:
                    raise ValueError("Can't snapshot a timestamp containing a cycle")

                active.add(id(child))
                stack.append([child, child_op, iter(child.ops.items()), frozenset(child.attestations), []])

        return completed[1]

    def serialize(self, ctx):
        # Serialize a consistent snapshot, so that a concurrent atomic
        # merge or calendar update can't change the bytes produced
        # halfway through, and so that such a merge doesn't have to wait
        # for ctx writes to finish.
        Timestamp._serialize_snapshot(self._snapshot(), ctx)

    @staticmethod
    def _serialize_snapshot(snapshot, ctx):
        msg, attestations, ops = snapshot

        if not len(attestations) and not len(ops):
            raise ValueError("An empty timestamp can't be serialized")

        sorted_attestations = sorted(attestations)
        if len(sorted_attestations) > 1:
            for attestation in sorted_attestations[0:-1]:
                ctx.write_bytes(b'\xff\x00')
                attestation.serialize(ctx)

        if len(ops) == 0:
            ctx.write_bytes(b'\x00')
            sorted_attestations[-1].serialize(ctx)

        elif len(ops) > 0:
            if len(sorted_attestations) > 0:
                ctx.write_bytes(b'\xff\x00')
                sorted_attestations[-1].serialize(ctx)

            sorted_ops = sorted(ops, key=lambda item: item[0])
            for op, stamp_snapshot in sorted_ops[0:-1]:
                ctx.write_bytes(b'\xff')
                op.serialize(ctx)
                Timestamp._serialize_snapshot(stamp_snapshot, ctx)

            last_op, last_stamp_snapshot = sorted_ops[-1]
            last_op.serialize(ctx)
            Timestamp._serialize_snapshot(last_stamp_snapshot, ctx)

    @classmethod
    def deserialize(cls, ctx, initial_msg, _recursion_limit=256):
        """Deserialize

        Because the serialization format doesn't include the message that the
        timestamp operates on, you have to provide it so that the correct
        operation results can be calculated.

        The message you provide is assumed to be correct; if it causes a op to
        raise MsgValueError when the results are being calculated (done
        immediately, not lazily) DeserializationError is raised instead.
        """

        # FIXME: The recursion limit is arguably a bit of a hack given that
        # it's relatively easily avoided with a different implementation. On
        # the other hand, it has the advantage of being a very simple
        # solution to the problem, and the limit isn't likely to be reached by
        # nearly all timestamps anyway.
        #
        # FIXME: Corresponding code to detect this condition is missing from
        # the serialization/__init__() code.
        if not _recursion_limit:
            raise opentimestamps.core.serialize.RecursionLimitError("Reached timestamp recursion depth limit while deserializing")

        # FIXME: note how a lazy implementation would have different behavior
        # with respect to deserialization errors; is this a good design?

        self = cls(initial_msg)

        def do_tag_or_attestation(tag):
            if tag == b'\x00':
                attestation = TimeAttestation.deserialize(ctx)
                self.attestations.add(attestation)

            else:
                op = Op.deserialize_from_tag(ctx, tag)

                if op in self.ops:
                    raise opentimestamps.core.serialize.DeserializationError("Invalid timestamp; op %r repeated" % (op,))

                try:
                    result = op(initial_msg)
                except MsgValueError as exp:
                    raise opentimestamps.core.serialize.DeserializationError("Invalid timestamp; message invalid for op %r: %r" % (op, exp))

                stamp = Timestamp.deserialize(ctx, result, _recursion_limit=_recursion_limit-1)
                self.ops[op] = stamp

        tag = ctx.read_bytes(1)
        while tag == b'\xff':
            do_tag_or_attestation(ctx.read_bytes(1))

            tag = ctx.read_bytes(1)

        do_tag_or_attestation(tag)

        return self

    def all_attestations(self):
        """Iterate over all attestations recursively

        Returns iterable of (msg, attestation)

        The iteration is over a single consistent snapshot, taken when
        all_attestations() is called: a concurrent atomic merge or
        calendar update happens either entirely before or entirely after
        the snapshot.
        """
        return Timestamp._snapshot_attestations(self._snapshot())

    @staticmethod
    def _snapshot_attestations(snapshot):
        msg, attestations, ops = snapshot
        for attestation in attestations:
            yield (msg, attestation)

        for op, child_snapshot in ops:
            yield from Timestamp._snapshot_attestations(child_snapshot)

    def str_tree(self, indent=0, verbosity=0):
        """Convert to tree (for debugging)"""

        class bcolors:
            HEADER = '\033[95m'
            OKBLUE = '\033[94m'
            OKGREEN = '\033[92m'
            WARNING = '\033[93m'
            FAIL = '\033[91m'
            ENDC = '\033[0m'
            BOLD = '\033[1m'
            UNDERLINE = '\033[4m'

        def str_result(verb, parameter, result):
            rr = ""
            if verb > 0 and result is not None:
                rr += " == "
                result_hex = b2x(result)
                if parameter is not None:
                    parameter_hex = b2x(parameter)
                    try:
                        index = result_hex.index(parameter_hex)
                        parameter_hex_highlight = bcolors.BOLD + parameter_hex + bcolors.ENDC
                        if index == 0:
                            rr += parameter_hex_highlight + result_hex[index+len(parameter_hex):]
                        else:
                            rr += result_hex[0:index] + parameter_hex_highlight
                    except ValueError:
                        rr += result_hex
                else:
                    rr += result_hex

            return rr

        r = ""
        if len(self.attestations) > 0:
            for attestation in sorted(self.attestations):
                r += " "*indent + "verify %s" % str(attestation) + str_result(verbosity, self.msg, None) + "\n"
                if attestation.__class__ == BitcoinBlockHeaderAttestation:
                    r += " "*indent + "# Bitcoin block merkle root " + b2lx(self.msg) + "\n"
                if attestation.__class__ == LitecoinBlockHeaderAttestation:
                    r += " "*indent + "# Litecoin block merkle root " + b2lx(self.msg) + "\n"

        if len(self.ops) > 1:
            for op, timestamp in sorted(self.ops.items()):
                try:
                    CTransaction.deserialize(self.msg)
                    r += " " * indent + "* Transaction id " + b2lx(
                        OpSHA256()(OpSHA256()(self.msg))) + "\n"
                except SerializationError:
                    pass
                cur_res = op(self.msg)
                cur_par = op[0] if len(op) > 0 else None
                r += " " * indent + " -> " + "%s" % str(op) + str_result(verbosity, cur_par, cur_res) + "\n"
                r += timestamp.str_tree(indent+4, verbosity=verbosity)
        elif len(self.ops) > 0:
            try:
                CTransaction.deserialize(self.msg)
                r += " " * indent + "# Transaction id " + \
                     b2lx(OpSHA256()(OpSHA256()(self.msg))) + "\n"
            except SerializationError:
                pass
            op = tuple(self.ops.keys())[0]
            cur_res = op(self.msg)
            cur_par = op[0] if len(op) > 0 else None
            r += " " * indent + "%s" % str(op) + str_result(verbosity, cur_par, cur_res) + "\n"
            r += tuple(self.ops.values())[0].str_tree(indent, verbosity=verbosity)

        return r


class DetachedTimestampFile:
    """A file containing a timestamp for another file

    Contains a timestamp, along with a header and the digest of the file.
    """

    HEADER_MAGIC = b'\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94'
    """Header magic bytes

    Designed to be give the user some information in a hexdump, while being
    identified as 'data' by the file utility.
    """

    MIN_FILE_DIGEST_LENGTH = 20 # 160-bit hash
    MAX_FILE_DIGEST_LENGTH = 32 # 256-bit hash

    MAJOR_VERSION = 1

    # While the git commit timestamps have a minor version, probably better to
    # leave it out here: unlike Git commits round-tripping is an issue when
    # timestamps are upgraded, and we could end up with bugs related to not
    # saving/updating minor version numbers correctly.

    @property
    def file_digest(self):
        """The digest of the file that was timestamped"""
        return self.timestamp.msg

    def __init__(self, file_hash_op, timestamp):
        self.file_hash_op = file_hash_op

        if len(timestamp.msg) != file_hash_op.DIGEST_LENGTH:
            raise ValueError("Timestamp message length and file_hash_op digest length differ")

        self.timestamp = timestamp

    def __repr__(self):
        return 'DetachedTimestampFile(<%s:%s>)' % (str(self.file_hash_op), binascii.hexlify(self.file_digest).decode('utf8'))

    def __eq__(self, other):
        return (self.__class__ == other.__class__ and
                self.file_hash_op == other.file_hash_op and
                self.timestamp == other.timestamp)

    @classmethod
    def from_fd(cls, file_hash_op, fd):
        fd_hash = file_hash_op.hash_fd(fd)
        return cls(file_hash_op, Timestamp(fd_hash))

    def serialize(self, ctx):
        ctx.write_bytes(self.HEADER_MAGIC)

        ctx.write_uint8(self.MAJOR_VERSION)

        self.file_hash_op.serialize(ctx)
        assert self.file_hash_op.DIGEST_LENGTH == len(self.timestamp.msg)
        ctx.write_bytes(self.timestamp.msg)

        self.timestamp.serialize(ctx)

    @classmethod
    def deserialize(cls, ctx):
        ctx.assert_magic(cls.HEADER_MAGIC)

        major = ctx.read_uint8()
        if major != cls.MAJOR_VERSION:
            raise opentimestamps.core.serialize.UnsupportedMajorVersion("Version %d detached timestamp files are not supported" % major)

        file_hash_op = CryptOp.deserialize(ctx)
        file_hash = ctx.read_bytes(file_hash_op.DIGEST_LENGTH)
        timestamp = Timestamp.deserialize(ctx, file_hash)

        ctx.assert_eof()

        return DetachedTimestampFile(file_hash_op, timestamp)

    def verify_git_path(self, path, fd, proof, root):
        """Verify a git tree path proof against a trusted root

        fd must be a binary file positioned at the start of the file this
        detached timestamp was exported for. proof is the serialized git path
        proof returned alongside this detached timestamp file. root is the
        independently obtained 32-byte trusted git-tree timestamp root.

        Returns None if the file contents, path, detached timestamp, and proof
        all derive to an attestation at root; raises
        opentimestamps.core.notary.VerificationError otherwise, including for
        invalid paths and malformed proofs.
        """
        # Imported here to avoid a circular import between git and timestamp.
        from opentimestamps.core.git import verify_git_path
        return verify_git_path(self, path, fd, proof, root)


def cat_then_unary_op(unary_op_cls, left, right):
    """Concatenate left and right, then perform a unary operation on them

    left and right can be either timestamps or bytes.

    Appropriate intermediary append/prepend operations will be created as
    needed for left and right.
    """
    if not isinstance(left, Timestamp):
        left = Timestamp(left)

    if not isinstance(right, Timestamp):
        right = Timestamp(right)

    left_append_stamp = left.ops.add(OpAppend(right.msg))
    right_prepend_stamp = right.ops.add(OpPrepend(left.msg))

    assert(left_append_stamp == right_prepend_stamp)

    # Left and right should produce the same thing, so we can set the timestamp
    # of the left to the right.
    left.ops[OpAppend(right.msg)] = right_prepend_stamp

    return right_prepend_stamp.ops.add(unary_op_cls())


def cat_sha256(left, right):
    return cat_then_unary_op(OpSHA256, left, right)


def cat_sha256d(left, right):
    sha256_timestamp = cat_sha256(left, right)
    return sha256_timestamp.ops.add(OpSHA256())


def make_merkle_tree(timestamps, binop=cat_sha256):
    """Merkelize a set of timestamps

    A merkle tree of all the timestamps is built in-place using binop() to
    timestamp each pair of timestamps. The exact algorithm used is structurally
    identical to a merkle-mountain-range, although leaf sums aren't committed.
    As this function is under the consensus-critical core, it's guaranteed that
    the algorithm will not be changed in the future.

    Returns the timestamp for the tip of the tree.
    """

    stamps = timestamps
    while True:
        stamps = iter(stamps)

        try:
            prev_stamp = next(stamps)
        except StopIteration:
            raise ValueError("Need at least one timestamp")

        next_stamps = []
        for stamp in stamps:
            if prev_stamp is not None:
                next_stamps.append(binop(prev_stamp, stamp))
                prev_stamp = None
            else:
                prev_stamp = stamp

        if not next_stamps:
            return prev_stamp

        if prev_stamp is not None:
            next_stamps.append(prev_stamp)

        stamps = next_stamps
