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

import threading
import unittest

from opentimestamps.core.notary import *
from opentimestamps.core.serialize import *
from opentimestamps.core.timestamp import *
from opentimestamps.core.op import *

class Test_Timestamp(unittest.TestCase):
    def test_add_op(self):
        """Adding operations to timestamps"""
        t = Timestamp(b'abcd')
        t.ops.add(OpAppend(b'efgh'))
        self.assertEqual(t.ops[OpAppend(b'efgh')], Timestamp(b'abcdefgh'))

        # The second add should succeed with the timestamp unchanged
        t.ops.add(OpAppend(b'efgh'))
        self.assertEqual(t.ops[OpAppend(b'efgh')], Timestamp(b'abcdefgh'))

    def test_set_result_timestamp(self):
        """Setting an op result timestamp"""
        t1 = Timestamp(b'foo')
        t2 = t1.ops.add(OpAppend(b'bar'))
        t3 = t2.ops.add(OpAppend(b'baz'))

        self.assertEqual(t1.ops[OpAppend(b'bar')].ops[OpAppend(b'baz')].msg, b'foobarbaz')

        t1.ops[OpAppend(b'bar')] = Timestamp(b'foobar')

        self.assertTrue(OpAppend(b'baz') not in t1.ops[OpAppend(b'bar')].ops)

    def test_set_fail_if_wrong_message(self):
        """Setting an op result timestamp fails if the messages don't match"""
        t = Timestamp(b'abcd')
        t.ops.add(OpSHA256())

        with self.assertRaises(ValueError):
            t.ops[OpSHA256()] = Timestamp(b'wrong')

    def test_merge(self):
        """Merging timestamps"""
        with self.assertRaises(ValueError):
            Timestamp(b'a').merge(Timestamp(b'b'))

        t1 = Timestamp(b'a')
        t2 = Timestamp(b'a')
        t2.attestations.add(PendingAttestation('foobar'))

        t1.merge(t2)
        self.assertEqual(t1, t2)

        # FIXME: more tests

    def test_merge_atomic(self):
        """Atomically merging timestamps"""
        target = Timestamp(b'a')
        target.attestations.add(PendingAttestation('mine'))

        other = Timestamp(b'a')
        other.attestations.add(PendingAttestation('theirs'))
        other_child = other.ops.add(OpAppend(b'y'))
        other_child.attestations.add(PendingAttestation('theirs-child'))

        # Success returns None, and witnesses on the same operation path
        # are unioned
        self.assertIsNone(target.merge(other, atomic=True))
        self.assertEqual(target.attestations, {PendingAttestation('mine'), PendingAttestation('theirs')})
        self.assertEqual(target.ops[OpAppend(b'y')].attestations, {PendingAttestation('theirs-child')})

        # other is unchanged
        self.assertEqual(other.attestations, {PendingAttestation('theirs')})
        self.assertEqual(other.ops[OpAppend(b'y')].attestations, {PendingAttestation('theirs-child')})
        self.assertEqual(len(other.ops), 1)

        # Merging again doesn't add any witnesses
        target.merge(other, atomic=True)
        self.assertEqual(target.attestations, {PendingAttestation('mine'), PendingAttestation('theirs')})
        self.assertEqual(len(target.ops), 1)
        self.assertEqual(len(list(target.all_attestations())), 3)

    def test_merge_atomic_type_error(self):
        """Atomic merge of a non-Timestamp raises TypeError"""
        target = Timestamp(b'a')
        for not_a_timestamp in (None, b'a', 42, Timestamp):
            with self.assertRaises(TypeError):
                target.merge(not_a_timestamp, atomic=True)
        self.assertEqual(target, Timestamp(b'a'))

    def test_merge_atomic_different_messages(self):
        """Atomic merge of timestamps for different messages raises ValueError"""
        target = Timestamp(b'a')
        other = Timestamp(b'b')
        other.attestations.add(PendingAttestation('theirs'))

        with self.assertRaises(ValueError):
            target.merge(other, atomic=True)

        # Nothing leaked from the failed merge
        self.assertEqual(target, Timestamp(b'a'))
        self.assertEqual(other.attestations, {PendingAttestation('theirs')})

    def test_merge_atomic_message_mismatch(self):
        """Atomic merge rejects a child whose message doesn't match the op"""
        other = Timestamp(b'a')
        other.attestations.add(PendingAttestation('theirs'))
        # OpSet.__setitem__ doesn't validate the message for a new op
        other.ops[OpSHA256()] = Timestamp(b'not-sha256-of-a')

        target = Timestamp(b'a')
        with self.assertRaises(ValueError):
            target.merge(other, atomic=True)

        # Nothing leaked: neither the attestation nor the op
        self.assertEqual(target, Timestamp(b'a'))

        # other is unchanged
        self.assertEqual(other.attestations, {PendingAttestation('theirs')})
        self.assertEqual(other.ops[OpSHA256()].msg, b'not-sha256-of-a')

        # The legacy non-atomic merge still leaks partial changes
        legacy_target = Timestamp(b'a')
        with self.assertRaises(ValueError):
            legacy_target.merge(other)
        self.assertEqual(legacy_target.attestations, {PendingAttestation('theirs')})

        legacy_target = Timestamp(b'a')
        with self.assertRaises(ValueError):
            legacy_target.merge(other, atomic=False)
        self.assertEqual(legacy_target.attestations, {PendingAttestation('theirs')})

    def test_merge_atomic_cycle(self):
        """Atomic merge rejects a timestamp containing a cycle"""
        other = Timestamp(b'a')
        other.attestations.add(PendingAttestation('theirs'))
        child = other.ops.add(OpAppend(b'y'))
        # OpSet.__setitem__ doesn't validate the message for a new op,
        # so a cycle back to the root can be created
        child.ops[OpAppend(b'z')] = other

        target = Timestamp(b'a')
        with self.assertRaises(ValueError):
            target.merge(other, atomic=True)

        # Nothing leaked, and other is unchanged
        self.assertEqual(target, Timestamp(b'a'))
        self.assertEqual(other.attestations, {PendingAttestation('theirs')})
        self.assertIs(other.ops[OpAppend(b'y')].ops[OpAppend(b'z')], other)

    def test_merge_atomic_deeply_nested(self):
        """Atomic merge of deeply nested timestamps doesn't overflow the stack"""
        depth = 2000
        other = Timestamp(b'a')
        deepest = other
        for i in range(depth):
            deepest = deepest.ops.add(OpAppend(b'x'))
        deepest.attestations.add(PendingAttestation('deep'))

        target = Timestamp(b'a')
        self.assertIsNone(target.merge(other, atomic=True))
        self.assertEqual(target.ops[OpAppend(b'x')].ops[OpAppend(b'x')].msg, b'axx')

        # And again, idempotently
        target.merge(other, atomic=True)

    def test_all_attestations_snapshot(self):
        """all_attestations() iterates the version current at call time"""
        t = Timestamp(b'a')
        t.attestations.add(PendingAttestation('one'))
        t.ops.add(OpAppend(b'x')).attestations.add(PendingAttestation('child'))

        it = t.all_attestations()
        t.attestations.add(PendingAttestation('two'))

        self.assertEqual(sorted(att for msg, att in it),
                         [PendingAttestation('child'), PendingAttestation('one')])




    def test_serialization(self):
        """Timestamp serialization/deserialization"""
        def T(expected_instance, expected_serialized):
            ctx = BytesSerializationContext()
            expected_instance.serialize(ctx)
            actual_serialized = ctx.getbytes()

            self.assertEqual(expected_serialized, actual_serialized)

            actual_instance = Timestamp.deserialize(BytesDeserializationContext(expected_serialized), expected_instance.msg)
            self.assertEqual(expected_instance, actual_instance)


        stamp = Timestamp(b'foo')
        stamp.attestations.add(PendingAttestation('foobar'))

        T(stamp, b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobar')

        stamp.attestations.add(PendingAttestation('barfoo'))
        T(stamp, b'\xff' + (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'barfoo') + \
                 (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobar'))


        stamp.attestations.add(PendingAttestation('foobaz'))
        T(stamp, b'\xff' + (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'barfoo') + \
                 b'\xff' + (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobar') + \
                 (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobaz'))

        sha256_stamp = stamp.ops.add(OpSHA256())

        # Should fail - empty timestamps can't be serialized
        with self.assertRaises(ValueError):
            ctx = BytesSerializationContext()
            stamp.serialize(ctx)

        sha256_stamp.attestations.add(PendingAttestation('deeper'))
        T(stamp, b'\xff' + (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'barfoo') + \
                 b'\xff' + (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobar') + \
                 b'\xff' + (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobaz') + \
                 b'\x08' + (b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'deeper'))

    def test_deserialization_invalid_op_msg(self):
        """Timestamp deserialization when message is invalid for op"""
        serialized = (b'\xf0\x01\x00' + # OpAppend(b'\x00')
                      b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'barfoo') # perfectly valid pending attestation

        # Perfectly ok, results is 4096 bytes long
        Timestamp.deserialize(BytesDeserializationContext(serialized), b'.'*4095)

        with self.assertRaises(DeserializationError):
            # Not ok, result would be 4097 bytes long
            Timestamp.deserialize(BytesDeserializationContext(serialized), b'.'*4096)

    def test_deserialization_invalid_op_msg_2(self):
        """Deserialization of a timestamp that exceeds the recursion limit"""
        serialized = (b'\x08'*256 + # OpSHA256, 256 times
                      b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'barfoo') # perfectly valid pending attestation

        with self.assertRaises(RecursionLimitError):
            Timestamp.deserialize(BytesDeserializationContext(serialized), b'')

    def test_str_tree(self):
        """Converting timestamp to tree"""
        t = Timestamp(b'')
        t.ops.add(OpAppend(b'\x01'))
        t.ops.add(OpSHA256())
        self.assertEqual(t.str_tree(), " -> sha256\n -> append 01\n")

    def test_equality(self):
        """Checking timestamp equality"""
        t1 = Timestamp(b'')
        t1.attestations = {BitcoinBlockHeaderAttestation(1), PendingAttestation("")}
        t2 = Timestamp(b'')
        self.assertFalse(t1 == t2)
        t2.attestations = {PendingAttestation(""), BitcoinBlockHeaderAttestation(1)}
        self.assertTrue(t1 == t2)

    def test_deserialization_repeated_op(self):
        """Deserialization fails if an op is repeated at the same node"""
        t = Timestamp(b'')
        t.ops.add(OpSHA256()).attestations.add(PendingAttestation(''))
        ctx = BytesSerializationContext()
        t.serialize(ctx)
        branch = ctx.getbytes()
        Timestamp.deserialize(BytesDeserializationContext(branch), b'')

        ctx = BytesDeserializationContext(b'\xff' + branch + branch)
        with self.assertRaises(DeserializationError):
            Timestamp.deserialize(ctx, b'')


class Test_Timestamp_concurrency(unittest.TestCase):
    def test_merge_completes_while_serialize_paused(self):
        """A merge completes even while serialize() is paused in write_bytes"""
        target = Timestamp(b'commitment')
        target.attestations.add(PendingAttestation('a'))

        other = Timestamp(b'commitment')
        other.attestations.add(PendingAttestation('b'))

        started = threading.Event()
        release = threading.Event()

        class PausingContext(BytesSerializationContext):
            def write_bytes(self, value):
                started.set()
                release.wait(10)
                super().write_bytes(value)

        ctx = PausingContext()
        errors = []

        def do_serialize():
            try:
                target.serialize(ctx)
            except Exception as exp:
                errors.append(exp)

        serialize_thread = threading.Thread(target=do_serialize, daemon=True)
        serialize_thread.start()
        try:
            # The snapshot has been taken and serialize() is paused in
            # write_bytes(); the merge must complete regardless
            self.assertTrue(started.wait(10))

            merge_done = threading.Event()
            def do_merge():
                target.merge(other, atomic=True)
                merge_done.set()

            merge_thread = threading.Thread(target=do_merge, daemon=True)
            merge_thread.start()
            merge_thread.join(10)
            self.assertTrue(merge_done.is_set())
        finally:
            release.set()

        serialize_thread.join(10)
        self.assertFalse(serialize_thread.is_alive())
        self.assertEqual(errors, [])

        # The serialized bytes are the pre-merge version...
        serialized = Timestamp.deserialize(BytesDeserializationContext(ctx.getbytes()), b'commitment')
        self.assertEqual(serialized.attestations, {PendingAttestation('a')})

        # ...while the timestamp itself has both attestations
        self.assertEqual(target.attestations, {PendingAttestation('a'), PendingAttestation('b')})

    def test_merge_completes_while_detached_serialize_paused(self):
        """A merge completes while DetachedTimestampFile.serialize() is paused"""
        target = Timestamp(b'\xaa' * 32)
        target.attestations.add(PendingAttestation('a'))

        other = Timestamp(b'\xaa' * 32)
        other.attestations.add(PendingAttestation('b'))

        started = threading.Event()
        release = threading.Event()

        class PausingContext(BytesSerializationContext):
            def write_bytes(self, value):
                started.set()
                release.wait(10)
                super().write_bytes(value)

        ctx = PausingContext()
        detached = DetachedTimestampFile(OpSHA256(), target)
        errors = []

        def do_serialize():
            try:
                detached.serialize(ctx)
            except Exception as exp:
                errors.append(exp)

        serialize_thread = threading.Thread(target=do_serialize, daemon=True)
        serialize_thread.start()
        try:
            self.assertTrue(started.wait(10))

            merge_done = threading.Event()
            def do_merge():
                target.merge(other, atomic=True)
                merge_done.set()

            merge_thread = threading.Thread(target=do_merge, daemon=True)
            merge_thread.start()
            merge_thread.join(10)
            self.assertTrue(merge_done.is_set())
        finally:
            release.set()

        serialize_thread.join(10)
        self.assertFalse(serialize_thread.is_alive())
        self.assertEqual(errors, [])

        # The merge landed before the timestamp snapshot was taken, so
        # the exported proof is the post-merge version
        exported = DetachedTimestampFile.deserialize(BytesDeserializationContext(ctx.getbytes()))
        self.assertEqual(exported.timestamp.attestations, {PendingAttestation('a'), PendingAttestation('b')})
        self.assertEqual(target.attestations, {PendingAttestation('a'), PendingAttestation('b')})

    def test_atomic_merges_serialize_with_all_attestations(self):
        """all_attestations() only ever observes one version of the tree"""
        target = Timestamp(b'commitment')
        n = 30
        fanout = 8
        done = threading.Event()
        inconsistencies = []
        errors = []

        def reader():
            try:
                while not done.is_set():
                    # attestations seen per node message
                    seen = {}
                    for msg, attestation in target.all_attestations():
                        if isinstance(attestation, PendingAttestation) and attestation.uri.startswith('p:'):
                            seen.setdefault(msg, set()).add(int(attestation.uri[2:]))
                    # Each atomic merge adds p:i to every node together,
                    # so a single version never has it on one node only
                    versions = set(frozenset(v) for v in seen.values())
                    if len(versions) > 1:
                        inconsistencies.append(seen)
            except Exception as exp:
                errors.append(exp)

        def merger():
            try:
                for i in range(n):
                    other = Timestamp(b'commitment')
                    for j in range(fanout):
                        other.ops.add(OpAppend(bytes([j]))).attestations.add(PendingAttestation('p:%d' % i))
                    target.merge(other, atomic=True)
            except Exception as exp:
                errors.append(exp)
            finally:
                done.set()

        readers = [threading.Thread(target=reader, daemon=True) for _ in range(3)]
        for thread in readers:
            thread.start()
        merger()
        for thread in readers:
            thread.join(10)

        self.assertEqual(errors, [])
        self.assertEqual(inconsistencies, [])

        # All merges landed on every path
        final = {}
        for msg, attestation in target.all_attestations():
            final.setdefault(msg, set()).add(attestation)
        for j in range(fanout):
            self.assertEqual(final[b'commitment' + bytes([j])],
                             {PendingAttestation('p:%d' % i) for i in range(n)})


class Test_DetachedTimestampFile(unittest.TestCase):
    def test_create_from_file(self):
        file_stamp = DetachedTimestampFile.from_fd(OpSHA256(), io.BytesIO(b''))
        self.assertEqual(file_stamp.file_digest, bytes.fromhex('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'))

    def test_hash_fd(self):
        file_stamp = DetachedTimestampFile.from_fd(OpSHA256(), io.BytesIO(b''))

        result = file_stamp.file_hash_op.hash_fd(io.BytesIO(b''))
        self.assertEqual(result, bytes.fromhex('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'))

    def test_serialization(self):
        def T(expected_instance, expected_serialized):
            ctx = BytesSerializationContext()
            expected_instance.serialize(ctx)
            actual_serialized = ctx.getbytes()

            self.assertEqual(expected_serialized, actual_serialized)

            actual_instance = DetachedTimestampFile.deserialize(BytesDeserializationContext(expected_serialized))
            self.assertEqual(expected_instance, actual_instance)

        file_stamp = DetachedTimestampFile.from_fd(OpSHA256(), io.BytesIO(b''))
        file_stamp.timestamp.attestations.add(PendingAttestation('foobar'))

        T(file_stamp, (b'\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94' +
                       b'\x01' + # major version
                       b'\x08' + bytes.fromhex('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') +
                       b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobar'))

    def test_deserialization_failures(self):
        """Deserialization failures"""

        for serialized, expected_error in ((b'', BadMagicError),
                                           (b'\x00Not a OpenTimestamps Proof \x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01', BadMagicError),
                                           (b'\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x00', UnsupportedMajorVersion),
                                           (b'\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01' +
                                            b'\x42' + # Not a valid opcode
                                            b'\x00'*32 +
                                            b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobar', DeserializationError),
                                           (b'\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01' +
                                             b'\x08' + bytes.fromhex('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') +
                                             b'\x00' + bytes.fromhex('83dfe30d2ef90c8e' + '07' + '06') + b'foobar' +
                                             b'trailing garbage', TrailingGarbageError)):

            with self.assertRaises(expected_error):
                ctx = BytesDeserializationContext(serialized)
                DetachedTimestampFile.deserialize(ctx)

    def test_keccak256_is_not_a_file_hash_op(self):
        """Keccak256 can't be the file hash op of a detached timestamp"""
        ctx = BytesDeserializationContext(DetachedTimestampFile.HEADER_MAGIC + b'\x01' + OpKECCAK256.TAG + bytes(32) + b'\x00' + PendingAttestation.TAG + b'\x01\x00')
        with self.assertRaises(DeserializationError):
            DetachedTimestampFile.deserialize(ctx)

        # but it remains valid within a timestamp
        t = Timestamp(b'')
        t.ops.add(OpKECCAK256()).attestations.add(PendingAttestation(''))
        ctx = BytesSerializationContext()
        t.serialize(ctx)
        self.assertEqual(Timestamp.deserialize(BytesDeserializationContext(ctx.getbytes()), b''), t)


class Test_cat_sha256(unittest.TestCase):
    def test(self):
        left = Timestamp(b'foo')
        right = Timestamp(b'bar')

        stamp_left_right= cat_sha256(left, right)
        self.assertEqual(stamp_left_right.msg, bytes.fromhex('c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4a3960714caef0c4f2'))

        righter = Timestamp(b'baz')
        stamp_righter = cat_sha256(stamp_left_right, righter)
        self.assertEqual(stamp_righter.msg, bytes.fromhex('23388b16c66f1fa37ef14af8eb081712d570813e2afb8c8ae86efa726f3b7276'))


class Test_make_merkle_tree(unittest.TestCase):
    def test(self):
        def T(n, expected_merkle_root):
            roots = [Timestamp(bytes([i])) for i in range(n)]
            tip = make_merkle_tree(roots)

            self.assertEqual(tip.msg, expected_merkle_root)

            for root in roots:
                pass # FIXME: check all roots lead to same timestamp

        # Returned unchanged!
        T(1, bytes.fromhex('00'))

        # Manually calculated w/ pen-and-paper
        T(2, bytes.fromhex('b413f47d13ee2fe6c845b2ee141af81de858df4ec549a58b7970bb96645bc8d2'))
        T(3, bytes.fromhex('e6aa639123d8aac95d13d365ec3779dade4b49c083a8fed97d7bfc0d89bb6a5e'))
        T(4, bytes.fromhex('7699a4fdd6b8b6908a344f73b8f05c8e1400f7253f544602c442ff5c65504b24'))
        T(5, bytes.fromhex('aaa9609d0c949fee22c1c941a4432f32dc1c2de939e4af25207f0dc62df0dbd8'))
        T(6, bytes.fromhex('ebdb4245f648b7e77b60f4f8a99a6d0529d1d372f98f35478b3284f16da93c06'))
        T(7, bytes.fromhex('ba4603a311279dea32e8958bfb660c86237157bf79e6bfee857803e811d91b8f'))
