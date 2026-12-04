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

import unittest

import dbm
import git
import io
import os
import stat
import subprocess
import tempfile

from bitcoin.core import b2x

from opentimestamps.core.timestamp import *
from opentimestamps.core.op import *
from opentimestamps.core.git import *
from opentimestamps.core.notary import PendingAttestation, VerificationError
from opentimestamps.core.serialize import (BytesDeserializationContext,
                                          BytesSerializationContext)

class Test_GitTreeTimestamper(unittest.TestCase):

    def setUp(self):
        self.db_dirs = []

    def tearDown(self):
        for d in self.db_dirs:
            d.cleanup()
        del self.db_dirs

    def make_stamper(self, commit):
        # Yes, we're using our own git repo as the test data!
        repo = git.Repo(__file__ + '../../../../../')
        db_dir = tempfile.TemporaryDirectory()
        self.db_dirs.append(db_dir)
        db = dbm.open(db_dir.name + '/db', 'c')
        tree = repo.commit(commit).tree
        return GitTreeTimestamper(tree, db=db)

    def test_blobs(self):
        """Git blob hashing"""

        stamper = self.make_stamper("53c68bc976c581636b84c82fe814fab178adf8a6")

        for expected_hexdigest, path in (('9e34b52cfa5724a4d87e9f7f47e2699c14d918285a20bf47f5a2a7345999e543', 'LICENSE'),
                                         ('ef83ecaca007e8afbfcca834b75510a98b6c10036374bb0d9f42a63f69efcd11', 'opentimestamps/__init__.py'),
                                         ('ef83ecaca007e8afbfcca834b75510a98b6c10036374bb0d9f42a63f69efcd11', 'opentimestamps/tests/__init__.py'),
                                         ('745bd9059cf01edabe3a61198fe1147e01ff57eec69e29f2e617b8e376427082', 'opentimestamps/tests/core/test_core.py'),
                                         ('ef83ecaca007e8afbfcca834b75510a98b6c10036374bb0d9f42a63f69efcd11', 'opentimestamps/tests/core/__init__.py'),
                                         ('7cd2b5a8723814be27fe6b224cc76e52275b1ff149de157ce374d290d032e875', 'opentimestamps/core/__init__.py'),
                                         ('d41fb0337e687b26f3f5dd61d10ec5080ff0bdc32f90f2022f7e2d9eeba91442', 'README')):

            stamp = stamper[path]
            actual_hexdigest = b2x(stamp.file_digest)
            self.assertEqual(expected_hexdigest, actual_hexdigest)

        stamper = self.make_stamper("30f6c357d578e0921dc6fffd67e2af1ce1ca0ff2")
        empty_stamp = stamper["empty"]
        self.assertEqual(empty_stamp.file_digest, bytes.fromhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))

    def test_empty_tree(self):
        """Git tree with a single empty file"""
        stamper = self.make_stamper("30f6c357d578e0921dc6fffd67e2af1ce1ca0ff2")

        # There's a single empty file in this directory. Thus the nonce_key is:
        nonce_key = OpSHA256()(OpSHA256()(b'') + # one empty file
                               b'\x01\x89\x08\x0c\xfb\xd0\xe8\x08') # tag

        nonce1 = OpSHA256()(OpSHA256()(b'') + nonce_key)
        assert nonce1[0] & 0b1 == 1
        nonce2 = OpSHA256()(nonce1)

        self.assertEqual(stamper.timestamp.msg,
                         OpSHA256()(b''))
        self.assertEqual(stamper.timestamp.msg, b"\xe3\xb0\xc4B\x98\xfc\x1c\x14\x9a\xfb\xf4\xc8\x99o\xb9$'\xaeA\xe4d\x9b\x93L\xa4\x95\x99\x1bxR\xb8U")

    def test_two_file_tree(self):
        """Git tree with a two files"""
        stamper = self.make_stamper("78eb5cdc1ec638be72d6fb7a38c4d24f2be5d081")

        nonce_key = OpSHA256()(OpSHA256()(b'a\n') +
                               OpSHA256()(b'b\n') +
                               b'\x01\x89\x08\x0c\xfb\xd0\xe8\x08') # tag

        n_a_nonce1 = OpSHA256()(OpSHA256()(b'a\n') + nonce_key)
        assert n_a_nonce1[0] & 0b1 == 0
        n_a_nonce2 = OpSHA256()(n_a_nonce1)
        n_a = OpSHA256()(OpSHA256()(b'a\n') + n_a_nonce2)

        n_b_nonce1 = OpSHA256()(OpSHA256()(b'b\n') + nonce_key)
        assert n_b_nonce1[0] & 0b1 == 0
        n_b_nonce2 = OpSHA256()(n_b_nonce1)
        n_b = OpSHA256()(OpSHA256()(b'b\n') + n_b_nonce2)

        self.assertEqual(stamper.timestamp.msg,
                         OpSHA256()(n_a + n_b))
        self.assertEqual(stamper.timestamp.msg, b's\x0e\xc2h\xd4\xb3\xa5\xd4\xe6\x0e\xe9\xb2t\x89@\x95\xc8c_F3\x81a=\xc2\xd4qy\xaf\x8e\xa0\x87')

    def test_tree_with_children(self):
        """Git tree with child trees"""
        stamper = self.make_stamper("b22192fffb9aad27eb57986e7fe89f8047340346")

        # These correspond to the final values from the test_empty_tree() and
        # test_two_file_tree() test cases above; git git commit we're testing
        # has the trees associated with those test cases in the one/ and two/
        # directories respectively.
        d_one = b"\xe3\xb0\xc4B\x98\xfc\x1c\x14\x9a\xfb\xf4\xc8\x99o\xb9$'\xaeA\xe4d\x9b\x93L\xa4\x95\x99\x1bxR\xb8U"
        d_two = b's\x0e\xc2h\xd4\xb3\xa5\xd4\xe6\x0e\xe9\xb2t\x89@\x95\xc8c_F3\x81a=\xc2\xd4qy\xaf\x8e\xa0\x87'

        nonce_key = OpSHA256()(d_one + d_two +
                               b'\x01\x89\x08\x0c\xfb\xd0\xe8\x08') # tag

        n_one_nonce1 = OpSHA256()(d_one + nonce_key)
        assert n_one_nonce1[0] & 0b1 == 0
        n_one_nonce2 = OpSHA256()(n_one_nonce1)
        n_one = OpSHA256()(d_one + n_one_nonce2)

        n_two_nonce1 = OpSHA256()(d_two + nonce_key)
        assert n_two_nonce1[0] & 0b1 == 0
        n_two_nonce2 = OpSHA256()(n_two_nonce1)
        n_two = OpSHA256()(d_two + n_two_nonce2)

        self.assertEqual(stamper.timestamp.msg,
                         OpSHA256()(n_one + n_two))

    def test_tree_with_prefix_matching_blob(self):
        """Git tree with prefix matching blob"""
        stamper = self.make_stamper("75736a2524c624c1a08a574938686f83de5a8a86")

        two_a_stamp = stamper['two/a']

    def test_submodule(self):
        """Git tree with submodule"""
        stamper = self.make_stamper("a3efe73f270866bc8d8f6ce01d22c02f14b21a1a")

        self.assertEqual(stamper.timestamp.msg,
                         OpSHA256()(bytes.fromhex('48b96efa66e2958e955a31a7d9b8f2ac8384b8b9')))

    def test_dangling_symlink(self):
        """Git tree with dangling symlink"""
        stamper = self.make_stamper("a59620c107a67c4b6323e6e96aed9929d6a89618")

        self.assertEqual(stamper.timestamp.msg,
                         OpSHA256()(b'does-not-exist'))

    def test_huge_tree(self):
        """Really big git tree"""
        # would cause the OpSHA256 length limits to be exceeded if it were used
        # directly
        stamper = self.make_stamper("a52fe6e3d4b15057ff41df0509dd302bc5863c29")

        self.assertEqual(stamper.timestamp.msg,
                         b'\x1dW\x9c\xea\x94&`\xc2\xfb\xba \x19Q\x0f\xdb\xf0\x7f\x14\xe3\x14zb\t\xdb\xcf\xf93I\xe9h\xb9\x8d')


class Test_GitPathBinding(unittest.TestCase):
    """bind_paths=True path-commitment construction"""

    def setUp(self):
        self.db_dirs = []
        self.repo = git.Repo(__file__ + '../../../../../')
        # Commit whose tree contains identical empty blobs at two paths,
        # plus nested trees: t, one/nothing, two/a, two/b.
        self.equal_blob_commit = "75736a2524c624c1a08a574938686f83de5a8a86"
        # Commit with child trees one/ (single empty file) and two/.
        self.children_commit = "b22192fffb9aad27eb57986e7fe89f8047340346"

    def tearDown(self):
        for d in self.db_dirs:
            d.cleanup()
        del self.db_dirs

    def make_stamper(self, commit, bind_paths=True, **kwargs):
        db_dir = tempfile.TemporaryDirectory()
        self.db_dirs.append(db_dir)
        db = dbm.open(db_dir.name + '/db', 'c')
        tree = self.repo.commit(commit).tree
        return GitTreeTimestamper(tree, db=db, bind_paths=bind_paths, **kwargs)

    def make_temp_repo(self):
        """Create an isolated git repo; returns (path, Repo), cleaned up later"""
        repo_dir = tempfile.TemporaryDirectory()
        self.db_dirs.append(repo_dir)
        d = repo_dir.name
        subprocess.run(['git', 'init', '-q'], cwd=d, check=True)
        subprocess.run(['git', 'config', 'user.email', 'test@example.com'], cwd=d, check=True)
        subprocess.run(['git', 'config', 'user.name', 'test'], cwd=d, check=True)
        return d, git.Repo(d)

    def commit(self, repo_dir, message):
        subprocess.run(['git', 'add', '-A'], cwd=repo_dir, check=True)
        subprocess.run(['git', 'commit', '-q', '-m', message], cwd=repo_dir, check=True)

    def read_blob(self, commit, path):
        # A fresh stream each time: GitPython reuses a stream object once read.
        return self.repo.commit(commit).tree[path].data_stream.read()

    def test_default_and_false_leave_construction_unchanged(self):
        """Omitting bind_paths or passing False gives the legacy construction"""
        explicit_false = self.make_stamper(self.children_commit, bind_paths=False)
        default = GitTreeTimestamper(self.repo.commit(self.children_commit).tree,
                                     db=self._new_db())
        self.assertFalse(default.bind_paths)
        self.assertEqual(default.timestamp.msg, explicit_false.timestamp.msg)
        # No path proofs are computed when binding is off.
        self.assertEqual(default._path_proofs, {})

    def _new_db(self):
        db_dir = tempfile.TemporaryDirectory()
        self.db_dirs.append(db_dir)
        return dbm.open(db_dir.name + '/db', 'c')

    def test_bound_root_differs_from_legacy(self):
        bound = self.make_stamper(self.children_commit, bind_paths=True)
        legacy = self.make_stamper(self.children_commit, bind_paths=False)
        self.assertNotEqual(bound.timestamp.msg, legacy.timestamp.msg)

    def test_root_independent_of_cache(self):
        """Same tree stamped with two empty caches yields the same bound root"""
        first = self.make_stamper(self.children_commit, bind_paths=True)
        second = self.make_stamper(self.children_commit, bind_paths=True)
        self.assertEqual(first.timestamp.msg, second.timestamp.msg)

        # And it stays stable if the cache is actually populated first.
        warm_db_dir = tempfile.TemporaryDirectory()
        self.db_dirs.append(warm_db_dir)
        warm_db = dbm.open(warm_db_dir.name + '/db', 'c')
        GitTreeTimestamper(self.repo.commit(self.children_commit).tree,
                           db=warm_db, bind_paths=True)
        warm = GitTreeTimestamper(self.repo.commit(self.children_commit).tree,
                                  db=warm_db, bind_paths=True)
        self.assertEqual(warm.timestamp.msg, first.timestamp.msg)

    def test_moving_a_file_changes_bound_root_only(self):
        """Moving identical contents to another path changes the bound root"""
        d, repo = self.make_temp_repo()
        with open(os.path.join(d, 'x'), 'wb') as f:
            f.write(b'same contents')
        self.commit(d, 'one')
        before_tree = repo.commit().tree

        os.rename(os.path.join(d, 'x'), os.path.join(d, 'y'))
        self.commit(d, 'moved')
        after_tree = repo.commit().tree

        bound_before = GitTreeTimestamper(before_tree, db=self._new_db(), bind_paths=True)
        bound_after = GitTreeTimestamper(after_tree, db=self._new_db(), bind_paths=True)
        self.assertNotEqual(bound_before.timestamp.msg, bound_after.timestamp.msg)

        # The legacy construction is content-only, so the move must not matter.
        legacy_before = GitTreeTimestamper(before_tree, db=self._new_db())
        legacy_after = GitTreeTimestamper(after_tree, db=self._new_db())
        self.assertEqual(legacy_before.timestamp.msg, legacy_after.timestamp.msg)

    def test_non_default_hash_rejected(self):
        tree = self.repo.commit(self.children_commit).tree
        with self.assertRaises(ValueError):
            GitTreeTimestamper(tree, db=self._new_db(), bind_paths=True,
                               file_hash_op=OpSHA1())
        with self.assertRaises(ValueError):
            GitTreeTimestamper(tree, db=self._new_db(), bind_paths=True,
                               tree_hash_op=OpSHA1())
        # Non-default hashes remain fine when not binding.
        GitTreeTimestamper(tree, db=self._new_db(), bind_paths=False,
                           file_hash_op=OpSHA1())


class Test_GitPathExportVerify(unittest.TestCase):
    """export_path() and DetachedTimestampFile.verify_git_path()"""

    def setUp(self):
        self.db_dirs = []
        self.repo = git.Repo(__file__ + '../../../../../')
        self.equal_blob_commit = "75736a2524c624c1a08a574938686f83de5a8a86"
        self.children_commit = "b22192fffb9aad27eb57986e7fe89f8047340346"
        self.attestation = PendingAttestation('https://example.com')

    def tearDown(self):
        for d in self.db_dirs:
            d.cleanup()
        del self.db_dirs

    def _new_db(self):
        db_dir = tempfile.TemporaryDirectory()
        self.db_dirs.append(db_dir)
        return dbm.open(db_dir.name + '/db', 'c')

    def make_stamper(self, commit, bind_paths=True, attest=True):
        tree = self.repo.commit(commit).tree
        stamper = GitTreeTimestamper(tree, db=self._new_db(), bind_paths=bind_paths)
        if attest:
            stamper.timestamp.attestations.add(self.attestation)
        return stamper

    def read_blob(self, commit, path):
        return self.repo.commit(commit).tree[path].data_stream.read()

    def deserialize(self, ots):
        return DetachedTimestampFile.deserialize(BytesDeserializationContext(ots))

    def test_export_returns_bytes_and_roundtrips(self):
        stamper = self.make_stamper(self.children_commit)
        ots, proof = stamper.export_path('two/a')
        self.assertIsInstance(ots, bytes)
        self.assertIsInstance(proof, bytes)

        # The ots reads back as a detached timestamp file...
        detached = self.deserialize(ots)
        # ...and the proof round-trips through serialization.
        git_proof = GitPathProof.deserialize(BytesDeserializationContext(proof))
        ctx = BytesSerializationContext()
        git_proof.serialize(ctx)
        self.assertEqual(ctx.getbytes(), proof)

        # The read-back ots carries an attestation on the exported root.
        attested_msgs = [msg for msg, att in detached.timestamp.all_attestations()]
        self.assertIn(stamper.timestamp.msg, attested_msgs)

    def test_verify_returns_none_on_success(self):
        stamper = self.make_stamper(self.children_commit)
        root = stamper.timestamp.msg
        for path in ('two/a', 'two/b', 'one/nothing'):
            ots, proof = stamper.export_path(path)
            detached = self.deserialize(ots)
            contents = self.read_blob(self.children_commit, path)
            self.assertIsNone(
                detached.verify_git_path(path, io.BytesIO(contents), proof, root))

    def test_privacy_no_other_paths_or_contents(self):
        stamper = self.make_stamper(self.children_commit)
        ots, proof = stamper.export_path('two/a')
        # Paths and contents of the other entries must not appear in the clear.
        for secret in (b'two/b', b'one/nothing', b'b\n', b''):
            if secret:
                self.assertNotIn(secret, ots)
                self.assertNotIn(secret, proof)
        # Every merkle sibling in the proof is exactly a 32-byte hash.
        git_proof = GitPathProof.deserialize(BytesDeserializationContext(proof))
        for segment, nonce2, nonce_prepend, merkle_levels in git_proof.levels:
            for level in merkle_levels:
                self.assertEqual(len(level.sibling), 32)

    def test_same_content_different_path_swaps_rejected(self):
        # t and one/nothing are byte-identical empty blobs.
        stamper = self.make_stamper(self.equal_blob_commit)
        root = stamper.timestamp.msg
        contents = self.read_blob(self.equal_blob_commit, 't')
        self.assertEqual(contents,
                         self.read_blob(self.equal_blob_commit, 'one/nothing'))

        ots_t, proof_t = stamper.export_path('t')
        ots_n, proof_n = stamper.export_path('one/nothing')
        det_t = self.deserialize(ots_t)
        det_n = self.deserialize(ots_n)

        # Both legitimate combinations verify.
        self.assertIsNone(det_t.verify_git_path('t', io.BytesIO(contents), proof_t, root))
        self.assertIsNone(det_n.verify_git_path('one/nothing', io.BytesIO(contents),
                                                proof_n, root))

        # Swapping either the ots or the proof must be rejected.
        swapped = [
            ('t', det_n, proof_t),
            ('one/nothing', det_t, proof_n),
            ('t', det_t, proof_n),
            ('one/nothing', det_n, proof_t),
        ]
        for path, detached, proof in swapped:
            with self.assertRaises(VerificationError):
                detached.verify_git_path(path, io.BytesIO(contents), proof, root)

    def test_cross_tree_root_rejected(self):
        """A proof for one tree cannot verify against another tree's root"""
        stamper = self.make_stamper(self.equal_blob_commit)
        other = self.make_stamper(self.children_commit)
        self.assertNotEqual(stamper.timestamp.msg, other.timestamp.msg)

        ots, proof = stamper.export_path('t')
        detached = self.deserialize(ots)
        contents = self.read_blob(self.equal_blob_commit, 't')

        # Correct root works; a root from a different tree does not.
        self.assertIsNone(detached.verify_git_path(
            't', io.BytesIO(contents), proof, stamper.timestamp.msg))
        with self.assertRaises(VerificationError):
            detached.verify_git_path(
                't', io.BytesIO(contents), proof, other.timestamp.msg)

    def test_root_obtained_independently_verifies(self):
        """A root built by a separate stamper (separate empty cache) works"""
        first = self.make_stamper(self.children_commit)
        second = self.make_stamper(self.children_commit)
        self.assertEqual(first.timestamp.msg, second.timestamp.msg)

        ots, proof = first.export_path('two/a')
        detached = self.deserialize(ots)
        contents = self.read_blob(self.children_commit, 'two/a')
        # Verify against the root independently derived from the same tree.
        self.assertIsNone(detached.verify_git_path(
            'two/a', io.BytesIO(contents), proof, second.timestamp.msg))

    def test_added_attestations_keep_old_proof_valid(self):
        stamper = self.make_stamper(self.children_commit)
        root = stamper.timestamp.msg
        ots_before, proof_before = stamper.export_path('two/a')

        # Later, another attestation is made on the very same root message.
        stamper.timestamp.attestations.add(PendingAttestation('https://other.example'))
        ots_after, proof_after = stamper.export_path('two/a')
        det_after = self.deserialize(ots_after)
        contents = self.read_blob(self.children_commit, 'two/a')

        # The newly exported ots still verifies with the original proof.
        self.assertIsNone(det_after.verify_git_path(
            'two/a', io.BytesIO(contents), proof_before, root))
        # And the old ots still verifies with its own proof.
        det_before = self.deserialize(ots_before)
        self.assertIsNone(det_before.verify_git_path(
            'two/a', io.BytesIO(contents), proof_before, root))

    def test_export_errors(self):
        # No attestations on the root.
        no_attest = self.make_stamper(self.children_commit, attest=False)
        with self.assertRaises(ValueError):
            no_attest.export_path('two/a')

        stamper = self.make_stamper(self.children_commit)

        # Invalid paths.
        for bad in ('', '/two/a', 'two//a', 'two/./a', 'two/../a',
                    'two/a/', '.', '..', 'a/../b', b'two/a', 42):
            with self.assertRaises(ValueError):
                stamper.export_path(bad)

        # Missing entries.
        for bad in ('nope', 'two/nope', 'two/a/extra'):
            with self.assertRaises(ValueError):
                stamper.export_path(bad)

        # A directory is not a regular blob.
        with self.assertRaises(ValueError):
            stamper.export_path('two')

    def test_symlink_and_submodule_not_regular_blobs(self):
        # Dangling symlink: a Blob object, but not a regular file.
        symlink_stamper = self.make_stamper("a59620c107a67c4b6323e6e96aed9929d6a89618")
        with self.assertRaises(ValueError):
            symlink_stamper.export_path('dangling')
        self.assertFalse(stat.S_ISREG(
            self.repo.commit("a59620c107a67c4b6323e6e96aed9929d6a89618").tree['dangling'].mode))

        # Submodule.
        sub_stamper = self.make_stamper("a3efe73f270866bc8d8f6ce01d22c02f14b21a1a")
        sub_path = list(self.repo.commit(
            "a3efe73f270866bc8d8f6ce01d22c02f14b21a1a").tree)[0].path
        with self.assertRaises(ValueError):
            sub_stamper.export_path(sub_path)

    def test_export_requires_binding(self):
        tree = self.repo.commit(self.children_commit).tree
        unbound = GitTreeTimestamper(tree, db=self._new_db(), bind_paths=False)
        with self.assertRaises(ValueError):
            unbound.export_path('two/a')

    def test_verify_errors(self):
        stamper = self.make_stamper(self.equal_blob_commit)
        root = stamper.timestamp.msg
        ots, proof = stamper.export_path('t')
        detached = self.deserialize(ots)
        contents = self.read_blob(self.equal_blob_commit, 't')

        def expect_fail(path, fd, pr, rt):
            with self.assertRaises(VerificationError):
                detached.verify_git_path(path, fd, pr, rt)

        # Bad roots.
        expect_fail('t', io.BytesIO(contents), proof, b'\x00' * 32)
        expect_fail('t', io.BytesIO(contents), proof, b'short')
        expect_fail('t', io.BytesIO(contents), proof, 123)

        # Invalid paths.
        expect_fail('', io.BytesIO(contents), proof, root)
        expect_fail('../t', io.BytesIO(contents), proof, root)
        expect_fail('t/', io.BytesIO(contents), proof, root)

        # Wrong file contents, malformed or truncated/tampered proof.
        expect_fail('t', io.BytesIO(b'wrong'), proof, root)
        expect_fail('t', io.BytesIO(contents), b'garbage', root)
        expect_fail('t', io.BytesIO(contents), b'', root)
        expect_fail('t', io.BytesIO(contents), 123, root)
        tampered = bytearray(proof)
        tampered[-1] ^= 0xFF
        expect_fail('t', io.BytesIO(contents), bytes(tampered), root)
        expect_fail('t', io.BytesIO(contents), proof[:-5], root)

        # Valid syntax, but a path the proof was not made for.
        expect_fail('x', io.BytesIO(contents), proof, root)

    def test_deep_nested_path(self):
        """Multi-level directory tree produces and verifies a multi-level proof"""
        repo_dir = tempfile.TemporaryDirectory()
        self.db_dirs.append(repo_dir)
        d = repo_dir.name
        subprocess.run(['git', 'init', '-q'], cwd=d, check=True)
        subprocess.run(['git', 'config', 'user.email', 'test@example.com'], cwd=d, check=True)
        subprocess.run(['git', 'config', 'user.name', 'test'], cwd=d, check=True)
        os.makedirs(os.path.join(d, 'a', 'b', 'c'))
        with open(os.path.join(d, 'a', 'b', 'c', 'deep.txt'), 'wb') as f:
            f.write(b'deep')
        with open(os.path.join(d, 'top.txt'), 'wb') as f:
            f.write(b'top')
        subprocess.run(['git', 'add', '-A'], cwd=d, check=True)
        subprocess.run(['git', 'commit', '-qm', 'x'], cwd=d, check=True)

        repo = git.Repo(d)
        stamper = GitTreeTimestamper(repo.commit().tree, db=self._new_db(),
                                     bind_paths=True)
        stamper.timestamp.attestations.add(self.attestation)
        root = stamper.timestamp.msg

        ots, proof = stamper.export_path('a/b/c/deep.txt')
        detached = self.deserialize(ots)
        git_proof = GitPathProof.deserialize(BytesDeserializationContext(proof))
        self.assertEqual(len(git_proof.levels), 4)
        self.assertIsNone(detached.verify_git_path(
            'a/b/c/deep.txt', io.BytesIO(b'deep'), proof, root))
