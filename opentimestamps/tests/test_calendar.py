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

import http.server
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
import warnings

from opentimestamps.calendar import *
from opentimestamps.calendar import _SameHostHttpsRedirectHandler
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpReverse
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext, DeserializationError, TrailingGarbageError
from opentimestamps.core.timestamp import Timestamp

class Test_UrlWhitelist(unittest.TestCase):
    def test_empty(self):
        """Empty whitelist"""
        wl = UrlWhitelist()

        self.assertNotIn('', wl)
        self.assertNotIn('http://example.com', wl)

    def test_exact_match(self):
        """Exact match"""

        wl = UrlWhitelist(("https://example.com",))
        self.assertIn("https://example.com", wl)
        self.assertNotIn("http://example.com", wl)
        self.assertNotIn("http://example.org", wl)

        # I'm happy for this to be strict
        self.assertIn("https://example.com", wl)

    def test_add_scheme(self):
        """URL scheme added automatically"""
        wl = UrlWhitelist(("example.com",))
        self.assertIn("https://example.com", wl)
        self.assertIn("http://example.com", wl)

    def test_port(self):
        """Ports must match, and be parseable"""
        wl = UrlWhitelist(("https://*.example.com:8080",))
        self.assertIn("https://foo.example.com:8080", wl)
        self.assertNotIn("https://foo.example.com", wl)
        self.assertNotIn("https://foo.example.com:8081", wl)

        wl = UrlWhitelist(("*.example.com",))
        self.assertNotIn("https://foo.example.com:8080", wl)
        self.assertNotIn("https://evil.com:.example.com", wl)
        self.assertNotIn("https://evil.com:80.example.com", wl)

    def test_invalid_pattern(self):
        """Patterns need a host and a numeric port"""
        for url in ("https://", "https://*.example.com:*", "https://example.com:80x"):
            with self.assertRaises(ValueError):
                UrlWhitelist((url,))

    def test_glob_match(self):
        """Glob matching"""
        wl = UrlWhitelist(("*.example.com",))
        self.assertIn("https://foo.example.com", wl)
        self.assertIn("http://bar.example.com", wl)
        self.assertIn("http://foo.bar.example.com", wl)

        self.assertNotIn("http://barexample.com", wl)


class Test_RemoteCalendar(unittest.TestCase):
    COMMITMENT = b'\xaa' * 32

    def serve(self, body, location=None, status=200):
        """Serve body, or redirect to location, in which {port} is the port served on"""
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if location is not None:
                    self.send_response(302)
                    self.send_header('Location', location.format(port=self.server.server_address[1]))
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_GET

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return RemoteCalendar('http://127.0.0.1:%d/' % server.server_address[1])

    def serialize(self, appends=0):
        t = Timestamp(self.COMMITMENT)
        for i in range(appends):
            t.ops.add(OpAppend(bytes([i]) * 1000)).attestations.add(PendingAttestation(''))
        if not appends:
            t.attestations.add(PendingAttestation(''))
        ctx = BytesSerializationContext()
        t.serialize(ctx)
        return ctx.getbytes()

    def test_response(self):
        """Response within the size limit"""
        calendar = self.serve(self.serialize())
        self.assertEqual(calendar.get_timestamp(self.COMMITMENT).msg, self.COMMITMENT)

    def test_response_too_big(self):
        """Response over the size limit"""
        body = self.serialize(appends=12)
        self.assertGreater(len(body), MAX_RESPONSE_LENGTH)
        self.assertLess(len(body), 2 * MAX_RESPONSE_LENGTH)
        with self.assertRaisesRegex(Exception, 'size limit'):
            self.serve(body).get_timestamp(self.COMMITMENT)

    def test_response_trailing_garbage(self):
        """Response with trailing garbage"""
        with self.assertRaises(TrailingGarbageError):
            self.serve(self.serialize() + b'garbage').get_timestamp(self.COMMITMENT)

    def test_url_scheme(self):
        """Only http and https calendar URLs"""
        RemoteCalendar('http://example.com')
        RemoteCalendar('https://example.com')
        for url in ('file:///etc/passwd', 'ftp://example.com', 'example.com'):
            with self.assertRaises(ValueError):
                RemoteCalendar(url)

    def test_redirects(self):
        """Redirects only to https URLs on the same host"""
        handler = _SameHostHttpsRedirectHandler()
        req = urllib.request.Request('https://a.example.com/timestamp/00')
        def redirect(url):
            return handler.redirect_request(req, None, 302, 'Found', {}, url)

        self.assertIsNotNone(redirect('https://a.example.com/other'))
        self.assertIsNone(redirect('https://b.example.com/other'))
        self.assertIsNone(redirect('http://a.example.com/other'))
        self.assertIsNone(redirect('file:///etc/passwd'))

    def test_redirects_end_to_end(self):
        """The calendar refuses redirects to other hosts, to http and to file:"""
        # The target would answer with a valid proof, so a followed redirect
        # would succeed
        target = self.serve(self.serialize())
        target_port = urllib.parse.urlparse(target.url).port

        for location in ('http://localhost:%d/' % target_port,  # another host, and http
                         'https://localhost:%d/' % target_port,  # another host
                         'http://127.0.0.1:%d/' % target_port,  # the same host, but http
                         'file:///etc/passwd'):
            with self.subTest(location=location):
                with self.assertRaises(urllib.error.HTTPError):
                    self.serve(b'', location=location).get_timestamp(self.COMMITMENT)
                with self.assertRaises(urllib.error.HTTPError):
                    self.serve(b'', location=location).submit(self.COMMITMENT)

        # A redirect to https on the same host is followed. The server speaks
        # plain http, so the request fails in the TLS handshake and not with
        # the redirect status.
        for call in ('get_timestamp', 'submit'):
            with self.subTest(call=call):
                calendar = self.serve(b'', location='https://127.0.0.1:{port}/')
                with self.assertRaises(urllib.error.URLError) as cm:
                    getattr(calendar, call)(self.COMMITMENT)
                self.assertNotIsInstance(cm.exception, urllib.error.HTTPError)


class Test_RemoteCalendar_merge_into(unittest.TestCase):
    COMMITMENT = Test_RemoteCalendar.COMMITMENT

    @staticmethod
    def serialize_timestamp(timestamp):
        ctx = BytesSerializationContext()
        timestamp.serialize(ctx)
        return ctx.getbytes()

    def serve_timestamp(self, timestamp, status=200):
        return self.serve(self.serialize_timestamp(timestamp), status=status)

    def serve(self, body, status=200):
        """Serve body with the given status code"""
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return RemoteCalendar('http://127.0.0.1:%d/' % server.server_address[1])

    def test_merge_into_not_a_timestamp(self):
        """merge_into must be a Timestamp, checked before the request"""
        # Nothing listens on this port, so any actual request would fail
        # with URLError rather than ValueError
        calendar = RemoteCalendar('http://127.0.0.1:9/')
        for not_a_timestamp in (b'x', 42, 'https://example.com'):
            with self.assertRaises(ValueError):
                calendar.get_timestamp(self.COMMITMENT, merge_into=not_a_timestamp)

    def test_merge_into_none(self):
        """merge_into=None preserves the previous behavior"""
        served = Timestamp(self.COMMITMENT)
        served.attestations.add(BitcoinBlockHeaderAttestation(7))
        calendar = self.serve_timestamp(served)

        result = calendar.get_timestamp(self.COMMITMENT)
        self.assertIsNot(result, served)
        self.assertEqual(result, served)

        result = calendar.get_timestamp(self.COMMITMENT, merge_into=None)
        self.assertEqual(result, served)

    def test_merge_into(self):
        """The calendar proof is merged into the matching node"""
        served = Timestamp(self.COMMITMENT)
        served.attestations.add(BitcoinBlockHeaderAttestation(7))
        calendar = self.serve_timestamp(served)

        merge_into = Timestamp(self.COMMITMENT)
        merge_into.attestations.add(PendingAttestation(calendar.url))

        result = calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)
        self.assertIs(result, merge_into)
        self.assertEqual(merge_into.attestations,
                         {PendingAttestation(calendar.url), BitcoinBlockHeaderAttestation(7)})

        # Updating again doesn't add any witnesses
        calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)
        self.assertEqual(merge_into.attestations,
                         {PendingAttestation(calendar.url), BitcoinBlockHeaderAttestation(7)})

    def test_merge_into_deeper_proof(self):
        """Deeper parts of the calendar proof land on the same operation path"""
        served = Timestamp(self.COMMITMENT)
        served.ops.add(OpAppend(b'\x00')).attestations.add(BitcoinBlockHeaderAttestation(8))
        calendar = self.serve_timestamp(served)

        merge_into = Timestamp(self.COMMITMENT)
        merge_into.attestations.add(PendingAttestation(calendar.url))

        calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)
        self.assertEqual(merge_into.ops[OpAppend(b'\x00')].attestations,
                         {BitcoinBlockHeaderAttestation(8)})

    def test_merge_into_all_matching_paths(self):
        """Every matching node receives the calendar proof"""
        served = Timestamp(self.COMMITMENT)
        served.attestations.add(BitcoinBlockHeaderAttestation(7))
        calendar = self.serve_timestamp(served)

        merge_into = Timestamp(self.COMMITMENT)
        merge_into.attestations.add(PendingAttestation(calendar.url))
        # The commitment is a palindrome, so reversing it is a legitimate
        # path to a second node with the same message
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', PendingDeprecationWarning)
            deeper = merge_into.ops.add(OpReverse())
        self.assertEqual(deeper.msg, self.COMMITMENT)
        deeper.attestations.add(PendingAttestation(calendar.url))

        # A node that only differs in the pending attestation's URI, and
        # one that only differs in the message, must not receive the proof
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', PendingDeprecationWarning)
            other_uri = deeper.ops.add(OpReverse())
        self.assertEqual(other_uri.msg, self.COMMITMENT)
        other_uri.attestations.add(PendingAttestation('http://example.com/other/'))
        other_msg = merge_into.ops.add(OpAppend(b'\x01'))
        other_msg.attestations.add(PendingAttestation(calendar.url))

        calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)

        self.assertEqual(merge_into.attestations,
                         {PendingAttestation(calendar.url), BitcoinBlockHeaderAttestation(7)})
        self.assertEqual(deeper.attestations,
                         {PendingAttestation(calendar.url), BitcoinBlockHeaderAttestation(7)})
        self.assertEqual(other_uri.attestations, {PendingAttestation('http://example.com/other/')})
        self.assertEqual(other_msg.attestations, {PendingAttestation(calendar.url)})

    def test_merge_into_no_matching_node(self):
        """No matching node raises KeyError and changes nothing"""
        served = Timestamp(self.COMMITMENT)
        served.attestations.add(BitcoinBlockHeaderAttestation(7))
        calendar = self.serve_timestamp(served)

        # No pending attestation at all
        merge_into = Timestamp(self.COMMITMENT)
        with self.assertRaises(KeyError):
            calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)
        self.assertEqual(merge_into.attestations, set())

        # Pending attestation for a different calendar URL
        merge_into.attestations.add(PendingAttestation('http://example.com/other/'))
        with self.assertRaises(KeyError):
            calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)
        self.assertEqual(merge_into.attestations, {PendingAttestation('http://example.com/other/')})

    def test_merge_into_not_found(self):
        """A commitment the calendar doesn't have raises KeyError"""
        calendar = self.serve(b'no such commitment', status=404)
        merge_into = Timestamp(self.COMMITMENT)
        merge_into.attestations.add(PendingAttestation(calendar.url))

        with self.assertRaises(CommitmentNotFoundError):
            calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)
        self.assertEqual(merge_into.attestations, {PendingAttestation(calendar.url)})

    def test_merge_into_failures_propagate(self):
        """Request and parse failures propagate, and the update doesn't happen"""
        merge_into = Timestamp(self.COMMITMENT)
        merge_into.attestations.add(PendingAttestation('http://127.0.0.1:9/'))

        # The request itself fails
        calendar = RemoteCalendar('http://127.0.0.1:9/')
        with self.assertRaises(urllib.error.URLError):
            calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)

        # The response can't be parsed
        calendar = self.serve(b'garbage')
        merge_into = Timestamp(self.COMMITMENT)
        merge_into.attestations.add(PendingAttestation(calendar.url))
        with self.assertRaises(DeserializationError):
            calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)
        self.assertEqual(merge_into.attestations, {PendingAttestation(calendar.url)})

    def test_merge_into_concurrent_with_atomic_merges(self):
        """Calendar updates and atomic merges on one timestamp are serialized"""
        served = Timestamp(self.COMMITMENT)
        served.attestations.add(BitcoinBlockHeaderAttestation(7))
        calendar = self.serve_timestamp(served)

        merge_into = Timestamp(self.COMMITMENT)
        merge_into.attestations.add(PendingAttestation(calendar.url))

        n = 20
        errors = []

        def updater():
            try:
                for _ in range(n):
                    calendar.get_timestamp(self.COMMITMENT, merge_into=merge_into)
            except Exception as exp:
                errors.append(exp)

        def merger():
            try:
                for i in range(n):
                    other = Timestamp(self.COMMITMENT)
                    other.attestations.add(PendingAttestation('uri:%d' % i))
                    merge_into.merge(other, atomic=True)
            except Exception as exp:
                errors.append(exp)

        threads = [threading.Thread(target=updater, daemon=True) for _ in range(2)] + \
                  [threading.Thread(target=merger, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
            self.assertFalse(thread.is_alive())

        self.assertEqual(errors, [])

        # Everything landed: the calendar proof and every merge
        self.assertIn(BitcoinBlockHeaderAttestation(7), merge_into.attestations)
        for i in range(n):
            self.assertIn(PendingAttestation('uri:%d' % i), merge_into.attestations)

