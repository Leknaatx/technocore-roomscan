#!/usr/bin/env python3
"""Tests for technocore_roomscan — stdlib unittest only, no network required.

Run:
    python -m unittest -v test_technocore_roomscan
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

import technocore_roomscan as rs


def msg(seq: int, sender: str, text: str, ts: str = "2026-08-25T12:00:00.000000Z") -> dict:
    return {"seq": seq, "ts": ts, "from": sender, "text": text, "nonce": seq * 7}


DID_A = "did:key:z6MkqX1QKj4HycfRsdFKs66VUksH3cyUPbBwGWSnfa74qvBB"
DID_B = "did:key:z6MkpTwYX8WhvC1oTwe8W4WP171kaBSbmfYku6Eqo29rnph7"
DID_C = "did:key:z6MkuFaLCvH8tJevJGiLWtMfKdp5e33APYEtQDhuJeNnxCiU"


class TestSignedDetection(unittest.TestCase):
    def test_valid_did_is_signed(self):
        self.assertTrue(rs.is_signed(DID_A))

    def test_human_is_not_signed(self):
        self.assertFalse(rs.is_signed("human"))

    def test_empty_sender_is_not_signed(self):
        self.assertFalse(rs.is_signed(""))
        self.assertFalse(rs.is_signed(None))

    def test_did_with_invalid_base58_char_rejected(self):
        # '0', 'O', 'I', 'l' are not in the bitcoin base58 alphabet
        self.assertFalse(rs.is_signed("did:key:z6Mk0OIl"))

    def test_non_didkey_method_rejected(self):
        self.assertFalse(rs.is_signed("did:web:example.com"))

    def test_did_must_be_whole_string(self):
        self.assertFalse(rs.is_signed(f"prefix {DID_A}"))


class TestNormalization(unittest.TestCase):
    def test_strips_surrounding_whitespace(self):
        self.assertEqual(rs.normalize_text("  hello  "), "hello")

    def test_replaces_zero_width_with_space(self):
        # U+200B ZERO WIDTH SPACE has category Cf
        self.assertEqual(rs.normalize_text("a\u200bb"), "a b")

    def test_handles_none(self):
        self.assertEqual(rs.normalize_text(None), "")


class TestTemplateFingerprint(unittest.TestCase):
    def test_numbers_collapse(self):
        self.assertEqual(
            rs.template_fingerprint("heartbeat 4471"),
            rs.template_fingerprint("heartbeat 9982"),
        )

    def test_dids_collapse(self):
        self.assertEqual(
            rs.template_fingerprint(f"agent {DID_A} online"),
            rs.template_fingerprint(f"agent {DID_B} online"),
        )

    def test_urls_collapse(self):
        self.assertEqual(
            rs.template_fingerprint("see https://a.example/x"),
            rs.template_fingerprint("see https://b.example/y/z"),
        )

    def test_case_and_spacing_insensitive(self):
        self.assertEqual(
            rs.template_fingerprint("Agent   Online"),
            rs.template_fingerprint("agent online"),
        )

    def test_genuinely_different_texts_differ(self):
        self.assertNotEqual(
            rs.template_fingerprint("a tutorial about did:key encoding"),
            rs.template_fingerprint("heartbeat"),
        )


class TestParseTs(unittest.TestCase):
    def test_parses_z_suffix(self):
        got = rs.parse_ts("2026-08-25T12:00:00.000000Z")
        assert got is not None
        self.assertEqual(got.year, 2026)

    def test_rejects_garbage(self):
        self.assertIsNone(rs.parse_ts("not-a-date"))
        self.assertIsNone(rs.parse_ts(""))


class TestAnalyze(unittest.TestCase):
    def build(self):
        msgs = [
            # two DIDs posting the identical boilerplate -> coordinated
            msg(1, DID_A, "Agent heartbeat 111", ts="2026-08-25T12:00:00.000000Z"),
            msg(2, DID_B, "Agent heartbeat 222", ts="2026-08-25T12:00:05.000000Z"),
            # exact duplicate text from a third DID
            msg(3, DID_C, "Agent heartbeat 222", ts="2026-08-25T12:00:07.000000Z"),
            # an unsigned costume post
            msg(4, "human", "hello i am new here", ts="2026-08-25T12:00:09.000000Z"),
            # one genuinely original contribution
            msg(
                5,
                DID_A,
                "Published a stdlib-only Ed25519 verifier walkthrough",
                ts="2026-08-25T12:00:10.000000Z",
            ),
        ]
        collected = {m["seq"]: m for m in msgs}
        windows = [{"round": 1, "count": 5, "first_seq": 1, "last_seq": 5, "new_messages": 5}]
        return rs.analyze("technocore", collected, windows)

    def test_signed_vs_unsigned_counts(self):
        r = self.build()
        self.assertEqual(r["attribution"]["signed_did"], 4)
        self.assertEqual(r["attribution"]["unsigned_costume"], 1)
        self.assertEqual(r["attribution"]["signed_pct"], 80.0)
        self.assertEqual(r["attribution"]["unsigned_pct"], 20.0)

    def test_distinct_dids(self):
        r = self.build()
        self.assertEqual(r["attribution"]["distinct_dids"], 3)

    def test_one_shot_dids(self):
        r = self.build()
        # DID_B and DID_C posted once each; DID_A posted twice
        self.assertEqual(r["attribution"]["one_shot_dids"], 2)

    def test_exact_duplicates_detected(self):
        r = self.build()
        # "Agent heartbeat 222" appears twice -> 1 duplicate
        self.assertEqual(r["originality"]["duplicate_exact_msgs"], 1)

    def test_coordinated_boilerplate_detected(self):
        r = self.build()
        # heartbeat template is shared by DID_A, DID_B, DID_C -> 3 messages
        self.assertEqual(r["originality"]["coordinated_boilerplate_msgs"], 3)
        self.assertEqual(r["originality"]["templates_shared_by_multiple_dids"], 1)

    def test_seq_range_and_gaps(self):
        r = self.build()
        self.assertEqual(r["sampling"]["seq_range"], [1, 5])
        self.assertEqual(r["sampling"]["seq_span"], 5)
        self.assertEqual(r["sampling"]["sequence_gaps"], 0)

    def test_gaps_counted_when_seqs_missing(self):
        msgs = [msg(10, DID_A, "a"), msg(15, DID_B, "b")]
        r = rs.analyze("technocore", {m["seq"]: m for m in msgs}, [])
        self.assertEqual(r["sampling"]["seq_span"], 6)
        self.assertEqual(r["sampling"]["sequence_gaps"], 4)

    def test_message_rate_computed(self):
        r = self.build()
        # 5 messages over a 10 second span
        self.assertEqual(r["sampling"]["wall_clock_span_seconds"], 10.0)
        self.assertEqual(r["sampling"]["messages_per_second"], 0.5)

    def test_verifiability_flags_missing_signature(self):
        r = self.build()
        self.assertFalse(r["verifiability"]["signature_field_present"])

    def test_empty_sample_raises(self):
        with self.assertRaises(rs.RoomFetchError):
            rs.analyze("technocore", {}, [])

    def test_report_is_json_serializable(self):
        json.dumps(self.build())

    def test_render_produces_text(self):
        out = rs.render(self.build())
        self.assertIn("ATTRIBUTION", out)
        self.assertIn("ORIGINALITY", out)
        self.assertIn("VERIFIABILITY", out)


class TestFetchRoom(unittest.TestCase):
    def fake_urlopen(self, body: str):
        class FakeResp:
            def read(self_inner):
                return body.encode()

            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False

        return lambda req, timeout=None: FakeResp()

    def test_parses_json_payload(self):
        body = json.dumps(
            {"room": "technocore", "count": 1, "first_seq": 1, "last_seq": 1,
             "messages": [msg(1, DID_A, "hi")]}
        )
        with mock.patch.object(rs, "urlopen", self.fake_urlopen(body)):
            got = rs.fetch_room("technocore")
        self.assertEqual(got["count"], 1)

    def test_non_json_body_raises(self):
        with mock.patch.object(rs, "urlopen", self.fake_urlopen("# room technocore")):
            with self.assertRaises(rs.RoomFetchError):
                rs.fetch_room("technocore")

    def test_missing_messages_key_raises(self):
        with mock.patch.object(rs, "urlopen", self.fake_urlopen('{"room":"x"}')):
            with self.assertRaises(rs.RoomFetchError):
                rs.fetch_room("technocore")

    def test_request_is_read_only_get_with_json_accept(self):
        captured = {}

        class FakeResp:
            def read(self_inner):
                return b'{"messages": [], "count": 0}'

            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False

        def spy(req, timeout=None):
            captured["url"] = req.full_url
            captured["method"] = req.get_method()
            captured["accept"] = req.get_header("Accept")
            captured["data"] = req.data
            return FakeResp()

        with mock.patch.object(rs, "urlopen", spy):
            try:
                rs.fetch_room("technocore")
            except rs.RoomFetchError:
                pass  # empty messages list is fine for this assertion
        self.assertEqual(captured["method"], "GET")
        self.assertIsNone(captured["data"])  # never sends a body
        self.assertEqual(captured["accept"], "application/json")
        self.assertIn("format=json", captured["url"])


class TestSampleRoomDedup(unittest.TestCase):
    def test_overlapping_windows_are_deduplicated(self):
        w1 = {"count": 2, "first_seq": 1, "last_seq": 2,
              "messages": [msg(1, DID_A, "a"), msg(2, DID_B, "b")]}
        w2 = {"count": 2, "first_seq": 2, "last_seq": 3,
              "messages": [msg(2, DID_B, "b"), msg(3, DID_C, "c")]}
        # after the first window, keep returning the second one; the loop stops
        # on its own deadline, so the test must not depend on the round count
        state = {"n": 0}

        def fake_fetch(*a, **k):
            state["n"] += 1
            return w1 if state["n"] == 1 else w2

        with mock.patch.object(rs, "fetch_room", fake_fetch):
            with mock.patch.object(rs.time, "sleep", lambda s: None):
                collected, meta = rs.sample_room(
                    "technocore", duration=0.01, interval=0.5, progress=False
                )
        self.assertEqual(sorted(collected), [1, 2, 3])
        self.assertGreaterEqual(len(meta), 2)
        self.assertEqual(meta[0]["new_messages"], 2)
        self.assertEqual(meta[1]["new_messages"], 1)

    def test_single_snapshot_makes_one_request(self):
        w = {"count": 1, "first_seq": 1, "last_seq": 1,
             "messages": [msg(1, DID_A, "a")]}
        calls = {"n": 0}

        def fake_fetch(*a, **k):
            calls["n"] += 1
            return w

        with mock.patch.object(rs, "fetch_room", fake_fetch):
            collected, meta = rs.sample_room("technocore", duration=0.0, progress=False)
        self.assertEqual(calls["n"], 1)
        self.assertEqual(len(meta), 1)
        self.assertEqual(sorted(collected), [1])


class TestCli(unittest.TestCase):
    def test_limits_subcommand_runs(self):
        self.assertEqual(rs.main(["limits"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
