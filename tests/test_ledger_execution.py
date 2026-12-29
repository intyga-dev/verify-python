"""DEWP §4.7 execution evidence: the rules the pre-publication review added, beyond the shared vectors.

Mirrors ``ledger-execution.test.ts`` in @intyga/verify. Nothing the executing party writes decides a
verdict on its own, the window is the caller's, a late trusted contradiction is an alert, source
counters expose withheld statements, a bounded caller key is placed in time by the anchored time of
the record's OWN checkpoint only, a key entry that is not exactly ``{key, notBefore?, notAfter?}``
fails closed, and a contradiction a provisioned key signed is never silent.
"""
import base64
import copy
import json
import math
import random
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from intyga_verify import ledger
from intyga_verify.crypto import NonCanonicalValue
from intyga_verify.ledger_execution import (
    _ms_to_timestamp, _timestamp_ms, canonical_execution_evidence_statement, check_execution_evidence_leaf,
    evaluate_execution_evidence, execution_payload_sha256, verify_evidence_signature,
)

NONCE = "4f6c1c9e-1b8a-4e2f-9d3a-7c2b5e8f0a1d"
SOURCE = "did:example:relay-7"
T_DISPATCH = "2026-10-05T14:00:00.000Z"
T_DEADLINE = "2026-10-05T14:10:00.000Z"
NOW_AFTER = datetime(2026, 10, 5, 14, 30, tzinfo=timezone.utc)
APPROVAL_PAYLOAD = ('{"actionType":"breaker:open","evidence":null,"nonce":"' + NONCE
                    + '","params":{},"target":"t","type":"div-intent-verification","v":1}')
APPROVAL_HASH = execution_payload_sha256(APPROVAL_PAYLOAD)


def _keypair():
    key = ec.generate_private_key(ec.SECP256R1())
    spki = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    return key, spki


def _sign(key, text):
    r, s = decode_dss_signature(key.sign(text.encode("utf-8"), ec.ECDSA(hashes.SHA256())))
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


APPROVER, APPROVER_SPKI = _keypair()
SOURCE_KEY, SOURCE_SPKI = _keypair()
POLICY = {"trustedSources": {SOURCE: [SOURCE_SPKI]}}


def leaf(**over):
    base = {"seq": "1", "tenantSeq": "1", "createdAt": "2026-10-05T14:03:00.000Z", "event": "EXECUTION_CONFIRMED",
            "outcome": "SUCCESS", "detail": None, "metadata": None, "signerDid": SOURCE, "signerPublicKey": None,
            "signedPayload": None, "signature": None, "sigAlg": None, "isBillable": False, "tenantId": None,
            "actorNodeId": None, "subjectNodeId": None, "edgeId": None, "challengeId": None}
    return {**base, **over}


def approval_leaf(seq):
    return leaf(seq=seq, event="AUTHZ_APPROVED", createdAt="2026-10-05T13:59:00.000Z",
                signerDid="did:example:approver", signerPublicKey=APPROVER_SPKI, signedPayload=APPROVAL_PAYLOAD,
                signature=_sign(APPROVER, APPROVAL_PAYLOAD), sigAlg="ES256")


def dispatch_leaf(seq, payload_hash=APPROVAL_HASH, deadline=T_DEADLINE, created_at=T_DISPATCH):
    return leaf(seq=seq, event="EXECUTION_DISPATCHED", outcome="PENDING", signerDid=None, createdAt=created_at,
                metadata={"nonce": NONCE, "payloadSha256": payload_hash, "evidenceDeadline": deadline})


def statement_bytes(verdict="confirmed", sampled_at="2026-10-05T14:02:09.500Z", sequence=1, observation=None):
    # Reported no earlier than sampled (rule 11): a late sample is reported at the same instant.
    observed_at = sampled_at if sampled_at > "2026-10-05T14:02:11.000Z" else "2026-10-05T14:02:11.000Z"
    return canonical_execution_evidence_statement(NONCE, APPROVAL_HASH, SOURCE, verdict, observed_at, sampled_at,
                                                  sequence, observation if observation is not None else {})


def evidence_leaf(seq, verdict="confirmed", sampled_at="2026-10-05T14:02:09.500Z", sequence=1, observation=None):
    bytes_ = statement_bytes(verdict, sampled_at, sequence, observation)
    return leaf(seq=seq, event="EXECUTION_CONFIRMED" if verdict == "confirmed" else "EXECUTION_CONTRADICTED",
                outcome="SUCCESS" if verdict == "confirmed" else "FAILURE", signerPublicKey=SOURCE_SPKI,
                signedPayload=bytes_, signature=_sign(SOURCE_KEY, bytes_), sigAlg="ES256")


def entries(*leaves):
    return [{"seq": item["seq"], "leaf": item} for item in leaves]


def evaluate(*leaves, **options):
    return evaluate_execution_evidence(entries(*leaves), **{"policy": POLICY, "now": NOW_AFTER, **options})


class TestStatementRules(unittest.TestCase):
    def test_builder_refuses_what_a_verifier_refuses(self):
        good = dict(nonce=NONCE, payload_sha256=APPROVAL_HASH, source=SOURCE, verdict="confirmed",
                    observed_at="2026-10-05T14:02:11.000Z", sampled_at="2026-10-05T14:02:09.500Z", sequence=7,
                    observation={"breaker": "open"})
        self.assertTrue(ledger.parse_execution_evidence_statement(canonical_execution_evidence_statement(**good))["ok"])
        refused = [
            # Rule 11: the sample cannot postdate the statement, and follows the §4.3 grammar.
            {"sampled_at": "2026-10-05T14:02:11.001Z"},
            {"sampled_at": "2026-10-05T14:02:09Z"},
            # Rule 12: a whole, positive counter at most 2^53 - 1. A bool is not an integer here.
            {"sequence": 0}, {"sequence": -1}, {"sequence": 1.5}, {"sequence": True},
            {"sequence": "7"}, {"sequence": 9_007_199_254_740_992},
        ]
        for over in refused:
            with self.subTest(over):
                with self.assertRaises(NonCanonicalValue):
                    canonical_execution_evidence_statement(**{**good, **over})
        # An integral Python float is the same JSON number as the integer (as in JavaScript, where
        # 2.0 === 2): it serializes as `2`, which is the canonical spelling a verifier accepts.
        self.assertIn('"sequence":2,', canonical_execution_evidence_statement(**{**good, "sequence": 2.0}))

    def test_parser_refuses_a_float_spelled_counter_and_the_draft_shape(self):
        bytes_ = statement_bytes(sequence=418)
        self.assertTrue(ledger.parse_execution_evidence_statement(bytes_)["ok"])
        # json.loads reads 418.0 as a float; the canonical-form rule refuses the spelling and the
        # sequence rule refuses the type, so the statement is malformed either way.
        self.assertFalse(ledger.parse_execution_evidence_statement(bytes_.replace('"sequence":418', '"sequence":418.0'))["ok"])
        self.assertFalse(ledger.parse_execution_evidence_statement(bytes_.replace('"sequence":418', '"sequence":"418"'))["ok"])
        # The 1.1 draft's seven-member statement no longer parses.
        draft = bytes_.replace('"sampledAt":"2026-10-05T14:02:09.500Z",', "").replace('"sequence":418,', "")
        self.assertFalse(ledger.parse_execution_evidence_statement(draft)["ok"])
        self.assertFalse(ledger.parse_execution_evidence_statement(bytes_.replace("418", "0"))["ok"])

    def test_timestamp_round_trip_matches_the_calendar(self):
        self.assertEqual(_ms_to_timestamp(0), "1970-01-01T00:00:00.000Z")
        self.assertEqual(_ms_to_timestamp(_timestamp_ms("2026-10-06T14:00:00.000Z")), "2026-10-06T14:00:00.000Z")
        for text in ("0000-01-01T00:00:00.000Z", "0000-02-29T23:59:59.999Z", "9999-12-31T23:59:59.999Z",
                     "2000-02-29T12:00:00.000Z", "1900-03-01T00:00:00.000Z"):
            self.assertEqual(_ms_to_timestamp(_timestamp_ms(text)), text)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        rng = random.Random(4_7)
        for _ in range(500):
            at = epoch + timedelta(milliseconds=rng.randint(-62_135_596_800_000, 253_402_300_799_999))
            if at.year < 1:
                continue  # datetime stops at year 1; year 0000 is covered above
            # Not strftime("%Y"): glibc prints year 12 as "12", the DEWP grammar as "0012".
            expected = (f"{at.year:04d}-{at.month:02d}-{at.day:02d}T{at.hour:02d}:{at.minute:02d}:{at.second:02d}."
                        f"{at.microsecond // 1000:03d}Z")
            ms = int((at - epoch) / timedelta(milliseconds=1))
            self.assertEqual(_ms_to_timestamp(ms), expected)
            self.assertEqual(_timestamp_ms(expected), ms)


class TestEvaluation(unittest.TestCase):
    def test_binding_is_against_any_dispatch_whose_hash_matches(self):
        # The executing party commits an early record with a wrong hash, then the genuine one.
        r = evaluate(approval_leaf("1"), dispatch_leaf("2", payload_hash="0" * 64),
                     dispatch_leaf("3", created_at="2026-10-05T14:00:30.000Z"),
                     evidence_leaf("4", verdict="contradicted", sampled_at="2026-10-05T14:01:00.000Z"))
        self.assertEqual(r["checks"][0]["status"], "verified")
        self.assertEqual(r["contradicted"], [NONCE])
        self.assertEqual(r["byNonce"][NONCE]["dispatchSeq"], "3")
        self.assertEqual(r["byNonce"][NONCE]["dispatchConflict"], ["2", "3"])
        self.assertEqual(r["dispatchConflicts"], [NONCE])
        # Two records that agree are a retry, not a conflict, and the first of them governs.
        agree = evaluate(approval_leaf("1"), dispatch_leaf("2"), dispatch_leaf("3", created_at="2026-10-05T14:05:00.000Z"),
                         evidence_leaf("4"))
        self.assertEqual(agree["byNonce"][NONCE]["dispatchConflict"], [])
        self.assertEqual(agree["byNonce"][NONCE]["dispatchSeq"], "2")
        self.assertEqual(agree["confirmed"], [NONCE])
        # The reason tells "no Dispatch Record at all" from "none with this hash".
        none = evaluate(approval_leaf("1"), evidence_leaf("4"))
        self.assertIn("No Dispatch Record for this approval nonce", none["checks"][0]["reason"])
        other = evaluate(approval_leaf("1"), dispatch_leaf("2", payload_hash="0" * 64), evidence_leaf("4"))
        self.assertIn("carries the statement's payload hash", other["checks"][0]["reason"])
        self.assertEqual(other["byNonce"][NONCE]["status"], "unconfirmed")

    def test_the_window_is_bounded_by_the_verifier_not_the_dispatch(self):
        far_out = dispatch_leaf("2", deadline="2027-10-05T14:00:00.000Z")
        r = evaluate(approval_leaf("1"), far_out)
        # A year-long window is cut to the default 24 h, so three hours later it is still pending …
        self.assertEqual(r["pending"], [NONCE])
        self.assertTrue(r["byNonce"][NONCE]["windowCapped"])
        self.assertEqual(r["byNonce"][NONCE]["effectiveDeadline"], "2026-10-06T14:00:00.000Z")
        self.assertEqual(r["byNonce"][NONCE]["evidenceDeadline"], "2027-10-05T14:00:00.000Z")
        # … and after the bound it is unconfirmed, whatever the record claims.
        later = evaluate(approval_leaf("1"), far_out, now=datetime(2026, 10, 6, 14, 0, 0, 1000, tzinfo=timezone.utc))
        self.assertEqual(later["unconfirmed"], [NONCE])
        # A caller may tighten the bound; a statement sampled past it is late.
        tight = evaluate(approval_leaf("1"), far_out, evidence_leaf("3", sampled_at="2026-10-05T14:02:00.000Z"),
                         max_window_seconds=60)
        self.assertEqual(tight["checks"][0]["status"], "stale")
        self.assertIn("late", tight["checks"][0]["reason"])
        self.assertTrue(tight["byNonce"][NONCE]["windowCapped"])
        self.assertEqual(tight["byNonce"][NONCE]["effectiveDeadline"], "2026-10-05T14:01:00.000Z")
        # An ordinary deadline inside the bound is not capped.
        plain = evaluate(approval_leaf("1"), dispatch_leaf("2"))
        self.assertFalse(plain["byNonce"][NONCE]["windowCapped"])
        self.assertEqual(plain["byNonce"][NONCE]["effectiveDeadline"], T_DEADLINE)

    def test_a_silent_approval_is_reported_not_passed_over(self):
        r = evaluate(approval_leaf("1"))
        self.assertEqual(r["notReported"], [NONCE])
        self.assertEqual(r["byNonce"][NONCE]["status"], "not_reported")
        self.assertIsNone(r["byNonce"][NONCE]["dispatchSeq"])
        self.assertIsNone(r["byNonce"][NONCE]["effectiveDeadline"])

    def test_a_late_trusted_contradiction_is_an_alert(self):
        r = evaluate(approval_leaf("1"), dispatch_leaf("2"),
                     evidence_leaf("3", verdict="contradicted", sampled_at="2026-10-05T14:20:00.000Z"))
        self.assertEqual(r["checks"][0]["status"], "stale")
        self.assertEqual(r["unconfirmed"], [NONCE])
        self.assertEqual(r["byNonce"][NONCE]["lateContradiction"], ["3"])
        self.assertEqual(r["lateContradicted"], [NONCE])
        # A late CONFIRMED, an early contradicted, or an untrusted late contradicted are not the alert.
        for e in (evidence_leaf("3", verdict="confirmed", sampled_at="2026-10-05T14:20:00.000Z"),
                  evidence_leaf("3", verdict="contradicted", sampled_at="2026-10-05T13:00:00.000Z")):
            self.assertEqual(evaluate(approval_leaf("1"), dispatch_leaf("2"), e)["lateContradicted"], [], e["event"])
        untrusted = evaluate(approval_leaf("1"), dispatch_leaf("2"),
                             evidence_leaf("3", verdict="contradicted", sampled_at="2026-10-05T14:20:00.000Z"),
                             policy=None)
        self.assertEqual(untrusted["lateContradicted"], [])

    def test_a_late_trusted_confirmation_is_a_finding_and_never_a_status(self):
        late = "2026-10-05T14:20:00.000Z"
        r = evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", sampled_at=late))
        self.assertEqual(r["checks"][0]["status"], "stale")
        self.assertEqual((r["unconfirmed"], r["confirmed"]), ([NONCE], []))
        self.assertEqual(r["byNonce"][NONCE]["lateConfirmation"], ["3"])
        self.assertEqual(r["lateConfirmed"], [NONCE])
        self.assertEqual(r["byNonce"][NONCE]["lateContradiction"], [])
        # The window is the one the governing Dispatch Record opened: the finding does not move it.
        self.assertEqual(r["byNonce"][NONCE]["effectiveDeadline"], T_DEADLINE)
        # A late CONTRADICTED, an early confirmed, or an untrusted late confirmed are not this finding.
        for e in (evidence_leaf("3", verdict="contradicted", sampled_at=late),
                  evidence_leaf("3", sampled_at="2026-10-05T13:00:00.000Z")):
            self.assertEqual(evaluate(approval_leaf("1"), dispatch_leaf("2"), e)["lateConfirmed"], [], e["event"])
        untrusted = evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", sampled_at=late), policy=None)
        self.assertEqual(untrusted["lateConfirmed"], [])

    def test_the_window_is_evaluated_on_sampled_at_with_a_30s_allowance(self):
        def at(sampled_at):
            return evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", sampled_at=sampled_at))["checks"][0]
        self.assertEqual(at("2026-10-05T13:59:30.000Z")["status"], "verified")
        self.assertEqual(at("2026-10-05T13:59:29.999Z")["status"], "stale")
        self.assertIn("early", at("2026-10-05T13:59:29.999Z")["reason"])
        self.assertEqual(at(T_DEADLINE)["status"], "verified")
        self.assertEqual(at("2026-10-05T14:10:00.001Z")["status"], "stale")
        self.assertEqual(ledger.DEFAULT_EVIDENCE_SKEW_SECONDS, 30)
        self.assertEqual(ledger.DEFAULT_MAX_EVIDENCE_WINDOW_SECONDS, 86_400)

    def test_source_continuity_reports_gaps_and_divergence_without_touching_a_status(self):
        r = evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", sequence=4), evidence_leaf("4", sequence=7),
                     evidence_leaf("5", sequence=7, observation={"other": True}), evidence_leaf("6", sequence=9))
        self.assertEqual(r["sources"][SOURCE], {"first": 4, "last": 9, "gaps": [[5, 6], [8, 8]], "divergent": [7]})
        self.assertEqual(r["confirmed"], [NONCE])
        # The same bytes relayed twice are one statement, not a divergence; a record whose signature
        # does not verify is not attributed to the source at all.
        forged = {**evidence_leaf("5", sequence=8), "signature": _sign(APPROVER, "x")}
        r2 = evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", sequence=7), evidence_leaf("4", sequence=7),
                      forged)
        self.assertEqual(r2["sources"][SOURCE], {"first": 7, "last": 7, "gaps": [], "divergent": []})
        self.assertEqual(r2["checks"][2]["status"], "invalid")
        # An unbound statement that verified still advances the counter.
        r3 = evaluate(approval_leaf("1"), evidence_leaf("3", sequence=2))
        self.assertEqual(r3["checks"][0]["status"], "unbound")
        self.assertEqual(r3["sources"][SOURCE], {"first": 2, "last": 2, "gaps": [], "divergent": []})
        self.assertEqual(evaluate(approval_leaf("1"))["sources"], {})

    def test_every_check_carries_source_and_sequence_once_the_statement_parsed(self):
        r = evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", sequence=12),
                     leaf(seq="4", signedPayload="not json", signature="c2ln", signerPublicKey=SOURCE_SPKI, sigAlg="ES256"))
        parsed, malformed = r["checks"]
        self.assertEqual((parsed["source"], parsed["sequence"], parsed["nonce"]), (SOURCE, 12, NONCE))
        self.assertEqual((malformed["status"], malformed["source"], malformed["sequence"], malformed["nonce"]),
                         ("invalid", None, None, None))
        single = check_execution_evidence_leaf(evidence_leaf("3", sequence=12), POLICY)
        self.assertEqual((single["status"], single["trusted"], single["source"], single["sequence"]),
                         ("unbound", True, SOURCE, 12))

    def test_a_bounded_key_is_placed_in_time_by_the_anchored_time_only(self):
        def bounded(**interval):
            return {"trustedSources": {SOURCE: [{"key": SOURCE_SPKI, **interval}]}}

        def run(policy, anchored_at):
            anchored_ms = None if anchored_at is None else _timestamp_ms(anchored_at)
            return evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3"), policy=policy,
                            anchored_time=lambda seq: anchored_ms)

        revoked_later = bounded(notAfter="2026-10-05T18:00:00.000Z")
        # Witnessed before the revocation: trusted. Witnessed after it: verified, but establishes nothing.
        self.assertEqual(run(revoked_later, "2026-10-05T15:00:00.000Z")["confirmed"], [NONCE])
        late = run(revoked_later, "2026-10-05T19:00:00.000Z")
        self.assertEqual(late["confirmed"], [])
        self.assertEqual((late["checks"][0]["status"], late["checks"][0]["trusted"]), ("verified", False))
        self.assertIn("anchored time", late["checks"][0]["reason"])
        # No counting anchor: a bounded key cannot be placed in time, so it fails closed; a bare key is unaffected.
        none = run(revoked_later, None)["checks"][0]
        self.assertEqual((none["status"], none["trusted"]), ("verified", False))
        self.assertIn("no counting anchor", none["reason"])
        self.assertEqual(run(POLICY, None)["confirmed"], [NONCE])
        # notBefore after the witness: the key was not yet trusted when the record provably existed.
        self.assertEqual(run(bounded(notBefore="2026-10-05T16:00:00.000Z"), "2026-10-05T15:00:00.000Z")["confirmed"], [])
        # Both bounds are inclusive.
        self.assertEqual(run(bounded(notBefore="2026-10-05T15:00:00.000Z", notAfter="2026-10-05T15:00:00.000Z"),
                             "2026-10-05T15:00:00.000Z")["confirmed"], [NONCE])
        # A malformed interval never establishes trust.
        malformed = run(bounded(notAfter="yesterday"), "2026-10-05T15:00:00.000Z")["checks"][0]
        self.assertFalse(malformed["trusted"])
        self.assertIn("malformed validity interval", malformed["reason"])
        # The statement's own timestamps are never the anchored time: a sample inside the interval does not help.
        self.assertEqual(run(bounded(notAfter="2026-10-05T14:05:00.000Z"), "2026-10-05T15:00:00.000Z")["confirmed"], [])
        # A bare key beside a bounded one that is out of its interval still establishes trust.
        both = {"trustedSources": {SOURCE: [{"key": SOURCE_SPKI, "notAfter": "2026-10-05T14:05:00.000Z"}, SOURCE_SPKI]}}
        self.assertEqual(run(both, "2026-10-05T15:00:00.000Z")["confirmed"], [NONCE])

    def test_caller_key_entries_without_a_usable_key_are_dropped_and_the_rest_fail_closed(self):
        signed = evidence_leaf("3")
        # No usable key means nothing can verify: the source is not provisioned.
        for keys in ([], [""], [5], [{"key": ""}], [{"notAfter": "2026-10-05T18:00:00.000Z"}]):
            self.assertEqual(verify_evidence_signature(signed, {"trustedSources": {SOURCE: keys}})["status"],
                             "not_checked", repr(keys))
        # Such an entry beside a good one is dropped, not fatal.
        mixed = verify_evidence_signature(signed, {"trustedSources": {SOURCE: [5, {"key": 7}, SOURCE_SPKI]}})
        self.assertEqual((mixed["status"], mixed["trusted"]), ("verified", True))
        # A bound that is present but not a string is NOT "no bound": the key verifies the signature
        # and establishes nothing, and the reason names the member. JSON null is such a bound.
        for bound in (5, None, True, ["2026-10-05T18:00:00.000Z"]):
            with self.subTest(bound):
                loose = verify_evidence_signature(signed, {"trustedSources": {SOURCE: [{"key": SOURCE_SPKI, "notAfter": bound}]}})
                self.assertEqual((loose["status"], loose["trusted"]), ("verified", False))
                self.assertIn("Caller key entry's notAfter is not a timestamp string", loose["reason"])
        before = verify_evidence_signature(signed, {"trustedSources": {SOURCE: [{"key": SOURCE_SPKI, "notBefore": 5}]}})
        self.assertIn("notBefore is not a timestamp string", before["reason"])
        # Nor is an unknown member a missing bound: a misspelt `notafter` fails closed.
        for entry, named in (({"key": SOURCE_SPKI, "notafter": "2026-10-05T18:00:00.000Z"}, "notafter"),
                             ({"key": SOURCE_SPKI, "notAfter": "2026-10-07T00:00:00.000Z", "revokedAt": None}, "revokedAt"),
                             ({"key": SOURCE_SPKI, "a": 1, "b": 2}, "a, b")):
            with self.subTest(entry):
                odd = verify_evidence_signature(signed, {"trustedSources": {SOURCE: [entry]}},
                                                _timestamp_ms("2026-10-05T15:00:00.000Z"))
                self.assertEqual((odd["status"], odd["trusted"]), ("verified", False))
                self.assertIn(f"Caller key entry has unexpected member(s) {named}; it does not establish trust.", odd["reason"])
        # A bare key beside a malformed entry still establishes trust on its own.
        beside = verify_evidence_signature(signed, {"trustedSources": {SOURCE: [{"key": SOURCE_SPKI, "notAfter": 5}, SOURCE_SPKI]}})
        self.assertEqual((beside["status"], beside["trusted"]), ("verified", True))
        # The wrong key is invalid, not merely untrusted.
        wrong = verify_evidence_signature(signed, {"trustedSources": {SOURCE: [APPROVER_SPKI]}})
        self.assertEqual(wrong["status"], "invalid")

    def test_a_contradiction_under_a_provisioned_key_that_established_no_trust_is_a_finding(self):
        anchored_15 = _timestamp_ms("2026-10-05T15:00:00.000Z")

        def run(entry, anchored=anchored_15, verdict="contradicted", sampled_at="2026-10-05T14:02:09.500Z", **options):
            return evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", verdict=verdict, sampled_at=sampled_at),
                            **{"policy": {"trustedSources": {SOURCE: [entry]}}, "anchored_time": lambda seq: anchored, **options})

        bounded = {"key": SOURCE_SPKI, "notAfter": "2026-10-07T00:00:00.000Z"}
        # Every way a provisioned key can verify a contradiction without establishing trust.
        refused = [
            ({"key": SOURCE_SPKI, "notafter": "2026-10-05T18:00:00.000Z"}, anchored_15),
            ({"key": SOURCE_SPKI, "notAfter": 1754006400000}, anchored_15),
            ({**bounded, "revokedAt": None}, anchored_15),
            ({"key": SOURCE_SPKI, "notAfter": "yesterday"}, anchored_15),
            (bounded, None),                                          # no counting anchor
            (bounded, _timestamp_ms("2026-10-07T00:00:00.001Z")),    # anchored after notAfter
        ]
        for entry, anchored in refused:
            with self.subTest((entry, anchored)):
                r = run(entry, anchored)
                self.assertEqual((r["checks"][0]["status"], r["checks"][0]["trusted"]), ("verified", False))
                self.assertEqual((r["contradicted"], r["unconfirmed"]), ([], [NONCE]))
                # … and a contradiction a provisioned key signed is reported even when it cannot count.
                self.assertEqual(r["untrustedContradicted"], [NONCE])
                self.assertEqual(r["byNonce"][NONCE]["untrustedContradiction"], ["3"])
                self.assertEqual(r["lateContradicted"], [])
        # A well-formed bound inside its interval trusts, and is not the finding.
        ok = run(bounded)
        self.assertEqual((ok["contradicted"], ok["untrustedContradicted"]), ([NONCE], []))
        # An untrusted CONFIRMED, an embedded-key contradiction (no provisioned key), or an unbound
        # contradiction is not the finding. A late provisioned contradiction remains a finding.
        self.assertEqual(run(bounded, None, verdict="confirmed")["untrustedContradicted"], [])
        embedded = evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", verdict="contradicted"), policy=None)
        self.assertEqual((embedded["checks"][0]["trusted"], embedded["untrustedContradicted"]), (False, []))
        late = run(bounded, None, sampled_at="2026-10-05T14:20:00.000Z")
        self.assertEqual((late["checks"][0]["status"], late["untrustedContradicted"], late["lateContradicted"]),
                         ("stale", [NONCE], []))
        self.assertEqual(late["byNonce"][NONCE]["untrustedContradiction"], ["3"])
        self.assertEqual(run(bounded, None, sampled_at="2026-10-05T13:59:29.999Z")["untrustedContradicted"], [])
        unbound = evaluate(approval_leaf("1"), evidence_leaf("3", verdict="contradicted"),
                           policy={"trustedSources": {SOURCE: [bounded]}})
        self.assertEqual((unbound["checks"][0]["status"], unbound["untrustedContradicted"]), ("unbound", []))
        # An entry without a usable key verifies nothing: not provisioned, and not the finding.
        none = run({"notAfter": "2026-10-07T00:00:00.000Z"})
        self.assertEqual((none["checks"][0]["status"], none["untrustedContradicted"]), ("not_checked", []))

    def test_a_bound_that_is_not_a_finite_non_negative_number_falls_back_to_its_default(self):
        far_out = dispatch_leaf("2", deadline="2027-10-05T14:00:00.000Z")
        after_default_window = datetime(2026, 10, 6, 14, 0, 0, 1000, tzinfo=timezone.utc)
        for max_window, skew in ((math.nan, -1), (math.inf, math.nan), ("86400", True), (-1, "30"), (-math.inf, False)):
            with self.subTest((max_window, skew)):
                # The window cap fell back to 24 h rather than vanishing …
                r = evaluate(approval_leaf("1"), far_out, now=after_default_window,
                             max_window_seconds=max_window, skew_seconds=skew)
                self.assertEqual(r["unconfirmed"], [NONCE])
                self.assertTrue(r["byNonce"][NONCE]["windowCapped"])
                self.assertEqual(r["byNonce"][NONCE]["effectiveDeadline"], "2026-10-06T14:00:00.000Z")
                # … and so did the 30 s early-sample allowance.
                def at(sampled_at):
                    return evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", sampled_at=sampled_at),
                                    skew_seconds=skew, max_window_seconds=max_window)["checks"][0]["status"]
                self.assertEqual((at("2026-10-05T13:59:30.000Z"), at("2026-10-05T13:59:29.999Z")), ("verified", "stale"))
        # Zero and a fractional second are finite and non-negative, so they are honoured; the ISO
        # deadline truncates to the millisecond as Date.toISOString does.
        for max_window in (0, 0.0005):
            r = evaluate(approval_leaf("1"), far_out, max_window_seconds=max_window)
            self.assertEqual((r["byNonce"][NONCE]["effectiveDeadline"], r["byNonce"][NONCE]["windowCapped"]),
                             (T_DISPATCH, True), max_window)
        self.assertEqual(evaluate(approval_leaf("1"), dispatch_leaf("2"), evidence_leaf("3", sampled_at="2026-10-05T13:59:59.999Z"),
                                  skew_seconds=0)["checks"][0]["status"], "stale")

    def test_evaluation_tolerates_entries_out_of_seq_order_and_non_numeric_seqs(self):
        leaves = [dispatch_leaf("x", deadline="2026-10-05T16:00:00.000Z"), dispatch_leaf("20", deadline="2026-10-05T15:00:00.000Z"),
                  dispatch_leaf("3", deadline="2026-10-05T14:10:00.000Z"), dispatch_leaf("y", deadline="2026-10-05T17:00:00.000Z")]
        r = evaluate(*leaves, policy=None)
        self.assertEqual(r["byNonce"][NONCE]["dispatchSeq"], "3")
        self.assertEqual(r["unconfirmed"], [NONCE])
        # The default evaluation time is the current clock.
        self.assertEqual(evaluate_execution_evidence(entries(dispatch_leaf("3")))["unconfirmed"], [NONCE])


# The shared vectors, wherever this file runs: beside the monorepo's mcp-schemas, or vendored into the
# standalone verifier's own vectors/ directory.
_VECTORS = next((p / "verifier-parity-vectors.json" for p in (Path(__file__).parents[2] / "mcp-schemas" / "vectors",
                                                              Path(__file__).parents[1] / "vectors")
                 if (p / "verifier-parity-vectors.json").exists()), None)


@unittest.skipIf(_VECTORS is None, "shared vectors not found")
class TestAnchoredTimeInBundles(unittest.TestCase):
    """DEWP §4.7.5 at bundle level, over the shared vectors' Rekor-witnessed bundles (building one by
    hand would restate the generator): the anchored time comes only from the record's OWN checkpoint,
    a root listed twice is refused only when the copies differ, the §4.6.1 and §4.7.3 reports agree on
    a bounded key in both verifiers, and the require-all policy fails on a contradiction the status
    could not count."""

    @classmethod
    def setUpClass(cls):
        section = json.loads(_VECTORS.read_text(encoding="utf-8"))["executionEvidence"]
        cls.cases = {case["name"]: case for case in section["cases"]}

    def _run(self, case, bundle=None, **over):
        o = case["options"]
        options = dict(trusted_roots=o["trustedRoots"], evidence_policy=o.get("evidencePolicy"),
                       signature_policy=o.get("signaturePolicy"),
                       execution_now=datetime.fromisoformat(o["now"].replace("Z", "+00:00")),
                       require_execution_confirmed=o.get("requireExecutionConfirmed", False),
                       anchor_policy=case.get("policy"),
                       external_keys={"rekor": o["rekorSpki"]} if "rekorSpki" in o else None)
        options.update(over)
        return ledger.verify_evidence_bundle(copy.deepcopy(bundle if bundle is not None else case["bundle"]), **options)

    def test_the_anchored_time_comes_only_from_the_records_own_checkpoint(self):
        valid = self.cases["bounded-key-valid-at-anchored-time"]
        other = self.cases["bounded-key-revoked-before-anchored-time"]
        baseline = self._run(valid)
        self.assertTrue(baseline["ok"], baseline["failed"])
        self.assertTrue(baseline["execution"]["checks"][0]["trusted"])
        # Strip the record's own checkpoint of its anchors and list ANOTHER root's anchored checkpoint,
        # which claims the same seq range: a verifier scanning for "a checkpoint covering the seq"
        # would borrow that root's witness time and trust the bounded key.
        bundle = copy.deepcopy(valid["bundle"])
        own = bundle["checkpoints"][0]
        del own["anchors"]
        borrowed = copy.deepcopy(other["bundle"]["checkpoints"][0])
        self.assertEqual((borrowed["seqStart"], borrowed["seqEnd"]), (own["seqStart"], own["seqEnd"]))
        bundle["checkpoints"].append(borrowed)
        r = self._run(valid, bundle)
        anchored = {x["root"]: x["anchorVerified"] for x in r["roots"]}
        self.assertEqual((anchored[own["root"]], anchored[borrowed["root"]]), (False, True))
        check = r["execution"]["checks"][0]
        self.assertEqual((check["status"], check["trusted"]), ("verified", False))
        self.assertIn("no counting anchor covers this record", check["reason"])
        self.assertEqual(list(r["execution"]["byNonce"].values())[0]["status"], "unconfirmed")
        # The §4.6.1 report says the same.
        self.assertEqual((r["signatures"]["checks"][2]["status"], r["signatures"]["checks"][2]["trusted"]), ("verified", False))

    def test_a_root_listed_twice_is_refused_only_when_the_copies_differ(self):
        valid = self.cases["bounded-key-valid-at-anchored-time"]
        bundle = copy.deepcopy(valid["bundle"])
        bundle["checkpoints"].append(copy.deepcopy(bundle["checkpoints"][0]))
        same = self._run(valid, bundle)
        self.assertTrue(same["ok"], same["failed"])
        self.assertTrue(same["execution"]["checks"][0]["trusted"])
        # The vector pins a copy with a wider range and no chain fields; any compared field differing
        # is refused, the id included, and the verdict is the bundle's and not one record's.
        bundle["checkpoints"][1]["id"] = "cp-x-copy"
        differing = self._run(valid, bundle)
        self.assertFalse(differing["ok"])
        self.assertEqual([f["reason"] for f in differing["failed"]],
                         ["checkpoint cp-x-copy lists a root the bundle already states with different fields"])

    def test_signature_and_statement_reports_agree_on_a_bounded_key_in_both_verifiers(self):
        for name, trusted in (("bounded-key-valid-at-anchored-time", True),
                              ("bounded-key-revoked-before-anchored-time", False),
                              ("bounded-key-not-yet-valid-at-anchored-time", False)):
            with self.subTest(name):
                case = self.cases[name]
                r = self._run(case)
                self.assertEqual(r["signatures"]["checks"][2]["trusted"], trusted)
                self.assertEqual(r["execution"]["checks"][0]["trusted"], trusted)
                # The same record as a single inclusion proof, carrying the checkpoint's anchors, held to
                # the caller's record of that checkpoint.
                bundle, o = case["bundle"], case["options"]
                cp, entry = bundle["checkpoints"][0], bundle["entries"][2]
                proof = {**{k: bundle[k] for k in ("protocol", "version", "profile", "exportedAt")},
                         "kind": ledger.BUNDLE_KIND, "event": entry["event"], "proof": entry["proof"], "anchors": cp["anchors"]}
                record = {k: cp[k] for k in ("root", "seqStart", "seqEnd", "entryCount", "anchoredAt", "chainHash")}
                options = dict(anchor_policy=case["policy"], external_keys={"rekor": o["rekorSpki"]},
                               trusted_checkpoint=record, evidence_policy=o["evidencePolicy"])
                single = ledger.verify_bundle(proof, cp["root"], **options)
                self.assertTrue(single["properties"]["anchorVerified"], single["notes"])
                self.assertEqual((single["signature"]["trusted"], single["execution"]["trusted"]), (trusted, trusted))
                self.assertEqual(single["execution"]["status"], "unbound")
                # Without its anchors the proof has no anchored time, so the bounded key trusts nothing
                # in either report, however valid its interval.
                bare = ledger.verify_bundle({**proof, "anchors": []}, cp["root"], **options)
                self.assertFalse(bare["properties"]["anchorVerified"])
                self.assertEqual((bare["signature"]["trusted"], bare["execution"]["trusted"]), (False, False))
                self.assertIn("no counting anchor", bare["execution"]["reason"])

    def test_require_confirmed_fails_on_a_contradiction_the_status_could_not_count(self):
        late = self._run(self.cases["late-contradiction-is-an-alert"], require_execution_confirmed=True)
        self.assertFalse(late["ok"])
        self.assertTrue(any(" has a late contradiction (seq " in f["reason"] for f in late["failed"]), late["failed"])
        untrusted = self._run(self.cases["untrusted-contradiction-is-a-finding"], require_execution_confirmed=True)
        self.assertFalse(untrusted["ok"])
        self.assertTrue(any(" has a contradiction under a provisioned key that established no trust (seq " in f["reason"]
                            for f in untrusted["failed"]), untrusted["failed"])
        # An embedded-key contradiction is not the finding, so it is not that failure either.
        embedded = self._run(self.cases["embedded-key-contradiction-is-not-the-finding"], require_execution_confirmed=True)
        self.assertFalse(embedded["ok"])
        self.assertFalse(any("provisioned key" in f["reason"] or "late contradiction" in f["reason"] for f in embedded["failed"]))


if __name__ == "__main__":
    unittest.main()
