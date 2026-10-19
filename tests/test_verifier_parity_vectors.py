"""Consume the same executable verifier fixtures as TS, Go, Rust, and Java."""
import json
import unittest
from datetime import datetime
from pathlib import Path

import intyga_verify


VECTORS = Path(__file__).parents[1] / "vectors" / "verifier-parity-vectors.json"
CANONICAL_VECTORS = Path(__file__).parents[1] / "vectors" / "canonical-vectors.json"


def _load():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def _at(raw):
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


def _keys(vectors):
    return {item["id"]: item for item in vectors["keys"]}


def _approvers(ids, keys):
    return {"publicKeys": [keys[key_id].get("coseB64", keys[key_id]["spkiB64"]) for key_id in ids]}


def _did_approvers(table, keys):
    return {
        "dids": list(table),
        "resolveKey": lambda did: [keys[key_id]["spkiB64"] for key_id in table.get(did, [])],
    }


def _external_keys(options, keys):
    if not options.get("rekorKeyId"):
        return None
    return {
        "rekor": keys[options["rekorKeyId"]]["spkiB64"],
        **({"rekor_issuer": options["rekorIssuer"]} if options.get("rekorIssuer") else {}),
        **({"rekorSubmitterKeys": [keys[k]["spkiB64"] for k in options["rekorSubmitterKeyIds"]]}
           if options.get("rekorSubmitterKeyIds") else {}),
    }


def _run_bundle_cases(cases, keys, default_policy):
    """``default_policy`` is the `bundles` section's; the hardening section applies a policy only when a
    case carries one."""
    for case in cases:
        options = case.get("options", {})
        result = intyga_verify.ledger.verify_bundle(
            case["bundle"], trusted_root=options.get("trustedRoot"),
            anchors=options.get("divergenceAnchors"), anchor_policy=case.get("policy", default_policy),
            resolve_anchor_key=lambda anchor: keys.get(anchor.get("keyId"), {}).get("spkiB64"),
            external_keys=_external_keys(options, keys),
            trusted_checkpoint=options.get("trustedCheckpoint"),
        )
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("notes")}'
        if "verificationLevel" in case:
            assert result["verificationLevel"] == case["verificationLevel"], case["name"]
        if "witnessTimes" in case:
            assert result["witnessTimes"] == case["witnessTimes"], case["name"]
        for prop, expected in case.get("properties", {}).items():
            assert result["properties"][prop] is expected, f'{case["name"]}:{prop}'


def _run_evidence_cases(cases, keys):
    for case in cases:
        options = case.get("options", {})
        result = intyga_verify.ledger.verify_evidence_bundle(
            case["bundle"], trusted_roots=options.get("trustedRoots"),
            trusted_checkpoints=options.get("trustedCheckpoints"),
            anchors=options.get("anchors"), anchor_policy=case.get("policy"),
            resolve_anchor_key=(lambda anchor: keys.get(anchor.get("keyId"), {}).get("spkiB64")) if case.get("policy") else None,
            external_keys=_external_keys(options, keys),
        )
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("failed")} {result.get("notes")}'
        for prop in ("total", "contentVerified", "commitmentOnly"):
            if prop in case:
                assert result[prop] == case[prop], case["name"]


def _run_approval_cases(section, keys):
    for case in section["cases"]:
        raw = {**section["expected"], **case.get("expected", {})}
        # A WEBAUTHN witness verifies under the credential's COSE_Key; such cases say so explicitly.
        encoding = "coseB64" if case.get("approverKeyEncoding") == "cose" else "spkiB64"
        if "approverDids" in raw:
            cose_dids = set(raw.get("approverCoseDids", []))
            resolved = {
                did: [keys[key_id]["coseB64" if did in cose_dids else "spkiB64"] for key_id in ids]
                for did, ids in raw["approverDids"].items()
            }
            approvers = {"dids": list(resolved), "resolveKey": lambda did: resolved.get(did)}
        else:
            approvers = {"publicKeys": [keys[key_id][encoding] for key_id in raw["approverKeyIds"]]}
        expected = {**raw, "approvers": approvers}
        options = {**section["options"], **case.get("options", {})}
        result = intyga_verify.verify_approval_receipt(
            case["receipt"], expected, as_of=_at(options["asOf"]),
            clock_skew_seconds=options.get("clockSkewSeconds", 30),
            allow_offline=options.get("allowOffline", False),
            expected_origin=options.get("expectedOrigin"),
            expected_rp_id=options.get("expectedRpId"),
            require_user_verification=options.get("requireUserVerification", True),
        )
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("reason")}'
        if "signers" in case:
            assert result.get("signers") == case["signers"], case["name"]
        if "reasonIncludes" in case:
            assert case["reasonIncludes"] in result.get("reason", ""), f'{case["name"]}: {result.get("reason")}'


def _run_platform_cases(section, keys):
    for case in section["cases"]:
        raw = {**section["expected"], **case.get("expected", {})}
        expected = {**raw, "approvers": _approvers(raw["approverKeyIds"], keys)}
        options = {**section["options"], **case.get("options", {})}
        result = intyga_verify.verify_platform_receipt(
            case["receipt"], expected,
            expected_origin=options["expectedOrigin"], as_of=_at(options["asOf"]),
            clock_skew_seconds=options.get("clockSkewSeconds", 30),
            require_user_verification=options.get("requireUserVerification", True),
        )
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("reason")}'
        if "signers" in case:
            assert result.get("signers") == case["signers"], case["name"]
        if "reasonIncludes" in case:
            assert case["reasonIncludes"] in result.get("reason", ""), f'{case["name"]}: {result.get("reason")}'


def _run_authority_cases(section, keys):
    for case in section["cases"]:
        raw = {**section["expected"], **case.get("expected", {})}
        expected = {**raw, "approvers": _approvers(raw["approverKeyIds"], keys) if "approverKeyIds" in raw else _did_approvers(raw["approverDids"], keys)}
        options = {**section["options"], **case.get("options", {})}
        result = intyga_verify.verify_agent_authority(
            case["receipt"], expected, as_of=_at(options["asOf"]),
            clock_skew_seconds=options.get("clockSkewSeconds", 30),
        )
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("reason")}'
        if "signers" in case:
            assert result["authority"]["signers"] == case["signers"], case["name"]
        if "actionPatterns" in case:
            assert result["authority"]["actionPatterns"] == case["actionPatterns"], case["name"]
        if "reasonIncludes" in case:
            assert case["reasonIncludes"] in result.get("reason", ""), f'{case["name"]}: {result.get("reason")}'


class TestVerifierParityVectors(unittest.TestCase):
  def test_approval_signature_algorithm_and_four_eyes_vectors(self):
    vectors = _load()
    _run_approval_cases(vectors["approvals"], _keys(vectors))

  def test_agent_authority_and_platform_canonical_vectors(self):
    vectors = json.loads(CANONICAL_VECTORS.read_text(encoding="utf-8"))
    for item in vectors["agentAuthorityPayloads"]:
        raw = item["input"]
        self.assertEqual(
            intyga_verify.canonical_agent_authority_payload(
                target=raw["target"], action_patterns=raw["actionPatterns"],
                display=raw["actionDescription"], agent={"did": raw["agentDid"]},
                requester=raw["requester"], requirement=raw["requirement"],
                nonce=raw["nonce"], sealed_at=raw["sealedAt"], expires_at=raw["expiresAt"],
                parent_receipt_hash=raw["parentReceiptHash"]
            ), item["expected"]
        )
    for item in vectors["platformIntentPayloads"]["cases"]:
        raw = item["input"]
        self.assertEqual(intyga_verify.canonical_platform_intent_payload(
            payload_hash=raw["payloadHash"], rp_id=raw["rpId"],
            subject_external_id=raw["subjectExternalId"], signed_at=raw["signedAt"],
            expires_at=raw["expiresAt"], nonce=raw["nonce"]
        ), item["expected"])

  def test_platform_and_agent_authority_vectors(self):
    vectors = _load()
    keys = _keys(vectors)
    _run_platform_cases(vectors["platform"], keys)
    _run_authority_cases(vectors["agentAuthority"], keys)

  def test_verifier_input_hardening_vectors(self):
    # 2026-09-27 review L15-L18, I7, I8. Its own keys; the same harness as the sections of the same
    # names, except that a bundle case's policy applies only when present.
    section = _load()["verifierInputHardening"]
    for part in ("approvals", "platform", "agentAuthority", "bundles"):
        assert section[part]["cases"], part
    keys = {item["id"]: item for item in section["keys"]}
    _run_approval_cases(section["approvals"], keys)
    _run_platform_cases(section["platform"], keys)
    _run_authority_cases(section["agentAuthority"], keys)
    _run_bundle_cases(section["bundles"]["cases"], keys, None)

  def test_bundle_anchor_rekor_and_evidence_vectors(self):
    vectors = _load()
    keys = _keys(vectors)
    _run_bundle_cases(vectors["bundles"]["cases"], keys, vectors["bundles"]["anchorPolicy"])
    _run_evidence_cases(vectors["evidence"]["cases"], keys)

  def test_dewp_evidence_hardening_vectors(self):
    # Its own keys; a policy applies only when a case carries one.
    section = _load()["dewpEvidenceHardening"]
    assert section["bundles"]["cases"] and section["evidence"]["cases"]
    keys = {item["id"]: item for item in section["keys"]}
    _run_bundle_cases(section["bundles"]["cases"], keys, None)
    _run_evidence_cases(section["evidence"]["cases"], keys)


  def test_checkpoint_continuity_vectors(self):
    vectors = _load()
    for case in vectors["rootsChain"]["cases"]:
        result = intyga_verify.ledger.verify_roots_chain(case["entries"])
        assert result["ok"] is case["ok"], case["name"]
        assert result["brokenAt"] == case["brokenAt"]
        assert result["unchained"] is case["unchained"]
        if "verifiedCount" in case:
            assert result["verifiedCount"] == case["verifiedCount"]



class TestExecutionEvidenceVectors(unittest.TestCase):
  """DEWP §4.7 (version 1.1): the shared `executionEvidence` section, run exactly as TS runs it."""

  def setUp(self):
    self.section = _load()["executionEvidence"]

  def test_evidence_bundle_cases(self):
    ledger = intyga_verify.ledger
    for case in self.section["cases"]:
      with self.subTest(case["name"]):
        o = case["options"]
        rekor = o.get("rekorSpki")
        result = ledger.verify_evidence_bundle(
          case["bundle"], trusted_roots=o["trustedRoots"], evidence_policy=o.get("evidencePolicy"),
          signature_policy=o.get("signaturePolicy"), execution_now=_at(o["now"]),
          evidence_skew_seconds=o.get("skewSeconds"), max_evidence_window_seconds=o.get("maxWindowSeconds"),
          require_execution_confirmed=o.get("requireExecutionConfirmed", False),
          # The anchored-time cases (DEWP §4.7.5) carry a Rekor-witnessed anchor in the bundle's
          # checkpoint and pin the log key inline: the section stays self-contained.
          anchor_policy=case.get("policy"),
          external_keys={"rekor": rekor} if isinstance(rekor, str) else None)
        self.assertEqual(result["ok"], case["ok"], [f["reason"] for f in result["failed"]])
        expected = case["execution"]
        self.assertEqual({n: v["status"] for n, v in result["execution"]["byNonce"].items()}, expected["byNonce"])
        self.assertEqual([{"seq": c["seq"], "status": c["status"], "trusted": c["trusted"]}
                          for c in result["execution"]["checks"]], expected["checks"],
                         [c["reason"] for c in result["execution"]["checks"]])
        findings = expected.get("findings") or {}
        if "lateContradicted" in findings:
          self.assertEqual(result["execution"]["lateContradicted"], findings["lateContradicted"])
        if "untrustedContradicted" in findings:
          self.assertEqual(result["execution"]["untrustedContradicted"], findings["untrustedContradicted"])
        if "dispatchConflicts" in findings:
          self.assertEqual(result["execution"]["dispatchConflicts"], findings["dispatchConflicts"])
        if "sources" in findings:
          self.assertEqual(result["execution"]["sources"], findings["sources"])
        if "windowCapped" in findings:
          self.assertEqual({n: v["windowCapped"] for n, v in result["execution"]["byNonce"].items()},
                           findings["windowCapped"])
        if "signatures" in case:
          self.assertEqual([{"seq": c["seq"], "status": c["status"], "trusted": c["trusted"]}
                            for c in result["signatures"]["checks"]], case["signatures"])

  def test_single_proof_cases(self):
    ledger = intyga_verify.ledger
    for case in self.section["proofs"]:
      with self.subTest(case["name"]):
        o = case["options"]
        result = ledger.verify_bundle(case["bundle"], o["trustedRoot"], evidence_policy=o.get("evidencePolicy"))
        self.assertTrue(result["properties"]["contentVerified"])
        got = result["execution"]
        self.assertEqual(None if got is None else {"status": got["status"], "trusted": got["trusted"]},
                         case["execution"])

  def test_statement_parser_and_builder(self):
    ledger = intyga_verify.ledger
    for case in self.section["statements"]:
      with self.subTest(case["name"]):
        self.assertEqual(ledger.parse_execution_evidence_statement(case["bytes"])["ok"], case["ok"])
    for case in self.section["builder"]:
      i = case["input"]
      self.assertEqual(ledger.canonical_execution_evidence_statement(
        i["nonce"], i["payloadSha256"], i["source"], i["verdict"], i["observedAt"], i["sampledAt"], i["sequence"],
        i["observation"]), case["bytes"])

  def test_approval_verifier_refuses_a_statement(self):
    vectors = json.loads(CANONICAL_VECTORS.read_text(encoding="utf-8"))
    case = next(r for r in vectors["receipts"] if r["name"] == "execution-evidence-refused-by-approval-verifier")
    receipt = case["receipt"]
    result = intyga_verify.verify_approval_receipt(
      receipt, {"target": receipt["target"], "actionType": receipt["actionType"], "params": receipt["params"],
                "nonce": json.loads(receipt["canonicalPayload"])["approval"]["nonce"]})
    self.assertFalse(result["ok"])
    self.assertIn("execution-evidence statement", result["reason"])


if __name__ == "__main__":
    unittest.main()
