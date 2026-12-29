"""Consume the same executable verifier fixtures as TS, Go, Rust, and Java."""
import json
import unittest
from datetime import datetime
from pathlib import Path

import intyga_verify

try:
    from ._api_names import localized
except ImportError:  # run as a top-level module by unittest discovery
    from _api_names import localized


VECTORS = Path(__file__).parents[1] / "vectors" / "verifier-parity-vectors.json"
CANONICAL_VECTORS = Path(__file__).parents[1] / "vectors" / "canonical-vectors.json"


def _load():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


#: Whether this runtime has ML-DSA (cryptography >= 48, the `pq` extra). Without it every case that
#: needs ML-DSA — a dual witness, a dual leaf, an ML-DSA-65 anchor or `requiredAlgorithms` entry — must
#: REFUSE (ADR 032 decision 9); every other case runs exactly as with it.
PQ = intyga_verify.ml_dsa_supported()
#: Per-section tallies, printed once at the end: cases fully checked against the vector, and cases
#: that were held to the fail-closed rule because this runtime has no ML-DSA.
TALLY = {}


def _tally(section, outcome):
    TALLY.setdefault(section, {"checked": 0, "refused-without-ml-dsa": 0})[outcome] += 1


def _needs_ml_dsa(case):
    """The case's inputs (not its expected reason text) carry a dual witness or leaf, an ML-DSA-65
    anchor, or an ML-DSA-65 `requiredAlgorithms` entry."""
    inputs = {k: v for k, v in case.items() if k not in ("name", "reason", "reasonIncludes", "why")}
    return "ML-DSA-65" in json.dumps(inputs)


def tearDownModule():
    import sys
    for section, counts in sorted(TALLY.items()):
        print(f"[verifier-parity] {section}: {counts['checked']} checked, "
              f"{counts['refused-without-ml-dsa']} refused as unsupported (ML-DSA {'on' if PQ else 'off'})",
              file=sys.stderr)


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


def _run_bundle_cases(cases, keys, default_policy, section="bundles"):
    """``default_policy`` is the `bundles` section's; the hardening section applies a policy only when a
    case carries one."""
    for case in cases:
        options = case.get("options", {})
        # postQuantum section: caller signer trust by key id, and requireSignatures.
        signer_ids = options.get("signerKeyIds")
        signature_policy = ({"trustedSigners": {did: [keys[i]["spkiB64"] for i in ids]
                                                for did, ids in signer_ids.items()}}
                            if signer_ids else None)
        result = intyga_verify.ledger.verify_bundle(
            case["bundle"], trusted_root=options.get("trustedRoot"),
            anchors=options.get("divergenceAnchors"), anchor_policy=case.get("policy", default_policy),
            resolve_anchor_key=lambda anchor: keys.get(anchor.get("keyId"), {}).get("spkiB64"),
            external_keys=_external_keys(options, keys),
            trusted_checkpoint=options.get("trustedCheckpoint"),
            signature_policy=signature_policy,
            require_signatures=options.get("requireSignatures") is True,
        )
        if not PQ and _needs_ml_dsa(case):
            # No ML-DSA in this runtime: a case that passes with it must now refuse (fail closed),
            # never pass; a refusal stays a refusal.
            assert result["ok"] is False, f'{case["name"]}: verified without ML-DSA support'
            _tally(section, "refused-without-ml-dsa")
            continue
        _tally(section, "checked")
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


def _assert_reason(case, result):
    """``reasonIncludes`` (plain substring) and ``reason`` (exact), after the API-name rewrite."""
    reason = result.get("reason")
    if "reasonIncludes" in case:
        assert localized(case["reasonIncludes"]) in (reason or ""), f'{case["name"]}: {reason}'
    if "reason" in case:
        assert reason == localized(case["reason"]), f'{case["name"]}: exact reason {reason!r}'


def _unsupported_outcome(case, result, name):
    """Without ML-DSA, a case whose inputs need it must refuse; one the vector accepts must name the
    unsupported runtime. A vector refusal stays a refusal (its exact text may then be the unsupported
    reason instead)."""
    assert result["ok"] is False, f'{case["name"]}: verified without ML-DSA support'
    reason = result.get("reason") or ""
    unsupported = "ML-DSA-65 is unsupported" in reason
    if case["ok"]:
        assert unsupported, f'{case["name"]}: {reason}'
    elif not unsupported:
        _assert_reason(case, result)  # refused before any witness was verified: the vector's own text
    _tally(name, "refused-without-ml-dsa")


def _run_approval_cases(section, keys, name="approvals"):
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
            throws_for = set(raw.get("resolverThrowsFor", []))

            def resolve(did, resolved=resolved, throws_for=throws_for):
                if did in throws_for:
                    raise RuntimeError(f"resolver unavailable for {did}")
                return resolved.get(did)

            # resolverOmitted: a DID-mode anchor with no resolver at all.
            approvers = {"dids": list(resolved)} if raw.get("resolverOmitted") is True else {
                "dids": list(resolved), "resolveKey": resolve}
        else:
            approvers = {"publicKeys": [keys[key_id][encoding] for key_id in raw["approverKeyIds"]]}
        # enrolledDevice section: key ids map to SPKI; a literal list passes through verbatim.
        device_ids = raw.pop("enrolledDeviceKeyIds", None)
        expected = {**raw, "approvers": approvers}
        if device_ids is not None:
            expected["enrolledDeviceKeys"] = [keys[key_id]["spkiB64"] for key_id in device_ids]
        options = {**section["options"], **case.get("options", {})}
        result = intyga_verify.verify_approval_receipt(
            case["receipt"], expected, as_of=_at(options["asOf"]),
            clock_skew_seconds=options.get("clockSkewSeconds", 30),
            allow_offline=options.get("allowOffline", False),
            expected_origin=options.get("expectedOrigin"),
            expected_rp_id=options.get("expectedRpId"),
            require_user_verification=options.get("requireUserVerification", True),
        )
        if not PQ and _needs_ml_dsa(case):
            _unsupported_outcome(case, result, name)
            continue
        _tally(name, "checked")
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("reason")}'
        if "signers" in case:
            assert result.get("signers") == case["signers"], case["name"]
        _assert_reason(case, result)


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
        _assert_reason(case, result)


def _run_authority_cases(section, keys, name="agentAuthority"):
    for case in section["cases"]:
        raw = {**section["expected"], **case.get("expected", {})}
        expected = {**raw, "approvers": _approvers(raw["approverKeyIds"], keys) if "approverKeyIds" in raw else _did_approvers(raw["approverDids"], keys)}
        options = {**section["options"], **case.get("options", {})}
        result = intyga_verify.verify_agent_authority(
            case["receipt"], expected, as_of=_at(options["asOf"]),
            clock_skew_seconds=options.get("clockSkewSeconds", 30),
        )
        if not PQ and _needs_ml_dsa(case):
            _unsupported_outcome(case, result, name)
            continue
        _tally(name, "checked")
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("reason")}'
        if "signers" in case:
            assert result["authority"]["signers"] == case["signers"], case["name"]
        if "actionPatterns" in case:
            assert result["authority"]["actionPatterns"] == case["actionPatterns"], case["name"]
        _assert_reason(case, result)


def _run_delegation_cases(section, keys, name="delegation"):
    assert section["cases"], "delegation"
    for case in section["cases"]:
        raw = {**section["expected"], **case.get("expected", {})}
        expected = {**raw, "approvers": _did_approvers(raw["approverDids"], keys)}
        expected.pop("approverDids", None)
        options = {**section.get("options", {}), **case.get("options", {})}
        result = intyga_verify.verify_delegation(
            case["receipt"], expected, as_of=_at(options["asOf"]),
            clock_skew_seconds=options.get("clockSkewSeconds", 30),
        )
        if not PQ and _needs_ml_dsa(case):
            _unsupported_outcome(case, result, name)
            continue
        _tally(name, "checked")
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("reason")}'
        delegation = result.get("delegation") or {}
        if "signers" in case:
            assert delegation.get("signers") == case["signers"], case["name"]
        if "delegatedTo" in case:
            assert delegation.get("delegatedTo") == case["delegatedTo"], case["name"]
        if "delegatedQuorum" in case:
            assert delegation.get("delegatedQuorum") == case["delegatedQuorum"], case["name"]
        _assert_reason(case, result)


_WITNESS_EXPECTATION_KEYS = {
    "expectedOrigin": "expected_origin", "expectedRpId": "expected_rp_id",
    "requireUserVerification": "require_user_verification", "allowCrossOrigin": "allow_cross_origin",
}


def _run_webauthn_witness_cases(cases):
    assert cases, "webauthnWitness"
    for case in cases:
        # Absent expectation fields stay omitted; the vector's TS option names become this API's.
        raw = case.get("expectation")
        expectation = ({_WITNESS_EXPECTATION_KEYS.get(k, k): v for k, v in raw.items()}
                       if isinstance(raw, dict) else raw)
        result = intyga_verify.verify_webauthn_witness(case.get("witness"), expectation)
        assert result["ok"] is case["ok"], f'{case["name"]}: {result.get("reason")}'
        reason = result.get("reason")
        if "reason" in case:
            assert reason == localized(case["reason"]), f'{case["name"]}: exact reason {reason!r}'
        if "reasonPrefix" in case:
            assert (reason or "").startswith(localized(case["reasonPrefix"])), f'{case["name"]}: {reason}'


class TestVerifierParityVectors(unittest.TestCase):
  def test_webauthn_witness_vectors(self):
    _run_webauthn_witness_cases(_load()["webauthnWitness"]["cases"])

  def test_delegation_seal_vectors(self):
    vectors = _load()
    _run_delegation_cases(vectors["delegation"], _keys(vectors))

  def test_enrolled_device_vectors(self):
    # DIV §4.3.2 enrolled approver devices: its own keys; the same harnesses as the sections of the
    # same names.
    section = _load()["enrolledDevice"]
    for part in ("approvals", "delegation", "agentAuthority"):
        assert section[part]["cases"], part
    keys = {item["id"]: item for item in section["keys"]}
    _run_approval_cases(section["approvals"], keys)
    _run_delegation_cases(section["delegation"], keys)
    _run_authority_cases(section["agentAuthority"], keys)

  def test_post_quantum_vectors(self):
    # ADR 032: own keys; approvals/delegation/agentAuthority like enrolledDevice, bundles like
    # `bundles` with the case policy plus signerKeyIds/requireSignatures. Without ML-DSA, every case
    # that needs it is held to the fail-closed rule instead (see _needs_ml_dsa).
    section = _load()["postQuantum"]
    for part in ("approvals", "delegation", "agentAuthority", "bundles"):
        assert section[part]["cases"], part
    keys = {item["id"]: item for item in section["keys"]}
    _run_approval_cases(section["approvals"], keys, "postQuantum.approvals")
    _run_delegation_cases(section["delegation"], keys, "postQuantum.delegation")
    _run_authority_cases(section["agentAuthority"], keys, "postQuantum.agentAuthority")
    _run_bundle_cases(section["bundles"]["cases"], keys, None, "postQuantum.bundles")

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
        for prop in ("contentVerified", "commitmentOnly"):
          if prop in case:
            self.assertEqual(result[prop], case[prop], case["name"])
        expected = case["execution"]
        self.assertEqual({n: v["status"] for n, v in result["execution"]["byNonce"].items()}, expected["byNonce"])
        self.assertEqual([{"seq": c["seq"], "status": c["status"], "trusted": c["trusted"]}
                          for c in result["execution"]["checks"]], expected["checks"],
                         [c["reason"] for c in result["execution"]["checks"]])
        findings = expected.get("findings") or {}
        if "lateContradicted" in findings:
          self.assertEqual(result["execution"]["lateContradicted"], findings["lateContradicted"])
        if "lateConfirmed" in findings:
          self.assertEqual(result["execution"]["lateConfirmed"], findings["lateConfirmed"])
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
