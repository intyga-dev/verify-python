# Changelog

All notable changes to `intyga-verify` (Python) are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

This distribution is **assembled at build time** rather than kept as a standalone source tree:
`scripts/build-public-tree.sh verify-python` extracts the verifier out of `sdk-python`'s
`crypto.py` (everything above `class PolicyCrypto:`) and pairs it with the template here. So an
entry below describes a change to that extracted surface, which usually arrives as a change to
`packages/sdk-python` — check its changelog too when tracing a behaviour.

## [2.6.1]

- README: build the expected `params` from what you are about to run, never from `receipt["params"]`, which is an
  unsigned echo (DIV §4.4.1). A new test pins that editing the echo cannot carry a swapped action. No
  change to verification.

## [2.6.0]

- DEWP 1.3.0 **late confirmation** (§4.7.4, specification edition 1.6.0): a trusted, bound `confirmed`
  statement sampled after the effective deadline is now reported as `lateConfirmation`
  (per nonce) and `lateConfirmed` (the nonces). The statement's own
  check is still `stale` and the nonce's status is unchanged: the finding never confirms, never
  extends the window and never permits another execution. Under the policy that requires confirmation
  it does not satisfy the policy, and it does not fail a nonce an in-window statement confirmed.
- Pinned by five new `executionEvidence` cases and the `lateConfirmed` finding in
  `verifier-parity-vectors.json`. Every existing case keeps its status, checks and acceptance result.

## [2.5.1]

- No change to the verifier. Released alongside `intyga-sdk` 2.5.1 because the PyPI release
  publishes both distributions together and refuses one that is already published.

## [2.5.0]

Changes to the extracted verifier surface; see the `intyga-sdk` 2.5.0 entry for the full list.

- DIV 1.4.0 / DEWP 1.2.0 hybrid post-quantum witnesses (ADR 032): `ES256+ML-DSA-65` dual witnesses
  (both halves required, never retried as ES256), `requirement.requirePostQuantum` and the matching
  requirement-floor field, dual DEWP leaves, `ML-DSA-65` anchors and the anchor policy's
  `requiredAlgorithms`. Quorum treats a dual key and its P-256 component as one key; a trusted dual
  key never verifies a plain ES256 witness, and an ES256 SPKI with trailing bytes is refused.
- The new module `intyga_verify.dual_signature` ships with the verifier (it is imported by the
  extracted `crypto.py` and the ledger modules).
- ML-DSA-65 needs `cryptography` 48 or later, available as the new optional extra
  `pip install "intyga-verify[pq]"`; the base `cryptography>=40` floor is unchanged. Without it every
  dual witness, `ML-DSA-65` anchor and `ML-DSA-65` `requiredAlgorithms` entry is refused with a stated
  reason, and a dual DEWP leaf is `not_checked` — never skipped, never counted.

## [2.4.0]

- Malformed witnesses are a refusal, never a silently non-verifying witness (audit A-04, 6 Nov 2026):
  a `None` element, a non-dict element, a non-list `signatures`, or a missing, empty or non-string
  `signature` refuses the whole artifact ("receipt carries a malformed witness…") from every entry
  point. Extracted from `intyga-sdk` 2.4.0's `crypto.py`; see its changelog.

## [2.3.0]

Changes to the extracted verifier surface; see the `intyga-sdk` 2.3.0 entry for the full list.

- DIV 1.3.0 enrolled approver devices (§4.3.2): `requirement.requireEnrolledDevice` is verified on
  ordinary intents and refused when malformed, on other payload kinds, or with a hardware
  requirement. `expected['enrolledDeviceKeys']` supplies the relying party's enrolled device keys;
  under the field only an ES256 witness under one of them counts, and verification is refused
  without the list. The requirement floor accepts `requireEnrolledDevice`.

## [2.2.0]

Changes to the extracted verifier surface; see the `intyga-sdk` 2.2.0 entry for the full list.

- DIV 1.2.0 identity extensions: `requester.credentialIssuerDid` and `requirement.excludedSignerDids`
  are verified, including excluded-controller key aliases. Present as null or another non-DID value,
  either is refused at canonicalization and verification, as in the TypeScript reference.
- `verify_webauthn_witness(witness, expectation)` verifies one WebAuthn assertion on its own, pinned
  by the shared `webauthnWitness` parity vectors.
- Check order and refusal texts follow the TypeScript reference throughout `verify_approval_receipt`,
  `verify_delegation`, `verify_agent_authority` and `verify_platform_receipt`; an omitted or empty
  `expected['nonce']` is refused before the nonce comparison.
- A DID-mode resolver that raises while resolving an EXCLUDED identity's keys now refuses the
  verification instead of contributing no keys.
- Bundle verification with `require_execution_confirmed=True` fails closed on any covered
  `COMMITMENT_ONLY` entry; ordinary inclusion verification still reports the redaction.

## [2.1.0]

- **DEWP 1.1 §4.7 execution evidence** in the extracted verifier (`ledger_execution.py`): see the
  `intyga-sdk` 1.2.0 entry. Envelope and profile unchanged. Includes the October 2026
  pre-publication review: nine-member statements (`sampledAt`, `sequence`), binding to any
  Dispatch Record with the matching hash and reported dispatch conflicts, a verifier-bounded window
  (`max_evidence_window_seconds`, default 86 400; 30 s default skew), every Approval Record's nonce
  reported, late-contradiction alerts, per-source counter continuity, evidence-source keys with
  validity intervals checked at the anchored time of the record's own checkpoint only (a root
  listed twice with differing fields is refused; the §4.6.1 signature report uses the same time; a
  key entry with an unknown member or a non-string bound fails closed), untrusted-contradiction
  findings, skew/window options that fall back to their defaults unless finite and non-negative,
  and `require_execution_confirmed` failing on any dispatch conflict, late or untrusted
  contradiction, gap or divergence.
- Keep bound, late contradictions signed by caller-provisioned keys as untrusted-contradiction
  findings when key trust is not established. Requiring confirmed execution rejects them even
  alongside a trusted confirmation; execution status and trust are unchanged.

## [2.0.0]

- Bind delegation verification to the independently expected requester; a workload cannot reuse
  another workload's otherwise valid delegation.

- **Breaking: tenant-bound DIV v2 receipts.** All five payload kinds bind an independently
  supplied, nonempty tenant identifier. A tenant expectation refuses v1; omitting it permits
  historical v1 verification only. Upgrade before the gateway begins issuing v2 receipts.
- Reconstruct v2 signing bytes without a JSON parse/serialize round trip. Shared vectors pin
  fractional parameters, requester mismatches, legacy-kind refusal and tenant-bound authority chains.
- Count quorum by distinct public-key value as well as identity, including equivalent supported
  key encodings. Delegated-agent receipt digests use UTF-16 witness ordering in every port.

## [1.2.0]

- No code change. The matched set moves together (`pnpm test:versions`); this release carries the
  DIV §5a offline-approval layer in every SDK (`docs/OFFLINE-APPROVAL-SDK.md`).

## [1.1.0]

- No code change. The matched set moves together (`pnpm test:versions`); this release carries the
  new `@intyga/sdk` CLI options and the `require-approval` Action update.

## [1.0.0]

- Packaging: require setuptools 77+ for SPDX license metadata; include the changelog, tests and
  shared vectors in the source distribution.

- Verify profile-carried WebAuthn audit signatures with caller-trusted signer keys, origin and RP ID.
  Report explicit per-event signature status and key trust; add strict signature acceptance for
  single and bulk evidence. Audit signature checks do not replace full approval-receipt verification.

- **DIV 1.0 pre-release correction (H1):** `verify_approval_receipt`, `verify_delegation` and
  `verify_agent_authority` accept `expected["requirement"]`; export `WEAKER_REQUIREMENT_REASON`. The
  signed `requirement` is authored by the signers, so one approver (possibly the requester) could
  self-compose a 1-of-1 receipt for a 3-of-3 four-eyes action and it verified. A weaker signed
  requirement is now refused before any signature is counted when the caller supplies its own rule
  (DIV §5 step 3d), on approval, offline, delegation and agent-authority verification; the reason
  starts "signed requirement is weaker than the relying party's policy". Omitting the floor keeps the
  previous behaviour, which proves only the quorum the signers stated. No signed byte changes; shared
  parity vectors pin it in all five languages.
- Add opt-in RFC 3161 TimeStampToken verification through OpenSSL 3, with caller-pinned TSA
  certificate/CA trust, explicit offline CRL or unchecked revocation, and quorum/bundle integration.
- Scope Rekor log-key trust to one issuer for multi-issuer policies.

- **Wire format: the DIV Intent Payload gained a REQUIRED `evidence` field, and it must be `null`.**
  `div-intent-verification` and `div-offline-intent` now carry `"evidence":null` in the signed bytes
  (DIV §4.3.4); `div-delegation`, `div-agent-authority` and `div-platform-intent` deliberately do
  not. `null` is signed and load-bearing: it is the payload's explicit statement that the
  authorization was not conditioned on any external fact. Verification refuses a payload whose
  `evidence` key is absent, and refuses any non-`null` value rather than treating it as
  unconditioned, checked before payload reconstruction so an unsupported shape does not surface as a
  parameter mismatch. **A receipt issued before this change no longer verifies here** — DIV v1 has no
  published consumers, so every producer, verifier and pinned vector moved together rather than a
  version being negotiated.

- Align cross-language receipt and audit verification: platform receipts, agent-authority seals,
  self-certifying DID trust, single/multi-event bundles, embedded ES256 signatures, tenant sequence
  checks, checkpoint continuity, anchor quorum and Rekor. Shared executable fixtures cover valid
  artifacts and refusals; no wire format changes.
- Refuse unknown witness signature algorithms. Require identity-bound trust when the signed
  `requesterCannotApprove` rule is set; key-only trust cannot enforce requester identity.

- **Refuse a forward-dated offline proof or delegation (DIV §5a.3 rule 3, §5a.6 step 1).** The
  window caps bounded a proof's WIDTH but never its POSITION, so a quorum-signed proof dated years
  ahead with a compliant 60-minute (or 72-hour) window verified today and kept verifying until that
  date arrived. The check is unconditional — the audit/`allow_expired` override exists to re-examine
  a proof that WAS valid and has since lapsed, which says nothing about one dated in the future.
- **Refuse a signed `requirement.requiredApprovals` below 1 (DIV §4.3.2).** §5 step 7's "at least
  `requiredApprovals`" is satisfied vacuously by `0`, so a receipt carrying no valid witness
  signature could verify. The minimum is now enforced explicitly rather than by an undocumented
  floor, and `True` is rejected along with `0` — in Python a bool is an int.


Initial public release.

- Offline approval-receipt verification (ES256 and WebAuthn) against a caller-supplied trust
  anchor — no INTYGA secret, no network. Depends only on `cryptography`.
- Canonical payload reconstruction held byte-identical to the TypeScript, Go, Rust and Java
  verifiers by the shared cross-language golden vectors.
- DEWP Core Profile primitives and §5.2 single-anchor signature verification. §5.3 anchor-quorum
  evaluation and DIV §5b agent-authority verification are deliberately out of scope — see the
  README's limits section, which states them precisely rather than implying full parity.
