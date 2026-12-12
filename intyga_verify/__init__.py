"""intyga-verify — offline verification of INTYGA approval receipts.

The verifier and its canonicalization helpers, with no INTYGA secret and no network. This is the
verify-only surface of the Python SDK, published on its own so a relying party that only needs to
verify receipts does not have to install the full client. Kept byte-identical to the TypeScript, Go,
Rust, and Java verifiers by shared cross-language test vectors.
"""

# NOTE: the pre-DIV canonical_authorization_payload / _v3 builders were removed with the old
# formats (ADR 005/014). DIV v1 remains available for historical verification; tenant-bound DIV v2
# uses the same payload families and verifier entry points.
from . import ledger
from .rfc3161 import verify_rfc3161_anchor
from .crypto import (
    canonical_agent_authority_payload,
    canonical_platform_intent_payload,
    verify_agent_authority,
    verify_agent_delegation_chain,
    agent_receipt_digest,
    verify_platform_receipt,
    verify_webauthn_witness,
    self_certifying_did,
    stable_stringify,
    canonical_challenge_payload,
    canonical_intent_payload,
    canonical_action_payload,
    canonical_enroll_payload,
    canonical_login_payload,
    payload_digest_hex,
    verification_code,
    verify_ecdsa_p256,
    verify_approval_receipt,
    # DIV §5a. Without these the published verifier cannot check an offline approval or a delegation
    # at all — the two mechanisms a relying party most needs to verify locally, since they exist
    # precisely for when the gateway is unreachable.
    canonical_offline_intent_payload,
    canonical_delegation_payload,
    verify_delegation,
    NonCanonicalValue,
    # DIV §5 step 3d: the refusal stem for a signed requirement below expected["requirement"].
    WEAKER_REQUIREMENT_REASON,
    # ADR 032: requirePostQuantum refusal texts and dual-key alias identity (DIV §4.4.6).
    POST_QUANTUM_MALFORMED_REASON,
    POST_QUANTUM_ORDINARY_ONLY_REASON,
    POST_QUANTUM_WITH_HARDWARE_REASON,
    signing_key_alias_identity,
)
# ADR 032 hybrid post-quantum witnesses (DIV §4.4.2a). ML-DSA needs the `pq` extra (cryptography>=48);
# without it every dual witness and ML-DSA-65 anchor is refused, never skipped.
from .dual_signature import (
    DUAL_PUBLIC_KEY_LENGTH,
    DUAL_SIG_ALG,
    DUAL_SIG_TAG,
    DUAL_SIGNATURE_LENGTH,
    ML_DSA_65,
    ML_DSA_65_SIGNATURE_LENGTH,
    ML_DSA_65_SPKI_LENGTH,
    ML_DSA_65_SPKI_PREFIX_HEX,
    ML_DSA_UNSUPPORTED_REASON,
    P256_SPKI_LENGTH,
    P256_SPKI_PREFIX_HEX,
    dual_signature_message,
    encode_dual_public_key,
    is_dual_public_key,
    ml_dsa_supported,
    parse_dual_public_key,
    verify_dual_signature,
)

__all__ = [
    "ledger",
    "verify_rfc3161_anchor",
    "canonical_agent_authority_payload",
    "canonical_platform_intent_payload",
    "verify_agent_authority",
    "verify_agent_delegation_chain",
    "agent_receipt_digest",
    "verify_platform_receipt",
    "verify_webauthn_witness",
    "self_certifying_did",
    "stable_stringify",
    "canonical_offline_intent_payload",
    "canonical_delegation_payload",
    "verify_delegation",
    "NonCanonicalValue",
    "canonical_challenge_payload",
    "canonical_intent_payload",
    "canonical_action_payload",
    "canonical_enroll_payload",
    "canonical_login_payload",
    "payload_digest_hex",
    "verification_code",
    "verify_ecdsa_p256",
    "verify_approval_receipt",
    "WEAKER_REQUIREMENT_REASON",
    "POST_QUANTUM_MALFORMED_REASON",
    "POST_QUANTUM_ORDINARY_ONLY_REASON",
    "POST_QUANTUM_WITH_HARDWARE_REASON",
    "signing_key_alias_identity",
    "DUAL_PUBLIC_KEY_LENGTH",
    "DUAL_SIG_ALG",
    "DUAL_SIG_TAG",
    "DUAL_SIGNATURE_LENGTH",
    "ML_DSA_65",
    "ML_DSA_65_SIGNATURE_LENGTH",
    "ML_DSA_65_SPKI_LENGTH",
    "ML_DSA_65_SPKI_PREFIX_HEX",
    "ML_DSA_UNSUPPORTED_REASON",
    "P256_SPKI_LENGTH",
    "P256_SPKI_PREFIX_HEX",
    "dual_signature_message",
    "encode_dual_public_key",
    "is_dual_public_key",
    "ml_dsa_supported",
    "parse_dual_public_key",
    "verify_dual_signature",
]
