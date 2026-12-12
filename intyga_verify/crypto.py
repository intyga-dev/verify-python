import base64
import functools
import hashlib
import hmac
import json
import math
import os
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple, Optional

# DIV protocol constants. v1 remains the historical unbound format; v2 adds tenantId.
DIV_VERSION = 1
DIV_TENANT_BOUND_VERSION = 2
_TENANT_ID_ABSENT = object()
DIV_INTENT_TYPE = "div-intent-verification"
# Sealed break-glass: an approval signed ahead of time for a pre-declared emergency runbook and
# verified offline while the gateway is unreachable. The distinct type is INSIDE the signed bytes, so
# a sealed token can never verify as a normal approval, or the reverse. Mirrors @intyga/verify.
# Offline approval (DIV §5a.2): a normal quorum approval collected OUT OF BAND at incident time
# because the gateway is unreachable. The relying party builds the challenge itself, humans sign it on
# a disconnected device, and this verifier checks the result. The distinct type lives INSIDE the signed
# bytes, so an offline proof can never verify as a normal approval, or the reverse.
DIV_OFFLINE_INTENT_TYPE = "div-offline-intent"
# Delegation (DIV §5a.5): a pre-signed statement transferring the AUTHORITY TO APPROVE one
# pre-declared action to named local operators. It authorizes NOTHING on its own —
# verify_approval_receipt refuses this type outright, with no opt-in. Use verify_delegation.
DIV_DELEGATION_TYPE = "div-delegation"
DIV_AGENT_AUTHORITY_TYPE = "div-agent-authority"
DIV_PLATFORM_INTENT_TYPE = "div-platform-intent"
# DEWP §4.7.2 statement type, refused by approval verification. Mirrors ledger_execution.py.
_DEWP_EXECUTION_EVIDENCE_TYPE = "dewp-execution-evidence"
# Hard cap on an offline proof's validity window, enforced at verification and not only at mint. An
# offline relying party has no revocation channel, so the short window is the only bound (DIV §5a.3).
MAX_OFFLINE_WINDOW_MINUTES = 60
# Hard cap on a delegation's window (DIV §5a.6). Hours, not weeks: a delegation cannot be recalled
# from a relying party that is offline.
MAX_DELEGATION_WINDOW_HOURS = 72

#: Upper bound on witnesses in one receipt (mirrors MAX_WITNESSES in @intyga/verify).
#: Each witness costs an ECDSA verification, and the list is attacker-supplied: 20,000 of them
#: measured at ~1.5s of CPU and a 1.16 MB failure string, per request, from a JSON body. A real
#: quorum is single digits.
MAX_WITNESSES = 64

#: Failure reasons reported before truncating. An unbounded join over the witness list was itself
#: the memory half of the amplification.
MAX_REPORTED_FAILURES = 8


def _never_raises(fn):
    """Turn any escape from a verifier into a refusal.

    These functions are documented as returning {'ok': False, 'reason': ...}, and callers rely on
    that: an uncaught exception is not "invalid", it is a crash, and any caller that treats a
    traceback as anything other than a refusal fails open. Hostile receipts reached AttributeError,
    TypeError and RecursionError at several sites BEFORE any byte comparison — i.e.
    pre-authentication — because `requester` and `requirement` are read straight out of
    attacker-controlled JSON.

    The generic branch reports only the exception TYPE. Python prints locals in traceback frames, and
    those frames hold key material here; the type name is enough to debug with and carries nothing.
    """

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except NonCanonicalValue as exc:
            return {"ok": False, "reason": f"not canonicalizable: {exc}"}
        except RecursionError:
            return {"ok": False, "reason": "input is nested too deeply to canonicalize"}
        except Exception as exc:  # noqa: BLE001 - a verifier must not propagate
            return {"ok": False, "reason": f"malformed input ({type(exc).__name__})"}

    return wrapper
# RECOMMENDED expiry tolerance in seconds (DIV §6.2).
DEFAULT_CLOCK_SKEW_SECONDS = 30

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .dual_signature import (
    DUAL_SIG_ALG,
    ML_DSA_UNSUPPORTED_REASON,
    dual_key_identity,
    dual_key_p256_point,
    exact_spki_der,
    ml_dsa_supported,
    parse_dual_public_key,
    verify_dual_signature,
)

# WebAuthn authenticatorData flag bits (WebAuthn L3 §6.1).
AUTH_DATA_FLAG_UP = 0x01  # User Present
AUTH_DATA_FLAG_UV = 0x04  # User Verified
AUTH_DATA_FLAG_BE = 0x08  # Backup Eligible — the credential may be synced to other devices
AUTH_DATA_FLAG_BS = 0x10  # Backup State — the credential is currently backed up

def base64url_encode(data: bytes) -> str:
    """Encode bytes to base64url format without padding."""
    return base64.urlsafe_b64encode(data).decode("utf-8").replace("=", "")

def base64url_decode(s: str) -> bytes:
    """Decode a base64url string, adding padding if necessary."""
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s)

def base64_decode_flexible(s: str) -> bytes:
    """Decode standard base64 or base64url with or without padding."""
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s)

class NonCanonicalValue(ValueError):
    """A value that cannot be canonicalized identically across every DIV port.

    Raised rather than coerced. `stable_stringify` used to fall through to `return "null"` for
    anything `json.dumps` refused, which silently collapsed distinct parameter sets to identical
    signed bytes: `Decimal("1.00")` and `Decimal("9999999.00")` both became `null`, so a relying
    party recomputing the payload accepted a receipt a human had approved for a different amount.
    Decimal and datetime are the idiomatic Python types for exactly the values an approval exists to
    bind, which is what made this reachable rather than theoretical.

    Callers verify with `expected` they own, so failing loudly here surfaces as a refusal, never as
    an accidental match. Mirrors `NonCanonicalValue` in @intyga/verify.
    """


def _check_portable_number(value: float) -> None:
    """Reject numbers whose JSON text differs between ports (DIV §4.1).

    Mirrors `isPortableNumber` in mcp-schemas: outside this range Python's repr and JavaScript's
    Number#toString diverge (`1e21` vs `1000000000000000000000`, `1e-7` vs `1e-07`), so the two
    would sign different bytes for the same value. A TS producer refuses these, and a Python signer
    that accepted them would mint bytes no other port could reproduce.
    """
    if isinstance(value, bool):
        return
    # NaN/Inf are float-only states, and the test must not be applied to an int: ``math.isnan`` first
    # converts to double, so an arbitrary-precision int above the double range raised OverflowError
    # out of the public signing APIs instead of the documented NonCanonicalValue refusal. The
    # magnitude comparison below is exact for any int, so it catches those without a conversion.
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        raise NonCanonicalValue(f"{value!r} has no portable JSON representation")
    if isinstance(value, float) and value == 0.0 and math.copysign(1.0, value) < 0:
        raise NonCanonicalValue("-0 is not portable: JS serializes it as 0")
    magnitude = abs(value)
    if magnitude != 0 and (magnitude >= 1e16 or magnitude < 1e-4):
        raise NonCanonicalValue(
            f"{value!r} is outside the portable range (1e-4 .. 1e16); JS and Python disagree on its JSON text"
        )


def format_jcs_number(value: "int | float") -> str:
    """The JSON number text JS ``JSON.stringify`` would emit, for values in the portable range.

    Whole-valued floats fold to integer text (JS has ONE number type, so ``100.0`` IS ``100`` and
    serializes as ``"100"``); everything else takes Python's shortest-round-trip repr via
    ``json.dumps``, which agrees with JS inside the portable range (1e-4 <= |x| < 1e16).

    Callers that must GUARANTEE cross-port bytes call ``_check_portable_number`` first —
    ``stable_stringify`` does, because a signer must refuse rather than mint bytes no other port
    can reproduce. The ledger's ``_jcs`` deliberately does NOT: a verifier recomputing a leaf must
    fail-to-match on out-of-range input, never crash. Outside the portable range this text can
    diverge from JS (``1e-05`` vs ``0.00001``) — that divergence is the check's whole point.
    """
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return json.dumps(value)


_SURROGATE = re.compile("[\ud800-\udfff]")


def _canonical_string(s: str) -> str:
    """A string (value or member name) as RFC 8785 serializes it, refusing invalid Unicode.

    RFC 8785 builds on I-JSON (RFC 7493 §2.1), which forbids unpaired surrogates. ``json.loads``
    yields one from a ``\\udXXX`` escape, and ``json.dumps`` would emit it raw — bytes no UTF-8
    encoder can produce — so such a string is refused (DIV §4.1). In a Python ``str`` every
    surrogate code point is unpaired: a valid pair decodes to one astral character.
    """
    if not isinstance(s, str):
        raise NonCanonicalValue("object keys must be strings")
    if _SURROGATE.search(s):
        raise NonCanonicalValue("a string contains an unpaired UTF-16 surrogate, which is not I-JSON")
    return json.dumps(s, ensure_ascii=False)


def stable_stringify(value: Any) -> str:
    """Deterministic JSON stringification with UTF-16 code unit sorted keys."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        _check_portable_number(value)
        return format_jcs_number(value)
    if isinstance(value, str):
        return _canonical_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(stable_stringify(x) for x in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        parts = []
        for k in keys:
            k_str = _canonical_string(k)
            v_str = stable_stringify(value[k])
            parts.append(f"{k_str}:{v_str}")
        return "{" + ",".join(parts) + "}"
    # Anything left is not JSON, and guessing at it is how two different amounts became the same
    # signed bytes. Decimal, datetime, set, bytes and class instances all land here.
    raise NonCanonicalValue(
        f"{type(value).__name__} cannot be canonicalized; convert it to a JSON type "
        f"(str/int/float/bool/None/list/dict) before signing or verifying"
    )

def canonical_challenge_payload(nonce: str, action_description: str) -> str:
    """v1 canonical challenge payload (flat JSON, no nested sorting)."""
    nonce_json = json.dumps(nonce, ensure_ascii=False)
    action_json = json.dumps(action_description, ensure_ascii=False)
    return f'{{"v":1,"nonce":{nonce_json},"action":{action_json}}}'

def canonical_intent_payload(
    target: str,
    action_type: str,
    display: str,
    params: Dict[str, Any],
    requester: Dict[str, Any],
    requirement: Dict[str, Any],
    nonce: str,
    expires_at: str,
    agent_context: Optional[Dict[str, Any]] = None,
    tenant_id: Any = _TENANT_ID_ABSENT,
) -> str:
    """Canonical DIV Intent Payload. Omitting ``tenant_id`` preserves v1; a non-empty value emits v2.

    Passing ``None`` or an empty string explicitly is refused, so an accidental missing tenant can
    never silently produce a new legacy payload.

    Byte-identical to ``canonicalIntentPayload`` in @intyga/mcp-schemas, @intyga/verify and
    the Go/Rust ports. Strict RFC 8785 JCS: the WHOLE object is serialized via ``stable_stringify``,
    which sorts every key recursively by UTF-16 code unit — so, unlike the legacy builders, key order
    is NOT hand-templated. ``requester`` is ``{"did": str, "attestation": {...} | None}``; the null
    attestation is load-bearing and signed.

    ``requirement`` is the approval policy in force (quorum, four-eyes, hardware class), frozen at
    challenge creation. It is signed so the approver attests to the policy their signature is counted
    toward, and so a relying party can check the quorum offline instead of trusting the gateway for it.
    ``allowedAaguids`` is sorted here: the SET is the policy, and an unordered list would make two
    identical policies produce different signed bytes.
    """
    req, rq = _canonical_common(requester, requirement, True)
    payload = {
            "type": DIV_INTENT_TYPE,
            "target": target,
            "actionType": action_type,
            "display": display,
            "params": params,
            # DIV §4.3.4. Reserved and REQUIRED in the bytes; None states that no external-evidence
            # condition applied. A literal, never requirement.get("evidence") — a caller that omitted
            # it would then mint bytes no verifier reproduces, the same trap the signerClass default
            # below exists to avoid.
            "evidence": None,
            "requester": req,
            "requirement": rq,
            "nonce": nonce,
        }
    if agent_context is None:
        payload["expiresAt"] = expires_at
    else:
        payload.update({key: agent_context[key] for key in ("action", "agent", "session", "nbf")})
        payload["exp"] = expires_at
    _apply_tenant_binding(payload, tenant_id)
    return stable_stringify(payload)


def _apply_tenant_binding(payload: Dict[str, Any], tenant_id: Any) -> None:
    """Preserve v1 bytes when absent; emit v2 for one opaque, non-empty tenant ID."""
    if tenant_id is _TENANT_ID_ABSENT:
        payload["v"] = DIV_VERSION
        return
    if not isinstance(tenant_id, str) or tenant_id == "":
        raise NonCanonicalValue("tenant_id must be a non-empty opaque string")
    payload["v"] = DIV_TENANT_BOUND_VERSION
    payload["tenantId"] = tenant_id


def _tenant_builder_kwargs(tenant_id: Optional[str]) -> Dict[str, str]:
    return {} if tenant_id is None else {"tenant_id": tenant_id}



def _canonical_common(
    requester: Dict[str, Any], requirement: Dict[str, Any], ordinary: bool
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The requester + requirement projection shared by all three canonical builders.

    One definition rather than three copies: these bytes are the contract, and a field added to one
    builder but not the others is exactly the drift the cross-language vectors exist to catch.
    ``allowedAaguids`` is sorted because the SET is the policy — an unordered list would make two
    identical policies produce different signed bytes.

    ``ordinary`` is True only for ``div-intent-verification``: the one payload kind that may carry
    ``requireEnrolledDevice`` (DIV §4.3.2). Every other builder passes False so a caller cannot sign a
    kind whose verifiers would refuse the field.
    """
    attestation_val = requester.get("attestation")
    if attestation_val is None:
        attestation: Any = None
    else:
        attestation = {
            "method": attestation_val.get("method", ""),
            "issuer": attestation_val.get("issuer", ""),
            "subject": attestation_val.get("subject", ""),
        }
    # Present means a valid DID (DIV §4.3.1a), as in the reference: an explicit null or any other
    # non-DID value is refused, never signed and never dropped.
    if "credentialIssuerDid" in requester and not _valid_did(requester["credentialIssuerDid"]):
        raise NonCanonicalValue("credentialIssuerDid must be a valid DID")
    if "excludedSignerDids" in requirement and not _valid_signer_exclusions(requirement["excludedSignerDids"]):
        raise NonCanonicalValue("excludedSignerDids must be a DID array")
    device = _enrolled_device_field(requirement, ordinary)
    post_quantum = _post_quantum_field(requirement, ordinary)
    requester_out = {"did": requester.get("did", ""), "attestation": attestation}
    if "credentialIssuerDid" in requester:
        requester_out["credentialIssuerDid"] = requester["credentialIssuerDid"]
    requirement_out = {
            "requiredApprovals": requirement.get("requiredApprovals", 1),
            "requireHardwareKey": requirement.get("requireHardwareKey", False),
            # UTF-16 code units, not Python's native code-point order — the same key the object keys
            # use (line ~165). They differ only for non-BMP characters, which no AAGUID (hex UUID) or
            # DID carries today, but a set sorted one way here and another in the TS reference
            # produces different SIGNED BYTES, caught by nothing until a receipt fails. DIV §4.3.3.
            "allowedAaguids": sorted(
                requirement.get("allowedAaguids", []), key=lambda a: a.encode("utf-16-be")
            ),
            "requesterCannotApprove": requirement.get("requesterCannotApprove", False),
            # The required signer CLASS (DIV §4.3.2) — "human" is the only value defined today.
            # Defaulted to "" (never "human") so a caller that forgot the field produces bytes no
            # verifier accepts, rather than silently minting a human-class attestation.
            "signerClass": requirement.get("signerClass", ""),
        }
    if "excludedSignerDids" in requirement:
        requirement_out["excludedSignerDids"] = sorted(
            set(requirement["excludedSignerDids"]), key=lambda did: did.encode("utf-16-be")
        )
    requirement_out.update(device)
    requirement_out.update(post_quantum)
    return requester_out, requirement_out


#: DIV §5 step 3e reasons. Identical text in every port (pinned by verifier-parity-vectors.json).
ENROLLED_DEVICE_MALFORMED_REASON = "requirement.requireEnrolledDevice must be omitted or true (DIV §4.3.2)"
ENROLLED_DEVICE_ORDINARY_ONLY_REASON = (
    "requireEnrolledDevice is defined only for ordinary approval intents (DIV §4.3.2)"
)
ENROLLED_DEVICE_WITH_HARDWARE_REASON = (
    "requireEnrolledDevice cannot be combined with requireHardwareKey or allowedAaguids (DIV §4.3.2)"
)
ENROLLED_DEVICE_KEYS_REQUIRED_REASON = (
    "the signed policy requires an enrolled approver device; supply expected['enrolledDeviceKeys'] from "
    "your own enrollment records (DIV §4.3.2)"
)
ENROLLED_DEVICE_KEYS_MALFORMED_REASON = "expected['enrolledDeviceKeys'] must be an array of base64 public keys"


def _enrolled_device_field(requirement: Dict[str, Any], ordinary: bool) -> Dict[str, Any]:
    """The optional ``requireEnrolledDevice`` member, or nothing (DIV §4.3.2).

    Serialized ONLY when True, and then as the literal ``true``: absence is "not required", so every
    historical payload keeps its exact bytes and one policy has one encoding (False is never emitted).
    Refuses every combination DIV forbids, exactly as the reference's ``enrolledDeviceField``.
    """
    if "requireEnrolledDevice" not in requirement:
        return {}
    value = requirement["requireEnrolledDevice"]
    if value is False:
        return {}
    if value is not True:
        raise NonCanonicalValue("requireEnrolledDevice must be a boolean")
    if not ordinary:
        raise NonCanonicalValue(ENROLLED_DEVICE_ORDINARY_ONLY_REASON)
    aaguids = requirement.get("allowedAaguids")
    if _js_truthy(requirement.get("requireHardwareKey")) or (isinstance(aaguids, list) and len(aaguids) > 0):
        raise NonCanonicalValue(ENROLLED_DEVICE_WITH_HARDWARE_REASON)
    return {"requireEnrolledDevice": True}


def _enrolled_device_structure_problem(requirement: Dict[str, Any], ordinary: bool) -> Optional[str]:
    """DIV §5 step 3e, structural half: the field is absent, or exactly ``true`` on an ordinary intent
    with no hardware requirement. Read from the parsed signed requirement, so ``false`` and ``null``
    are refused rather than dropped."""
    if "requireEnrolledDevice" not in requirement:
        return None
    if requirement["requireEnrolledDevice"] is not True:
        return ENROLLED_DEVICE_MALFORMED_REASON
    if not ordinary:
        return ENROLLED_DEVICE_ORDINARY_ONLY_REASON
    if requires_hardware_credential(requirement):
        return ENROLLED_DEVICE_WITH_HARDWARE_REASON
    return None


#: ADR 032 / DIV §5 step 3f reasons. Identical text in every port (pinned by verifier-parity-vectors.json).
POST_QUANTUM_MALFORMED_REASON = "requirement.requirePostQuantum must be omitted or true (DIV §4.3.2)"
POST_QUANTUM_ORDINARY_ONLY_REASON = (
    "requirePostQuantum is defined only for ordinary approval intents (DIV §4.3.2)"
)
POST_QUANTUM_WITH_HARDWARE_REASON = (
    "requirePostQuantum cannot be combined with requireHardwareKey or allowedAaguids (DIV §4.3.2)"
)


def _post_quantum_field(requirement: Dict[str, Any], ordinary: bool) -> Dict[str, Any]:
    """The optional ``requirePostQuantum`` member, or nothing (ADR 032, DIV §4.3.2). Same encoding rules
    as ``requireEnrolledDevice``: serialized only as the literal ``true``, refused on any other payload
    kind and together with a WebAuthn hardware requirement (no WebAuthn witness can be dual)."""
    if "requirePostQuantum" not in requirement:
        return {}
    value = requirement["requirePostQuantum"]
    if value is False:
        return {}
    if value is not True:
        raise NonCanonicalValue("requirePostQuantum must be a boolean")
    if not ordinary:
        raise NonCanonicalValue(POST_QUANTUM_ORDINARY_ONLY_REASON)
    aaguids = requirement.get("allowedAaguids")
    if _js_truthy(requirement.get("requireHardwareKey")) or (isinstance(aaguids, list) and len(aaguids) > 0):
        raise NonCanonicalValue(POST_QUANTUM_WITH_HARDWARE_REASON)
    return {"requirePostQuantum": True}


def _post_quantum_structure_problem(requirement: Dict[str, Any], ordinary: bool) -> Optional[str]:
    """DIV §5 step 3f (ADR 032), the ``requirePostQuantum`` twin of step 3e: absent, or exactly ``true``
    on an ordinary intent with no WebAuthn hardware requirement — value, payload kind, hardware
    combination, in that order."""
    if "requirePostQuantum" not in requirement:
        return None
    if requirement["requirePostQuantum"] is not True:
        return POST_QUANTUM_MALFORMED_REASON
    if not ordinary:
        return POST_QUANTUM_ORDINARY_ONLY_REASON
    if requires_hardware_credential(requirement):
        return POST_QUANTUM_WITH_HARDWARE_REASON
    return None


def _enrolled_key_identity(key: str) -> bytes:
    """Exact key identity for the enrolled-device list (DIV §4.3.2, ADR 032). Unlike
    :func:`_key_fingerprint` it does NOT alias a dual key with its P-256 component: an enrolled dual
    key matches only a witness verified under that dual key, and an enrolled P-256 key only a witness
    verified under P-256."""
    if parse_dual_public_key(key) is not None:
        return dual_key_identity(key)
    return _key_fingerprint(key)


def _enrolled_device_fingerprints(expected: Dict[str, Any]) -> "set | str":
    """DIV §5 step 3e, list half: the caller's enrolled device keys as key fingerprints (so SPKI and
    COSE spellings of one key match, like the one-key-one-person rule), or a refusal reason. Only
    consulted under a signed ``requireEnrolledDevice``; a malformed list is refused even then, never
    read as "no list"."""
    if "enrolledDeviceKeys" not in expected:
        return ENROLLED_DEVICE_KEYS_REQUIRED_REASON
    keys = expected["enrolledDeviceKeys"]
    if not isinstance(keys, list) or any(not isinstance(k, str) or k == "" for k in keys):
        return ENROLLED_DEVICE_KEYS_MALFORMED_REASON
    if not keys:
        return ENROLLED_DEVICE_KEYS_REQUIRED_REASON
    return {_enrolled_key_identity(k) for k in keys}


def canonical_offline_intent_payload(
    target: str,
    action_type: str,
    display: str,
    params: Dict[str, Any],
    requester: Dict[str, Any],
    requirement: Dict[str, Any],
    nonce: str,
    challenged_at: str,
    expires_at: str,
    tenant_id: Any = _TENANT_ID_ABSENT,
) -> str:
    """Canonical OFFLINE APPROVAL payload (docs/DIV.md §5a.2).

    Byte-identical to ``canonicalOfflineIntentPayload`` in @intyga/verify and @intyga/mcp-schemas,
    pinned by ``offlineIntentPayloads`` in the committed vectors.

    Deliberately a separate function rather than a ``type`` argument on ``canonical_intent_payload``,
    so the ordinary approval path cannot accidentally emit an offline payload.

    ``challenged_at`` exists so a verifier can bound the validity WINDOW, not merely the expiry: a
    payload minted with an over-long ``expires_at`` is otherwise indistinguishable from a correct one.
    """
    req, rq = _canonical_common(requester, requirement, False)
    payload = {
            "type": DIV_OFFLINE_INTENT_TYPE,
            "target": target,
            "actionType": action_type,
            "display": display,
            "params": params,
            # DIV §4.3.4. Reserved and REQUIRED in the bytes; None states that no external-evidence
            # condition applied. A literal, never requirement.get("evidence") — a caller that omitted
            # it would then mint bytes no verifier reproduces, the same trap the signerClass default
            # below exists to avoid.
            "evidence": None,
            "requester": req,
            "requirement": rq,
            "nonce": nonce,
            "challengedAt": challenged_at,
            "expiresAt": expires_at,
        }
    _apply_tenant_binding(payload, tenant_id)
    return stable_stringify(payload)


def canonical_delegation_payload(
    target: str,
    action_type: str,
    display: str,
    params: Dict[str, Any],
    requester: Dict[str, Any],
    requirement: Dict[str, Any],
    delegated_to: list,
    delegated_quorum: int,
    nonce: str,
    sealed_at: str,
    expires_at: str,
    tenant_id: Any = _TENANT_ID_ABSENT,
) -> str:
    """Canonical DELEGATION payload (docs/DIV.md §5a.5) — a signed statement about WHO MAY APPROVE,
    not about what may run.

    ``delegated_to`` is sorted because it is a SET, exactly as ``allowedAaguids`` is. ``requirement``
    describes the quorum that signed this delegation; ``delegated_quorum`` is how many of
    ``delegated_to`` must sign at incident time. Two different quorums, so both are in the signed bytes.
    """
    req, rq = _canonical_common(requester, requirement, False)
    payload = {
            "type": DIV_DELEGATION_TYPE,
            "target": target,
            "actionType": action_type,
            "display": display,
            "params": params,
            "requester": req,
            "requirement": rq,
            "delegatedTo": sorted(delegated_to, key=lambda d: d.encode("utf-16-be")),
            "delegatedQuorum": delegated_quorum,
            "nonce": nonce,
            "sealedAt": sealed_at,
            "expiresAt": expires_at,
        }
    _apply_tenant_binding(payload, tenant_id)
    return stable_stringify(payload)


def canonical_agent_authority_payload(
    target: str, action_patterns: list, display: str, agent: Dict[str, Any],
    requester: Dict[str, Any], requirement: Dict[str, Any], nonce: str,
    sealed_at: str, expires_at: str, parent_receipt_hash: Optional[str] = None,
    tenant_id: Any = _TENANT_ID_ABSENT,
) -> str:
    """DIV §5b governance evidence; never an execution approval."""
    req, rq = _canonical_common(requester, requirement, False)
    payload = {
        "type": DIV_AGENT_AUTHORITY_TYPE, "target": target,
        "actionPatterns": sorted(action_patterns, key=lambda p: p.encode("utf-16-be")),
        "display": display, "agent": {"did": agent["did"]}, "parentReceiptHash": parent_receipt_hash, "requester": req,
        "requirement": rq, "nonce": nonce, "sealedAt": sealed_at, "expiresAt": expires_at,
    }
    _apply_tenant_binding(payload, tenant_id)
    return stable_stringify(payload)


def canonical_platform_intent_payload(
    payload_hash: str, rp_id: str, subject_external_id: str, signed_at: str,
    expires_at: str, nonce: str,
    tenant_id: Any = _TENANT_ID_ABSENT,
) -> str:
    """Reproduce DIV §5c bytes; digest validation belongs to the verifier."""
    payload = {
        "type": DIV_PLATFORM_INTENT_TYPE, "hashAlg": "SHA-256",
        "payloadHash": payload_hash, "rpId": rp_id,
        "subject": {"externalId": subject_external_id}, "signedAt": signed_at,
        "expiresAt": expires_at, "nonce": nonce,
    }
    _apply_tenant_binding(payload, tenant_id)
    return stable_stringify(payload)


def canonical_action_payload(nonce: str, action_type: str, summary: str, params: Dict[str, Any]) -> str:
    """v2 canonical console-action payload."""
    nonce_json = json.dumps(nonce, ensure_ascii=False)
    action_type_json = json.dumps(action_type, ensure_ascii=False)
    summary_json = json.dumps(summary, ensure_ascii=False)
    params_json = stable_stringify(params)
    return (
        f'{{"v":2,"type":"console-action","nonce":{nonce_json},'
        f'"actionType":{action_type_json},"summary":{summary_json},'
        f'"params":{params_json}}}'
    )

def canonical_enroll_payload(token: str, public_key: str) -> str:
    """v1 canonical wallet-enroll payload."""
    token_json = json.dumps(token, ensure_ascii=False)
    pub_json = json.dumps(public_key, ensure_ascii=False)
    return f'{{"v":1,"type":"wallet-enroll","token":{token_json},"publicKey":{pub_json}}}'

def canonical_login_payload(nonce: str, account_id: str) -> str:
    """v1 canonical dashboard-login payload."""
    nonce_json = json.dumps(nonce, ensure_ascii=False)
    acc_json = json.dumps(account_id, ensure_ascii=False)
    return f'{{"v":1,"type":"dashboard-login","nonce":{nonce_json},"accountId":{acc_json}}}'

def payload_digest_hex(canonical: str) -> str:
    """SHA-256 digest of the canonical string as a lowercase hex string."""
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def verification_code(canonical: str) -> str:
    """Grouped human-readable verification code (XXXX-XXXX)."""
    digest = payload_digest_hex(canonical)
    hex_prefix = digest[:8].upper()
    return f"{hex_prefix[:4]}-{hex_prefix[4:]}"

def verify_ecdsa_p256(public_key_b64: str, payload: str, signature_b64: str) -> bool:
    """Verify an ECDSA P-256 signature (IEEE-P1363 64-byte or ASN.1 DER) against a SPKI public key."""
    try:
        pub_bytes = base64_decode_flexible(public_key_b64)
        # Exact SPKI: a 2065-byte dual key must never verify a plain ES256 signature by its P-256
        # component (ADR 032 key identity).
        public_key = serialization.load_der_public_key(exact_spki_der(pub_bytes))

        # Pin the key to EC / P-256. load_der_public_key accepts RSA and other curves just as happily,
        # and the receipt claims ES256 — so enforce the label rather than trusting it. The key is
        # chosen by whoever enrolled the wallet.
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            return False
        if not isinstance(public_key.curve, ec.SECP256R1):
            return False

        signature_bytes = base64_decode_flexible(signature_b64)
        data = payload.encode("utf-8")

        # Raw IEEE-P1363 (r||s) is always exactly 64 bytes for P-256. DER is usually 70-72 but can in
        # principle also be 64, so length is not a reliable discriminator — try both encodings rather
        # than inferring one, and let a wrong guess fall through instead of failing the whole verify.
        candidates = []
        if len(signature_bytes) == 64:
            r = int.from_bytes(signature_bytes[:32], byteorder="big")
            s = int.from_bytes(signature_bytes[32:], byteorder="big")
            candidates.append(encode_dss_signature(r, s))
        candidates.append(signature_bytes)

        for der_signature in candidates:
            try:
                public_key.verify(der_signature, data, ec.ECDSA(hashes.SHA256()))
                return True
            except Exception:
                continue
        return False
    except Exception:
        return False

# ── Minimal CBOR reader (COSE_Key only) ──────────────────────────────────────
# Byte-for-byte the same subset the TypeScript verifier walks: ints, byte/text strings, arrays, maps.
# Deliberately not a general decoder — anything outside the subset is rejected rather than guessed.

def _cbor_fail(detail: str):
    raise ValueError(f"Invalid COSE public key format: {detail}")

def _cbor_read_head(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """Return (major, value, next_pos)."""
    if pos + 1 > len(buf):
        _cbor_fail("truncated CBOR item")
    initial = buf[pos]
    major = initial >> 5
    info = initial & 0x1F
    nxt = pos + 1
    if info < 24:
        return major, info, nxt
    for bits, size in ((24, 1), (25, 2), (26, 4)):
        if info == bits:
            if nxt + size > len(buf):
                _cbor_fail("truncated CBOR item")
            return major, int.from_bytes(buf[nxt : nxt + size], "big"), nxt + size
    # 27 = 64-bit, 28-30 reserved, 31 = indefinite length. No COSE_Key needs any of them.
    _cbor_fail("unsupported CBOR length encoding")

def _cbor_decode_item(buf: bytes, pos: int) -> Tuple[Any, int]:
    major, value, pos = _cbor_read_head(buf, pos)
    if major == 0:  # unsigned int
        return value, pos
    if major == 1:  # negative int — COSE labels like -1 (crv), -2 (x), -3 (y)
        return -1 - value, pos
    if major in (2, 3):  # byte string / text string
        if pos + value > len(buf):
            _cbor_fail("truncated CBOR item")
        raw = buf[pos : pos + value]
        return (raw if major == 2 else raw.decode("utf-8")), pos + value
    if major == 4:  # array
        items = []
        cursor = pos
        for _ in range(value):
            item, cursor = _cbor_decode_item(buf, cursor)
            items.append(item)
        return items, cursor
    if major == 5:  # map
        out: Dict[Any, Any] = {}
        cursor = pos
        for _ in range(value):
            key, cursor = _cbor_decode_item(buf, cursor)
            val, cursor = _cbor_decode_item(buf, cursor)
            out[key] = val
        return out, cursor
    _cbor_fail(f"unsupported CBOR major type {major}")

def parse_cose_public_key(cose_bytes: bytes) -> Tuple[bytes, bytes]:
    """
    Extract the P-256 coordinates from a WebAuthn COSE_Key by WALKING the CBOR structure.

    The previous implementation scanned for the `0x21 0x58 0x20` / `0x22 0x58 0x20` byte patterns.
    That can match those bytes *inside* another field's payload, and it cannot tell whether the 32
    bytes it slices actually exist — a truncated buffer silently yielded a short coordinate. kty/crv
    are pinned too, so a key for another curve can never be reinterpreted as P-256.
    """
    # Decode only the leading item; trailing bytes are tolerated, as some wallets slice the COSE key
    # out of attestedCredentialData without trimming what follows it.
    value, _ = _cbor_decode_item(cose_bytes, 0)
    if not isinstance(value, dict):
        _cbor_fail("expected a CBOR map")

    kty = value.get(1)
    if kty != 2:
        _cbor_fail(f"expected kty EC2 (2), got {kty}")
    crv = value.get(-1)
    if crv != 1:
        _cbor_fail(f"expected crv P-256 (1), got {crv}")
    alg = value.get(3)
    if alg is not None and alg != -7:
        _cbor_fail(f"expected alg ES256 (-7), got {alg}")

    def coordinate(label: int, name: str) -> bytes:
        raw = value.get(label)
        if not isinstance(raw, bytes):
            _cbor_fail(f"missing {name} coordinate")
        if len(raw) != 32:
            _cbor_fail(f"{name} coordinate must be 32 bytes, got {len(raw)}")
        return raw

    return coordinate(-2, "x"), coordinate(-3, "y")

# RFC 3339 §5.6 `date-time`, strictly: four-digit year, uppercase T and Z, seconds present, an
# optional 1-9 digit fraction and an explicit zone with offset hours 00-23, minutes 00-59.
_RFC3339 = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?"
    r"(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\Z"
)


def _parse_rfc3339(ts: str):
    """Parse a signed RFC 3339 timestamp to an aware datetime, or None (DIV §6.2).

    One grammar in every port: the date must exist, hours 00-23, minutes and seconds 00-59 (no leap
    second). ``datetime.fromisoformat`` alone accepted a bare date (returning a NAIVE datetime), a
    zone-less time, a space separator and lowercase separators, where the Go port refused them.
    """
    if not isinstance(ts, str):
        return None
    m = _RFC3339.match(ts)
    if not m:
        return None
    try:
        base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    micros = int((m.group(2) or "0").ljust(9, "0")[:6])
    zone = m.group(3)
    if zone == "Z":
        tz = timezone.utc
    else:
        delta = timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
        tz = timezone(-delta if zone[0] == "-" else delta)
    return base.replace(microsecond=micros, tzinfo=tz)


_AGENT_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_AGENT_SEQUENCE = re.compile(r"[1-9][0-9]{0,17}\Z")
_AGENT_DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,29})(?:\.[0-9]{1,9})?\Z")
_AGENT_CURRENCY = re.compile(r"[A-Z]{3}\Z")
_AGENT_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\Z")


def _validate_agent_context(context, exp, sig_alg=None):
    """Validate the PEP's independently supplied agent context before reconstructing bytes (the
    reference's ``validateAgentIntentContext``; the irreversible/AUTO_APPROVED rule is checked by the
    caller, after ``nbf``, as in the reference)."""
    if not isinstance(context, dict):
        context = {}
    action = context.get("action")
    if not isinstance(action, dict) or action.get("reversibility") not in ("reversible", "irreversible"):
        return "invalid agent action reversibility"
    agent = context.get("agent")
    if not isinstance(agent, dict):
        return "invalid agent identity or configuration digest"
    label, config_digest = agent.get("label"), agent.get("configDigest")
    if not isinstance(label, str) or not label or len(label.encode("utf-16-le")) // 2 > 200 or not isinstance(config_digest, str) or not _AGENT_DIGEST.fullmatch(config_digest):
        return "invalid agent identity or configuration digest"
    session = context.get("session")
    if not isinstance(session, dict):
        return "invalid agent session identity or sequence"
    session_id = session.get("id")
    if unicodedata.normalize("NFC", label) != label or not isinstance(session_id, str) or unicodedata.normalize("NFC", session_id) != session_id:
        return "agent labels and session identifiers must be NFC"
    delegated_by = agent.get("delegatedBy")
    if "delegatedBy" not in agent or (delegated_by is not None and (not isinstance(delegated_by, str) or not _AGENT_DIGEST.fullmatch(delegated_by))):
        return "invalid parent authority digest"
    seq = session.get("seq")
    if not _AGENT_DIGEST.fullmatch(session_id) or not isinstance(seq, str) or not _AGENT_SEQUENCE.fullmatch(seq):
        return "invalid agent session identity or sequence"
    prev = session.get("prev")
    if "prev" not in session or (seq == "1") != (prev is None) or (prev is not None and (not isinstance(prev, str) or not _AGENT_DIGEST.fullmatch(prev))):
        return "invalid agent session predecessor"
    def valid_money(value):
        return isinstance(value, dict) and isinstance(value.get("amount"), str) and bool(_AGENT_DECIMAL.fullmatch(value["amount"])) and isinstance(value.get("currency"), str) and bool(_AGENT_CURRENCY.fullmatch(value["currency"]))
    amount, aggregate = action.get("amount"), session.get("aggregate")
    if "amount" not in action or "aggregate" not in session:
        return "invalid agent monetary amount"
    if (amount is not None and not valid_money(amount)) or (aggregate is not None and not valid_money(aggregate)):
        return "invalid agent monetary amount"
    if (amount is None) != (aggregate is None) or (amount is not None and amount["currency"] != aggregate["currency"]):
        return "agent monetary amount and aggregate disagree"
    nbf = context.get("nbf")
    if not isinstance(nbf, str) or not isinstance(exp, str) or not _AGENT_TIME.fullmatch(nbf) or not _AGENT_TIME.fullmatch(exp):
        return "agent intent must use canonical UTC times within five minutes"
    from_time, to_time = _parse_rfc3339(nbf), _parse_rfc3339(exp)
    if from_time is None or to_time is None or not from_time < to_time or (to_time - from_time).total_seconds() > 300:
        return "agent intent must use canonical UTC times within five minutes"
    return None


#: The signer classes this verifier can reason about (DIV §4.3.2). "human" is the only class
#: defined today.
KNOWN_SIGNER_CLASSES = frozenset({"human"})


def _evidence_problem(payload_data: Dict[str, Any]) -> "str | None":
    """Validate the reserved ``evidence`` field out of the signed bytes (DIV §4.3.4).

    REQUIRED to be present and REQUIRED to be ``None`` in v1. A non-null value is an
    evidence-conditioned authorization whose semantics this verifier has not been taught, and must
    never verify as if it were unconditioned.

    Uses ``in`` for presence and an identity check for the value, never ``.get()``: ``.get()``
    returns ``None`` for an absent key AND for a present null, so it cannot express the distinction
    this check is made of. Collapsing the two turns the whole reservation into a no-op.
    """
    if "evidence" not in payload_data:
        return "the signed payload is missing evidence (DIV §4.3.4)"
    if payload_data["evidence"] is not None:
        return (
            "the signed payload declares an evidence condition, which this verifier does not "
            "support — refusing rather than treating it as unconditioned (DIV §4.3.4)"
        )
    return None


def _signer_class_problem(requirement: Dict[str, Any]) -> "str | None":
    """Validate ``requirement.signerClass`` out of the signed bytes (DIV §4.3.2).

    FAIL CLOSED both ways: an absent class predates (or dropped) the field, and an unrecognized
    class must never verify as if it were human-approved — that is the entire point of putting the
    class in the signed bytes.
    """
    signer_class = requirement.get("signerClass")
    if not isinstance(signer_class, str) or not signer_class:
        return "the signed requirement is missing signerClass (DIV §4.3.2)"
    if signer_class not in KNOWN_SIGNER_CLASSES:
        return (
            f'the signed requirement declares signerClass "{signer_class}", which this verifier '
            "does not recognize — refusing rather than treating it as human-approved (DIV §4.3.2)"
        )
    return None


#: Shared by every verifier port; ``expected['nonce']`` is the one API name in it
#: (packages/mcp-schemas/vectors/api-name-hints.json).
EXPECTED_NONCE_REQUIRED_REASON = (
    "expected['nonce'] is required — it must be the challenge YOU issued (DIV §5 step 10)"
)

_ABSENT_FIELD = object()


def _sorted_js(values) -> List[str]:
    """Sorted by UTF-16 code unit, as the reference's ``Array#sort`` orders strings."""
    return sorted(values, key=lambda v: v.encode("utf-16-be", "surrogatepass"))


INVALID_QUORUM_REASON = (
    "signed requirement.requiredApprovals must be an integer of at least 1 (DIV §4.3.2)"
)


def _quorum_problem(requirement: Dict[str, Any]) -> "str | None":
    """Enforce DIV §4.3.2: ``requiredApprovals`` is an integer ≥ 1.

    Stated as its own refusal rather than clamped, because §5 step 7 rejects unless the counted
    identities are AT LEAST this number — 0 is satisfied by counting nothing, so an unenforced
    minimum would attest an envelope carrying no valid witness signature. ``bool`` is excluded
    deliberately: in Python ``True`` is an ``int``, and a quorum of ``True`` is not a quorum of 1.
    """
    required = requirement.get("requiredApprovals")
    # Number.isInteger: JSON 1.0 is the integer 1, 1.5 is not; a bool is not a number at all.
    if (
        not _is_json_number(required)
        or (isinstance(required, float) and not (math.isfinite(required) and required.is_integer()))
        or required < 1
    ):
        return INVALID_QUORUM_REASON
    return None


def _is_json_number(value: Any) -> bool:
    """``typeof value === "number"`` for parsed JSON (a bool is an int in Python, not a number here)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _valid_did(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("did:") or len(value) <= 4:
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return len(encoded) <= 4096 and not any(ord(c) <= 0x20 or ord(c) == 0x7f for c in value)


def _valid_signer_exclusions(value: Any) -> bool:
    return isinstance(value, list) and all(_valid_did(did) for did in value)


def _identity_extensions_problem(requester: Dict[str, Any], requirement: Dict[str, Any]) -> "str | None":
    # Present-but-null is malformed, not absent: the reference refuses it at canonicalization.
    if "credentialIssuerDid" in requester and not _valid_did(requester["credentialIssuerDid"]):
        return "signed requester.credentialIssuerDid must be a non-empty DID"
    if "excludedSignerDids" not in requirement:
        return None
    excluded = requirement.get("excludedSignerDids")
    if not _valid_signer_exclusions(excluded):
        return "signed requirement.excludedSignerDids must be an array of valid DIDs"
    if len(excluded) != len(set(excluded)):
        return "signed requirement.excludedSignerDids must not contain duplicates"
    return None


#: The reason stem every port uses for a signed requirement below the caller's floor.
WEAKER_REQUIREMENT_REASON = "signed requirement is weaker than the relying party's policy"


def _requirement_floor_problem(requirement: Dict[str, Any], expected: Any) -> "str | None":
    """DIV §5 step 3d: compare the SIGNED requirement against the relying party's own floor.

    The signed requirement is authored by whoever composed the bytes the approvers signed — the
    issuer, or any one approver composing their own payload — so its signature protects it against
    third parties but NOT against the signers the quorum constrains. Without a floor a verifier proves
    only the signers' OWN stated quorum: an approver who is also the requester can sign
    ``{"requiredApprovals": 1, "requesterCannotApprove": False}`` alone and it verifies.

    ``expected["requirement"]`` (optional, STRONGLY RECOMMENDED) is
    ``{"requiredApprovals": int >= 1, "requesterCannotApprove": bool, "requireHardwareKey": bool,
    "requireEnrolledDevice": bool, "requirePostQuantum": bool}`` (every flag defaults False). Only strictly weaker signed values are refused. Absent means "no
    floor" (legacy behaviour); a malformed floor fails CLOSED rather than silently meaning "no floor".
    """
    floor = expected.get("requirement") if isinstance(expected, dict) else None
    if floor is None:
        return None
    # Fails CLOSED on a malformed floor, in one reason, as in the reference. A repeated DID in its
    # exclusions is accepted: the floor is a set the signed exclusions must cover.
    required = floor.get("requiredApprovals") if isinstance(floor, dict) else None
    if (
        not isinstance(floor, dict)
        or not _is_json_number(required)
        or (isinstance(required, float) and not (math.isfinite(required) and required.is_integer()))
        or required < 1
        or ("requesterCannotApprove" in floor and not isinstance(floor["requesterCannotApprove"], bool))
        or ("requireHardwareKey" in floor and not isinstance(floor["requireHardwareKey"], bool))
        or ("requireEnrolledDevice" in floor and not isinstance(floor["requireEnrolledDevice"], bool))
        or ("requirePostQuantum" in floor and not isinstance(floor["requirePostQuantum"], bool))
        or ("excludedSignerDids" in floor and not _valid_signer_exclusions(floor["excludedSignerDids"]))
    ):
        return ("expected['requirement'] is malformed: requiredApprovals must be an integer of at least 1 "
                "and the flags booleans")
    if "excludedSignerDids" in floor:
        signed_excluded = requirement.get("excludedSignerDids")
        if not _valid_signer_exclusions(signed_excluded) or not all(
            did in signed_excluded for did in floor["excludedSignerDids"]
        ):
            return f"{WEAKER_REQUIREMENT_REASON}: it omits a required signer exclusion"
    signed = requirement.get("requiredApprovals", 0)
    if signed < required:
        return (f"{WEAKER_REQUIREMENT_REASON}: it requires {_js_number_text(signed)} approval(s), the policy "
                f"{_js_number_text(required)} (DIV §5 step 3d)")
    if floor.get("requesterCannotApprove") is True and requirement.get("requesterCannotApprove") is not True:
        return f"{WEAKER_REQUIREMENT_REASON}: it does not forbid the requester approving (DIV §5 step 3d)"
    if floor.get("requireHardwareKey") is True and requirement.get("requireHardwareKey") is not True:
        return f"{WEAKER_REQUIREMENT_REASON}: it does not require a hardware key (DIV §5 step 3d)"
    if floor.get("requireEnrolledDevice") is True and requirement.get("requireEnrolledDevice") is not True:
        return (f"{WEAKER_REQUIREMENT_REASON}: it does not require an enrolled approver device "
                "(DIV §5 step 3d)")
    if floor.get("requirePostQuantum") is True and requirement.get("requirePostQuantum") is not True:
        return (f"{WEAKER_REQUIREMENT_REASON}: it does not require a post-quantum witness "
                "(DIV §5 step 3d)")
    return None


def _binding_fields_problem(expected: Dict[str, Any]) -> "str | None":
    """Require the caller to state ``actionType`` and ``params`` (DIV §4.4.1).

    Together with ``target`` these are the security-binding fields, which "MUST come exclusively
    from the Relying Party's own runtime during reconstruction". Defaulting an ABSENT key to
    ``""``/``{}`` rebuilt a payload bound to nothing. The reference refuses the same omission at
    reconstruction, where ``stableStringify(undefined)`` throws; this is its exact text. An
    explicitly written ``""``/``{}`` is still accepted; only omission is refused.
    """
    for key in ("actionType", "params"):
        if key not in expected:
            return (
                "expected['params'] is not canonicalizable: undefined cannot be canonicalized "
                "(RFC 8785 covers JSON data only)"
            )
    return None


def _backup_flags_problem(witness: Dict[str, Any]) -> Optional[str]:
    """Under a signed ``requireHardwareKey``, a WEBAUTHN witness whose authenticatorData carries the
    Backup Eligible or Backup State flag cannot count (DIV §4.4.5 rule 6). The flags are covered by
    the assertion signature, so a relying party can catch an issuer that let a synced passkey sign a
    hardware-pinned action. BE=0 is the authenticator's own claim, not attestation. Called only for a
    witness that already verified, so authenticatorData decodes to at least 37 bytes."""
    if witness.get("sigAlg") != "WEBAUTHN":
        return None
    try:
        auth_data = base64_decode_flexible(witness.get("authenticatorData") or "")
    except Exception:
        return "authenticatorData is unreadable"
    if len(auth_data) < 37:
        return "authenticatorData is unreadable"
    if not auth_data[32] & (AUTH_DATA_FLAG_BE | AUTH_DATA_FLAG_BS):
        return None
    return (
        f"signer {witness.get('signerDid')} used a backup-eligible (synced) passkey — authenticatorData "
        "BE/BS flag set — but the signed policy requires a hardware-backed WebAuthn credential"
    )


def requires_hardware_credential(requirement: Dict[str, Any]) -> bool:
    """A signed requirement only a hardware-backed WebAuthn credential can meet: ``requireHardwareKey``
    or a non-empty ``allowedAaguids`` model allowlist. A bare key satisfies neither and neither can be
    met offline (DIV §4.3.2), so every check treats them alike."""
    aaguids = requirement.get("allowedAaguids") if isinstance(requirement, dict) else None
    return bool(isinstance(requirement, dict) and (
        requirement.get("requireHardwareKey") is True or (isinstance(aaguids, list) and len(aaguids) > 0)))


def _js_parse_object(canonical: Any) -> Dict[str, Any]:
    """The reference's ``parseField`` view of the signed bytes: a JSON object's members, or nothing.

    Unparseable bytes, or JSON that is not an object, yield an empty dict, so every field reads as
    absent and the version check refuses them first — exactly where the reference refuses them.
    """
    if not isinstance(canonical, str):
        return {}
    try:
        parsed = json.loads(canonical, parse_constant=_refuse_json_constant)
    except Exception:  # noqa: BLE001 - unparseable bytes carry no fields
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _refuse_json_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _js_number_text(value: Any) -> str:
    """A JSON number as JavaScript prints it in a template string (``2.0`` is ``2``)."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return json.dumps(value) if _is_json_number(value) else str(value)


def _payload_version(payload: Dict[str, Any]) -> Any:
    version = payload.get("v")
    return version if _is_json_number(version) else 0


def _verify_tenant_binding(
    payload: Dict[str, Any], expected: Dict[str, Any], explicit_tenant_id: Optional[str]
) -> Tuple[Optional[str], Optional[str]]:
    """Bind DIV v2 to caller-owned tenant context without ever inferring it from the artifact.

    The reference's ``checkTenantBinding``. The expected tenant comes from ``expected_tenant_id`` or
    ``expected['tenantId']`` (present means supplied); supplying both with different values is a
    Python-only refusal, checked first.
    """
    map_supplied = isinstance(expected, dict) and "tenantId" in expected
    if explicit_tenant_id is not None and map_supplied and expected.get("tenantId") != explicit_tenant_id:
        return None, "expected_tenant_id conflicts with expected['tenantId']"
    supplied = explicit_tenant_id is not None or map_supplied
    expected_tenant = explicit_tenant_id if explicit_tenant_id is not None else (
        expected.get("tenantId") if map_supplied else None)
    version = _payload_version(payload)
    if version == DIV_VERSION:
        if supplied:
            return None, "legacy DIV v1 payload cannot be verified with an expected tenantId"
        return None, None
    if version != DIV_TENANT_BOUND_VERSION:
        shown = _js_number_text(version) if version else "unparseable"
        return None, f"unsupported DIV payload version ({shown})"
    if not isinstance(expected_tenant, str) or expected_tenant == "":
        return None, "expected['tenantId'] is required for tenant-bound DIV v2 payloads"
    signed = payload.get("tenantId")
    if not isinstance(signed, str) or signed == "":
        return None, "tenant-bound DIV v2 payload is missing a non-empty tenantId"
    if signed != expected_tenant:
        return None, "receipt was signed for a different tenant"
    return expected_tenant, None


def _rfc3339_ms(value: Any) -> Optional[int]:
    """``parseRfc3339Ms``: epoch milliseconds of a strict RFC 3339 timestamp, or None. Sub-millisecond
    digits are dropped, as a JavaScript Date drops them."""
    parsed = _parse_rfc3339(value)
    if parsed is None:
        return None
    return (parsed - _EPOCH) // timedelta(milliseconds=1)


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _now_ms(as_of: "datetime | None") -> int:
    now = as_of if as_of is not None else datetime.now(timezone.utc)
    return (now.astimezone(timezone.utc) - _EPOCH) // timedelta(milliseconds=1)


def _to_fixed1(value: float) -> str:
    """``Number#toFixed(1)``: the double's exact value, a tie rounding away from zero."""
    from decimal import ROUND_HALF_UP, Decimal

    return str(Decimal(value).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _js_truthy(value: Any) -> bool:
    """JavaScript truthiness: ``[]`` and ``{}`` are truthy there."""
    if value is None or value is False:
        return False
    if _is_json_number(value):
        return value != 0 and value == value
    if isinstance(value, str):
        return value != ""
    return True


def _requirement_for_rebuild(requirement: Dict[str, Any], signer_class: str) -> Dict[str, Any]:
    """The signed requirement normalized exactly as the reference rebuilds it."""
    aaguids = requirement.get("allowedAaguids")
    rebuilt = {
        "requiredApprovals": requirement.get("requiredApprovals"),
        "requireHardwareKey": requirement.get("requireHardwareKey") is True,
        "allowedAaguids": aaguids if isinstance(aaguids, list) else [],
        "requesterCannotApprove": requirement.get("requesterCannotApprove") is True,
        "signerClass": signer_class,
    }
    if "excludedSignerDids" in requirement:
        rebuilt["excludedSignerDids"] = requirement["excludedSignerDids"]
    # Only ever reached with the field absent or exactly True on an ordinary intent: the structural
    # check (DIV §5 step 3e) refuses every other shape first.
    if requirement.get("requireEnrolledDevice") is True:
        rebuilt["requireEnrolledDevice"] = True
    # The same holds for requirePostQuantum (DIV §5 step 3f, ADR 032).
    if requirement.get("requirePostQuantum") is True:
        rebuilt["requirePostQuantum"] = True
    return rebuilt


def _signed_requirement_problem(
    requirement: Dict[str, Any], requester: Dict[str, Any], expected: Any, ordinary: bool
) -> Optional[str]:
    """DIV §4.3.2 + §5 steps 3e/3f/3d, in the reference's order: quorum minimum, identity extensions,
    signer class, the ``requireEnrolledDevice`` structure (3e), the ``requirePostQuantum`` structure
    (3f), then the caller's floor. ``ordinary`` is whether the payload type is
    ``div-intent-verification`` (the only kind that may carry either field)."""
    return (
        _quorum_problem(requirement)
        or _identity_extensions_problem(requester, requirement)
        or _signer_class_problem(requirement)
        or _enrolled_device_structure_problem(requirement, ordinary)
        or _post_quantum_structure_problem(requirement, ordinary)
        or _requirement_floor_problem(requirement, expected)
    )


def _count_witnesses(
    receipt: Dict[str, Any],
    approvers: Any,
    requirement: Dict[str, Any],
    requester: Dict[str, Any],
    verify_args: tuple,
    four_eyes: str,
    restrict_to=None,
    enrolled_devices: Optional[set] = None,
) -> Tuple[Optional[set], List[str], Optional[str]]:
    """Count DISTINCT approvers whose signature verifies under a key YOU trust (the reference's loop,
    shared by approval, delegation and agent-authority verification).

    Returns ``(signers, failures, refusal)``; ``refusal`` is set when an excluded identity's keys
    could not be resolved (the whole verification refuses). ``four_eyes`` formats the four-eyes
    failure with the signer DID. ``enrolled_devices`` (approval receipts under a signed
    ``requireEnrolledDevice`` only) is the fingerprint set of the caller's enrolled device keys.
    """
    witnesses = _witnesses_of(receipt)
    verified: set = set()
    counted: Dict[bytes, str] = {}
    failures: List[str] = []
    excluded = _excluded_identity_dids(requirement, requester)
    seed_problem = _seed_excluded_signing_keys(counted, approvers if isinstance(approvers, dict) else {}, excluded)
    if seed_problem:
        return None, [], seed_problem
    for witness in witnesses:
        witness = witness if isinstance(witness, dict) else {}
        candidates, reason = _candidate_keys(approvers, witness, restrict_to)
        if reason is not None:
            failures.append(reason)
            continue
        matched = None
        matched_key = None
        last_reason = "signature does not verify against any trusted approver key"
        for key, identity in candidates:
            ok, why = _verify_witness(witness, key, receipt.get("canonicalPayload"), *verify_args)
            if ok:
                matched, matched_key = identity, key
                break
            last_reason = why
        if matched is None:
            failures.append(last_reason)
            continue
        if requires_hardware_credential(requirement) and witness.get("sigAlg") != "WEBAUTHN":
            failures.append(
                f"signer {witness.get('signerDid')} used a bare key, but the signed policy requires "
                "a hardware-backed WebAuthn credential"
            )
            continue
        if requirement.get("requireHardwareKey") is True:
            synced = _backup_flags_problem(witness)
            if synced:
                failures.append(synced)
                continue
        # ADR 032 (DIV §5 step 7 analogue): under requirePostQuantum only a verified dual witness counts.
        if requirement.get("requirePostQuantum") is True and witness.get("sigAlg") != DUAL_SIG_ALG:
            failures.append(
                f"signer {witness.get('signerDid')} did not sign with an ES256+ML-DSA-65 witness, but the "
                "signed policy requires a post-quantum witness"
            )
            continue
        # DIV §5 step 7: under requireEnrolledDevice only an ES256 (or dual) witness under one of the
        # caller's enrolled device keys counts. The key compared is the TRUSTED one it verified under,
        # by exact identity: a dual key and its P-256 component are different enrolled keys.
        if enrolled_devices is not None and (
            witness.get("sigAlg") == "WEBAUTHN" or _enrolled_key_identity(matched_key) not in enrolled_devices
        ):
            failures.append(
                f"signer {witness.get('signerDid')} did not sign with an enrolled approver device key, "
                "but the signed policy requires one"
            )
            continue
        signer_did = witness.get("signerDid")
        excluded_signed = requirement.get("excludedSignerDids")
        if (
            requirement.get("requesterCannotApprove") is True
            and signer_did is not None
            and (signer_did == requester.get("did") or signer_did == requester.get("credentialIssuerDid"))
        ) or (isinstance(excluded_signed, list) and signer_did in excluded_signed):
            failures.append(four_eyes.format(did=signer_did))
            continue
        shared = _shared_key_problem(counted, matched_key, matched)
        if shared:
            failures.append(shared)
            continue
        verified.add(matched)
    return verified, failures, None


def _key_only_problem(requirement: Dict[str, Any], approvers: Any) -> Optional[str]:
    """Anchor shape vs signed policy, decided before counting (the reference's position)."""
    key_set = isinstance(approvers, dict) and "publicKeys" in approvers
    if requirement["requiredApprovals"] > 1 and key_set:
        return "multi-approver quorum requires a DID-mode trust anchor (DIV §5 step 3b)"
    if (requirement.get("requesterCannotApprove") is True or bool(requirement.get("excludedSignerDids"))) and key_set:
        return KEY_ONLY_FOUR_EYES_REASON
    return None


_WITNESS_STRING_FIELDS = ("signerDid", "signerPublicKey", "sigAlg", "authenticatorData", "clientDataJSON")


def _witness_problem(receipt: Dict[str, Any], artifact: str) -> Optional[str]:
    """A ``signatures`` array carrying a malformed element — null, not an object, or without a
    string signature — is refused before any element is counted. The array is one artifact: a null
    beside a valid witness is malformed, never "one non-verifying witness" (audit A-04, 6 Nov 2026;
    the reference's ``witnessProblem``)."""
    sigs = receipt.get("signatures")
    if sigs is None:
        return None
    if not isinstance(sigs, list):
        return f"{artifact} signatures is not an array"
    for witness in sigs:
        if not isinstance(witness, dict):
            return f"{artifact} carries a malformed witness"
        signature = witness.get("signature")
        if not isinstance(signature, str) or not signature:
            return f"{artifact} carries a malformed witness: signature is not a string"
        for field in _WITNESS_STRING_FIELDS:
            value = witness.get(field)
            if value is not None and not isinstance(value, str):
                return f"{artifact} carries a malformed witness: {field} is not a string"
    return None


def _witness_bound_problem(receipt: Dict[str, Any], artifact: str) -> Optional[str]:
    malformed = _witness_problem(receipt, artifact)
    if malformed:
        return malformed
    witnesses = _witnesses_of(receipt)
    if not witnesses:
        return f"{artifact} missing signature material"
    if len(witnesses) > MAX_WITNESSES:
        return f"{artifact} carries {len(witnesses)} witnesses, above the {MAX_WITNESSES} this verifier will process"
    return None


@_never_raises
def verify_approval_receipt(
    receipt: Dict[str, Any],
    expected: Dict[str, Any],
    allow_auto_approved: bool = False,
    expected_origin: str = None,
    expected_rp_id: str = None,
    require_user_verification: bool = True,
    allow_expired: bool = False,
    as_of: "datetime | None" = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    allow_cross_origin: bool = False,
    allow_offline: bool = False,
    delegation: "Dict[str, Any] | None" = None,
    expected_tenant_id: str = None,
    agent_authority_chain: "list | None" = None,
) -> Dict[str, Any]:
    """
    Independently verify a DIV Proof Envelope. Returns {'ok': True} or {'ok': False, 'reason': ...}.

    `expected` MUST carry 'target', 'nonce' and 'approvers' — the relying party's own identifier
    (DIV Target Isolation), the challenge you issued and are redeeming, and the approver keys you
    trust.

    THE TRUST ANCHOR IS NOT OPTIONAL. `expected['approvers']` is either
    ``{"publicKeys": [b64, ...]}`` or ``{"dids": [...], "resolveKey": callable}``. Verification uses
    the key YOU resolve, never ``receipt['signerPublicKey']``: a receipt checked against its own
    embedded key proves only internal consistency, and per the DIV threat model anyone who can hand
    you a receipt (including the untrusted agent) could have minted that keypair themselves.

    WHAT THIS PROVES: enough approvers you already trust signed exactly this action, with exactly
    these params, for exactly this target and nonce; the number of distinct valid signatures meets the
    quorum recorded in the signed payload; the requester did not self-approve when the signed policy
    forbids it; and the proof has not expired.

    THE SIGNED QUORUM IS THE SIGNERS' OWN STATEMENT. One approver (possibly the requester) can sign a
    1-of-1 payload alone. Pass ``expected["requirement"]`` — your own rule, e.g.
    ``{"requiredApprovals": 3, "requesterCannotApprove": True}`` — and a weaker signed requirement is
    refused (DIV §5 step 3d). Without it, "quorum met" means only "the quorum the signers stated".
    Under a delegation pass the ORDINARY rule; the delegated quorum must already be at least as strict.

    ENROLLED APPROVER DEVICES (DIV §4.3.2). When the signed requirement sets
    ``requireEnrolledDevice``, pass ``expected["enrolledDeviceKeys"]`` — the enrolled device keys YOU
    trust (base64 SPKI or COSE), from your own enrollment records, e.g. a console trust-anchor
    export's (:func:`trust_anchor_enrolled_device_keys`). A witness then counts only if it is ES256
    and verified under one of them, and verification is refused without the list. Each key must
    ALSO be a trusted approver key in ``approvers``: the list narrows, it never adds trust. Add
    ``"requireEnrolledDevice": True`` to ``expected["requirement"]`` to refuse a receipt whose signed
    policy dropped the requirement.

    Expiry (DIV §5.8/§6.2) is enforced fail-closed by default; pass allow_expired=True ONLY for
    post-hoc audit re-verification. WEBAUTHN receipts additionally require expected_origin and
    expected_rp_id — without them an assertion harvested at any relying party would verify.

    OFFLINE APPROVALS (DIV §5a.3) are refused unless ``allow_offline=True``, exactly like
    AUTO_APPROVED ones. Pass it at the SPECIFIC call permitted to run under one, never globally: a
    process-wide default would make every gated action accept an out-of-band approval. It weakens
    nothing else — the quorum, four-eyes and target binding are still enforced, the window is capped at
    MAX_OFFLINE_WINDOW_MINUTES, and a proof whose signed policy demands a hardware key is REFUSED
    because that cannot be satisfied offline.

    ``delegation`` is a delegation ALREADY verified by :func:`verify_delegation`, substituting the
    eligible approver set and quorum for this one verification (DIV §5a.6). It narrows, never widens.
    """
    canonical_payload = receipt.get("canonicalPayload") if isinstance(receipt, dict) else None
    receipt = receipt if isinstance(receipt, dict) else {}
    expected = expected if isinstance(expected, dict) else {}
    payload_data = _js_parse_object(canonical_payload)
    tenant_id, tenant_problem = _verify_tenant_binding(payload_data, expected, expected_tenant_id)
    if tenant_problem:
        return {"ok": False, "reason": tenant_problem}
    payload_type = payload_data.get("type")
    # A DELEGATION authorizes nothing (DIV §5a.5). Refused here unconditionally — there is deliberately
    # NO option that would let one through, because a delegation that could authorize its own action
    # would be exactly the pre-signed bearer capability the design exists to avoid.
    if payload_type == DIV_DELEGATION_TYPE:
        return {
            "ok": False,
            "reason": "this is a delegation, which authorizes no action on its own — verify it with "
                      "verify_delegation and pass the result as delegation=, together with an offline "
                      "approval signed by the delegated operators",
        }
    # An agent authority and a platform hash-only intent are refused with their own reasons, so the
    # holder is pointed at the right verifier.
    if payload_type == DIV_AGENT_AUTHORITY_TYPE:
        return {
            "ok": False,
            "reason": "this is an agent authority, which authorizes no action on its own — verify it with "
                      "verify_agent_authority; execution still requires an approval receipt",
        }
    if payload_type == DIV_PLATFORM_INTENT_TYPE:
        return {
            "ok": False,
            "reason": "this is a platform hash-only intent (DIV §5c) — verify it with verify_platform_receipt",
        }
    # A DEWP execution-evidence statement (DEWP §4.7) is a source's observation AFTER execution, not
    # an approval.
    if payload_type == _DEWP_EXECUTION_EVIDENCE_TYPE:
        return {
            "ok": False,
            "reason": "this is a DEWP execution-evidence statement, which approves nothing — evaluate it "
                      "with ledger.evaluate_execution_evidence over an evidence bundle",
        }
    offline = payload_type == DIV_OFFLINE_INTENT_TYPE
    if not offline and payload_type != DIV_INTENT_TYPE:
        return {"ok": False, "reason": "payload is not a div-intent-verification"}
    if offline and not allow_offline:
        return {
            "ok": False,
            "reason": "this is an offline approval; pass allow_offline=True at the specific call site "
                      "permitted to run under one",
        }
    # A delegation only ever substitutes the approver set for an OFFLINE proof.
    if delegation is not None and not offline:
        return {"ok": False, "reason": "a delegation can only substitute the approver set for an offline approval"}

    # Bind the receipt to the challenge the caller is redeeming, before anything else. Naming that
    # challenge is the caller's job (DIV §5 steps 10-11): an omitted or empty nonce is refused rather
    # than compared, or a payload signed over an empty nonce would satisfy a caller that issued none.
    if not isinstance(expected.get("nonce"), str) or not expected["nonce"]:
        return {"ok": False, "reason": EXPECTED_NONCE_REQUIRED_REASON}
    nonce = payload_data.get("nonce", "")
    if nonce != expected["nonce"]:
        return {"ok": False, "reason": "receipt is for a different challenge"}

    # Rebuild the expected payload (DIV Local Payload Reconstruction). target/actionType/params come
    # from what YOU are about to execute; display/requester/nonce/expiresAt are taken from the receipt
    # and MUST byte-match the signed bytes below, so trusting them for the rebuild is not circular.
    requester = receipt.get("requester")
    if not _js_truthy(requester):
        return {"ok": False, "reason": "receipt missing requester"}
    requester_fields = requester if isinstance(requester, dict) else {}
    if delegation is not None and requester_fields.get("did") != delegation.get("requesterDid"):
        return {
            "ok": False,
            "reason": "offline approval was requested by a different principal than the delegation",
        }
    agent_intent = "agent" in payload_data
    agent_context = expected.get("agentContext")
    if agent_intent and not _js_truthy(agent_context):
        return {"ok": False, "reason": "agent receipt requires independently asserted PEP context"}
    if not agent_intent and _js_truthy(agent_context):
        return {"ok": False, "reason": "agent context was expected but is absent from the signed payload"}
    expires_at = payload_data.get("exp" if agent_intent else "expiresAt")
    if not isinstance(expires_at, str) or not expires_at:
        return {"ok": False, "reason": "receipt missing expiration"}
    if agent_intent:
        context_problem = _validate_agent_context(agent_context, expires_at)
        if context_problem:
            return {"ok": False, "reason": "invalid independently asserted agent context: " + context_problem}
        if _rfc3339_ms(agent_context.get("nbf")) > _now_ms(as_of) + clock_skew_seconds * 1000:
            return {"ok": False, "reason": "agent approval is not valid yet"}
        if agent_context["action"]["reversibility"] == "irreversible" and receipt.get("sigAlg") == "AUTO_APPROVED":
            return {"ok": False, "reason": "irreversible agent action requires a human signature"}
        delegated_by = agent_context["agent"].get("delegatedBy")
        if delegated_by:
            requester_did = expected.get("requesterDid")
            if not _js_truthy(requester_did) or agent_authority_chain is None:
                return {"ok": False, "reason": "delegated agent receipt requires a trusted root-to-leaf authority chain"}
            authority = verify_agent_delegation_chain(
                agent_authority_chain,
                {
                    "tenantId": tenant_id,
                    "target": expected.get("target"),
                    "actionType": expected.get("actionType"),
                    "agentDid": requester_did,
                    "delegatedBy": delegated_by,
                },
                expected_origin=expected_origin,
                expected_rp_id=expected_rp_id,
                require_user_verification=require_user_verification,
                allow_cross_origin=allow_cross_origin,
                allow_expired=allow_expired,
                as_of=as_of,
                clock_skew_seconds=clock_skew_seconds,
            )
            if not authority.get("ok"):
                return {"ok": False, "reason": authority.get("reason")}
    # FAIL CLOSED on a missing target: defaulting to the receipt's OWN target would have the receipt
    # vouch for its own scope (DIV Invariant 5, Target Isolation).
    if not isinstance(expected.get("target"), str) or not expected["target"]:
        return {
            "ok": False,
            "reason": "expected['target'] is required — it must be YOUR target identifier, asserted "
                      "independently of the receipt (DIV Target Isolation)",
        }
    approvers = expected.get("approvers")
    if not _js_truthy(approvers):
        return {
            "ok": False,
            "reason": "expected['approvers'] is required — the Approver key MUST come from your own "
                      "trust policy, never from the receipt (DIV Invariant 3)",
        }
    # The requirement is part of the SIGNED bytes, so a third party cannot alter it. It does NOT bind
    # the signers themselves — they authored it — which is why step 3d compares it against
    # expected["requirement"].
    requirement = payload_data.get("requirement")
    if not isinstance(requirement, dict) or not _is_json_number(requirement.get("requiredApprovals")):
        return {"ok": False, "reason": "receipt payload is missing the signed approval requirement"}
    problem = _signed_requirement_problem(requirement, requester_fields, expected, not offline)
    if problem:
        return {"ok": False, "reason": problem}
    # DIV §5-step-3c. Before Local Payload Reconstruction, so an unsupported payload shape does not
    # surface as a params mismatch.
    evidence_problem = _evidence_problem(payload_data)
    if evidence_problem:
        return {"ok": False, "reason": evidence_problem}
    now_ms = _now_ms(as_of)
    skew_ms = clock_skew_seconds * 1000
    # Offline proofs carry challengedAt so the validity WINDOW can be bounded here, not merely at mint.
    challenged_at = ""
    if offline:
        challenged_at = payload_data.get("challengedAt")
        if not isinstance(challenged_at, str) or not challenged_at:
            return {"ok": False, "reason": "offline proof is missing challengedAt"}
        challenged_ms = _rfc3339_ms(challenged_at)
        if challenged_ms is None:
            return {"ok": False, "reason": "challengedAt is not a valid RFC3339 timestamp"}
        # An unparseable expiresAt is refused HERE rather than skipping the window cap: the expiry
        # check further down is disabled by allow_expired.
        expiry_ms = _rfc3339_ms(expires_at)
        if expiry_ms is None:
            return {"ok": False, "reason": "expiresAt is not a valid RFC3339 timestamp"}
        window_minutes = (expiry_ms - challenged_ms) / 60_000
        if window_minutes > MAX_OFFLINE_WINDOW_MINUTES:
            return {
                "ok": False,
                "reason": f"offline window is {_to_fixed1(window_minutes)} minutes, over the "
                          f"{MAX_OFFLINE_WINDOW_MINUTES}-minute maximum",
            }
        if window_minutes < 0:
            return {"ok": False, "reason": "offline proof expires before it was challenged"}
        # The cap bounds the window's WIDTH; this bounds its POSITION (DIV §5a.3 rule 3). NOT gated on
        # allow_expired, which re-examines a proof that WAS valid and has lapsed.
        if challenged_ms > now_ms + skew_ms:
            return {"ok": False, "reason": "offline proof is challenged in the future (DIV §5a.3)"}
        # A hardware-key (or authenticator-model) policy cannot be satisfied offline (DIV §5a.3 step 4).
        if requires_hardware_credential(requirement):
            return {
                "ok": False,
                "reason": "the signed policy requires a hardware-backed WebAuthn credential, which "
                          "cannot be produced offline — this action cannot be approved out of band "
                          "(DIV §5a.3)",
            }

    # A delegation substitutes WHO may approve and HOW MANY, and nothing else (DIV §5a.6).
    delegated_to = None
    delegated_quorum = None
    if delegation is not None:
        if delegation.get("tenantId") != tenant_id:
            return {"ok": False, "reason": "delegation and approval belong to different tenants"}
        delegation_expiry_ms = _rfc3339_ms(delegation.get("expiresAt"))
        if delegation_expiry_ms is None:
            return {"ok": False, "reason": "delegation expiresAt is not a valid RFC3339 timestamp"}
        if not allow_expired and now_ms > delegation_expiry_ms + skew_ms:
            return {
                "ok": False,
                "reason": "delegation has expired (pass allow_expired=True for audit re-verification)",
            }
        if delegation.get("target") != expected.get("target"):
            return {"ok": False, "reason": "the delegation was issued for a different target"}
        if delegation.get("actionType") != expected.get("actionType"):
            return {"ok": False, "reason": "the delegation was issued for a different actionType"}
        try:
            delegation_params = stable_stringify(delegation.get("params"))
            executing_params = stable_stringify(expected.get("params"))
        except (NonCanonicalValue, RecursionError) as exc:
            return {"ok": False, "reason": f"params are not canonicalizable: {exc}"}
        if delegation_params != executing_params:
            return {"ok": False, "reason": "the delegation was issued for different params"}
        # The offline payload's signed quorum must equal the delegated one, so the operators signed the
        # policy their signatures are being counted toward rather than a different one.
        if requirement.get("requiredApprovals") != delegation.get("delegatedQuorum"):
            return {
                "ok": False,
                "reason": f"offline proof declares {_js_number_text(requirement.get('requiredApprovals'))} "
                          f"required approval(s) but the delegation delegates a quorum of "
                          f"{_js_number_text(delegation.get('delegatedQuorum'))}",
            }
        delegated_to = list(delegation.get("delegatedTo") or [])
        delegated_quorum = delegation.get("delegatedQuorum")

    binding_problem = _binding_fields_problem(expected)
    if binding_problem:
        return {"ok": False, "reason": binding_problem}
    rebuilt_requirement = _requirement_for_rebuild(requirement, requirement["signerClass"])
    try:
        if offline:
            recomputed = canonical_offline_intent_payload(
                target=expected["target"],
                action_type=expected["actionType"],
                display=receipt.get("actionDescription"),
                params=expected["params"],
                requester=requester,
                requirement=rebuilt_requirement,
                nonce=nonce,
                challenged_at=challenged_at,
                expires_at=expires_at,
                **_tenant_builder_kwargs(tenant_id),
            )
        else:
            recomputed = canonical_intent_payload(
                target=expected["target"],
                action_type=expected["actionType"],
                display=receipt.get("actionDescription"),
                params=expected["params"],
                requester=requester,
                requirement=rebuilt_requirement,
                nonce=nonce,
                expires_at=expires_at,
                agent_context=agent_context if agent_intent else None,
                **_tenant_builder_kwargs(tenant_id),
            )
    except (NonCanonicalValue, RecursionError, TypeError, ValueError, AttributeError) as exc:
        # Almost always expected['params'] holding a non-JSON value — say so, rather than reporting it
        # as a params mismatch and sending the caller hunting for a tampering that isn't there.
        return {"ok": False, "reason": f"expected['params'] is not canonicalizable: {exc}"}
    if recomputed != canonical_payload:
        return {"ok": False, "reason": "target/params/actionType do not match what was approved"}

    # Expiration (DIV §5.8/§6.2). Fail-closed by default; opt out only for audit re-verification.
    if not allow_expired:
        expiry_ms = _rfc3339_ms(expires_at)
        if expiry_ms is None:
            return {"ok": False, "reason": "expiresAt is not a valid RFC3339 timestamp"}
        if now_ms > expiry_ms + skew_ms:
            return {"ok": False, "reason": "proof has expired (pass allow_expired=True for audit re-verification)"}

    # Optional: assert WHICH workload the approval was granted to.
    if "requesterDid" in expected and expected["requesterDid"] is not None:
        if requester_fields.get("did") != expected["requesterDid"]:
            return {"ok": False, "reason": "approval was requested by a different principal"}

    sig_alg = receipt.get("sigAlg")
    if sig_alg == "AUTO_APPROVED" and offline:
        # An offline approval with no human signature is a contradiction: allow_auto_approved must not
        # rescue it.
        return {
            "ok": False,
            "autoApproved": True,
            "reason": "an offline approval cannot be auto-approved — there is no human signature to verify",
        }
    if sig_alg == "AUTO_APPROVED":
        if allow_auto_approved:
            return {"ok": True, "autoApproved": True}
        return {
            "ok": False,
            "autoApproved": True,
            "reason": "auto-approved by policy — no human signature to verify (pass allow_auto_approved=True to accept)",
        }
    bound = _witness_bound_problem(receipt, "receipt")
    if bound:
        return {"ok": False, "reason": bound}
    key_only = _key_only_problem(requirement, approvers)
    if key_only:
        return {"ok": False, "reason": key_only}
    # DIV §5 step 3e, list half: decided before counting, like the anchor-shape check above, so a
    # caller missing its enrollment records is told so instead of reading a quorum shortfall.
    enrolled_devices = None
    if requirement.get("requireEnrolledDevice") is True:
        fingerprints = _enrolled_device_fingerprints(expected)
        if isinstance(fingerprints, str):
            return {"ok": False, "reason": fingerprints}
        enrolled_devices = fingerprints
    signers, failures, refusal = _count_witnesses(
        receipt, approvers, requirement, requester_fields,
        (expected_origin, expected_rp_id, require_user_verification, allow_cross_origin),
        "four-eyes: requester {did} cannot approve their own action", delegated_to, enrolled_devices,
    )
    if refusal:
        return {"ok": False, "reason": refusal}
    # Under a delegation the quorum is the DELEGATED one, already checked to equal the signed quorum.
    required = delegated_quorum if delegated_quorum is not None else requirement["requiredApprovals"]
    if len(signers) < required:
        return {
            "ok": False,
            "reason": f"quorum not met: {len(signers)} of {_js_number_text(required)} required approver "
                      f"signatures verified{_failure_detail(failures)}",
        }
    return {"ok": True, "signers": sorted(signers)}


@_never_raises
def verify_delegation(
    receipt: Dict[str, Any],
    expected: Dict[str, Any],
    allow_expired: bool = False,
    as_of: "datetime | None" = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    expected_origin: str = None,
    expected_rp_id: str = None,
    require_user_verification: bool = True,
    allow_cross_origin: bool = False,
    expected_tenant_id: str = None,
) -> Dict[str, Any]:
    """Verify a DELEGATION (docs/DIV.md §5a.6 step 1).

    A delegation is a statement, signed in advance by the ordinary quorum, naming local operators who
    may approve one pre-declared action while the gateway is unreachable.

    Deliberately a SEPARATE function from :func:`verify_approval_receipt`, which refuses this payload
    type outright. A delegation authorizes nothing, and the only way to keep that true structurally is
    to make it impossible to hand one to the approval verifier and get ``ok: True`` back. What you get
    here is a dict to pass as ``delegation=`` to a later approval check — an input, never a substitute.

    ``expected['approvers']`` MUST be the ORDINARY approver set, not the delegated operators: the point
    of the check is that the people entitled to approve this action are the ones who signed away that
    entitlement.
    """
    canonical_payload = receipt.get("canonicalPayload") if isinstance(receipt, dict) else None
    receipt = receipt if isinstance(receipt, dict) else {}
    expected = expected if isinstance(expected, dict) else {}
    payload_data = _js_parse_object(canonical_payload)
    tenant_id, tenant_problem = _verify_tenant_binding(payload_data, expected, expected_tenant_id)
    if tenant_problem:
        return {"ok": False, "reason": tenant_problem}
    if payload_data.get("type") != DIV_DELEGATION_TYPE:
        return {"ok": False, "reason": "payload is not a div-delegation"}

    # DIV §4.4.6: a Delegation REQUIRES an identity-associating anchor and MUST be refused under a
    # key-set anchor — at seal verification too. Checked before any payload field, as in the
    # reference: a caller misconfiguring its anchor must hear about that, not about the artifact.
    approvers = expected.get("approvers")
    if isinstance(approvers, dict) and "publicKeys" in approvers and _js_truthy(approvers["publicKeys"]):
        return {
            "ok": False,
            "reason": "a delegation requires a DID-mode trust anchor ({'dids': [...], 'resolveKey': ...}); "
                      "a key-set anchor cannot associate identities (DIV §4.4.6)",
        }

    delegated_to = payload_data.get("delegatedTo")
    if not isinstance(delegated_to, list) or not all(isinstance(d, str) and d for d in delegated_to):
        return {"ok": False, "reason": "delegation is missing a valid delegatedTo set"}
    delegated_quorum = payload_data.get("delegatedQuorum")
    if (
        not _is_json_number(delegated_quorum)
        or (isinstance(delegated_quorum, float) and not (math.isfinite(delegated_quorum) and delegated_quorum.is_integer()))
        or delegated_quorum < 1
    ):
        return {"ok": False, "reason": "delegation is missing a valid delegatedQuorum"}
    # Deduplicate before the size check: a delegatedTo listing one operator three times would otherwise
    # appear to support a 3-of-3 quorum that one person could satisfy alone.
    distinct = list(dict.fromkeys(delegated_to))
    if len(distinct) < delegated_quorum:
        return {
            "ok": False,
            "reason": f"delegation names {len(distinct)} distinct operator(s) but delegates a quorum of "
                      f"{_js_number_text(delegated_quorum)} — it can never be satisfied",
        }

    sealed_at = payload_data.get("sealedAt")
    expires_at = payload_data.get("expiresAt")
    if not isinstance(sealed_at, str) or not sealed_at:
        return {"ok": False, "reason": "delegation is missing sealedAt"}
    if not isinstance(expires_at, str) or not expires_at:
        return {"ok": False, "reason": "delegation is missing expiresAt"}
    sealed_ms = _rfc3339_ms(sealed_at)
    expiry_ms = _rfc3339_ms(expires_at)
    if sealed_ms is None:
        return {"ok": False, "reason": "sealedAt is not a valid RFC3339 timestamp"}
    if expiry_ms is None:
        return {"ok": False, "reason": "expiresAt is not a valid RFC3339 timestamp"}
    window_hours = (expiry_ms - sealed_ms) / 3_600_000
    if window_hours < 0:
        return {"ok": False, "reason": "delegation expires before it was sealed"}
    if window_hours > MAX_DELEGATION_WINDOW_HOURS:
        return {
            "ok": False,
            "reason": f"delegation window is {_to_fixed1(window_hours)} hours, over the "
                      f"{MAX_DELEGATION_WINDOW_HOURS}-hour maximum",
        }
    # Position, not just width (DIV §5a.6 step 1). Unconditional: allow_expired does not reach it.
    now_ms = _now_ms(as_of)
    skew_ms = clock_skew_seconds * 1000
    if sealed_ms > now_ms + skew_ms:
        return {"ok": False, "reason": "delegation is sealed in the future (DIV §5a.6)"}

    nonce = payload_data.get("nonce", "")
    requester = receipt.get("requester")
    if not _js_truthy(requester):
        return {"ok": False, "reason": "delegation missing requester"}
    requester_fields = requester if isinstance(requester, dict) else {}
    if "requesterDid" in expected and expected["requesterDid"] is not None \
            and requester_fields.get("did") != expected["requesterDid"]:
        return {"ok": False, "reason": "approval was requested by a different principal"}
    requirement = payload_data.get("requirement")
    if not isinstance(requirement, dict) or not _is_json_number(requirement.get("requiredApprovals")):
        return {"ok": False, "reason": "delegation payload is missing the signed approval requirement"}
    problem = _signed_requirement_problem(requirement, requester_fields, expected, False)
    if problem:
        return {"ok": False, "reason": problem}
    if not isinstance(expected.get("target"), str) or not expected["target"]:
        return {
            "ok": False,
            "reason": "expected['target'] is required — it must be YOUR target identifier, asserted "
                      "independently of the delegation (DIV Target Isolation)",
        }
    if not _js_truthy(approvers):
        return {
            "ok": False,
            "reason": "expected['approvers'] is required — the delegating approvers MUST come from your "
                      "own trust policy, never from the delegation (DIV Invariant 3)",
        }

    binding_problem = _binding_fields_problem(expected)
    if binding_problem:
        return {"ok": False, "reason": binding_problem}
    try:
        recomputed = canonical_delegation_payload(
            target=expected["target"],
            action_type=expected["actionType"],
            display=receipt.get("actionDescription"),
            params=expected["params"],
            requester=requester,
            requirement=_requirement_for_rebuild(requirement, requirement["signerClass"]),
            delegated_to=delegated_to,
            delegated_quorum=delegated_quorum,
            nonce=nonce,
            sealed_at=sealed_at,
            expires_at=expires_at,
            **_tenant_builder_kwargs(tenant_id),
        )
    except (NonCanonicalValue, RecursionError, TypeError, ValueError, AttributeError) as exc:
        return {"ok": False, "reason": f"expected['params'] is not canonicalizable: {exc}"}
    if recomputed != canonical_payload:
        return {"ok": False, "reason": "target/params/actionType do not match what was delegated"}

    if not allow_expired and now_ms > expiry_ms + skew_ms:
        return {"ok": False, "reason": "delegation has expired (pass allow_expired=True for audit re-verification)"}

    if receipt.get("sigAlg") == "AUTO_APPROVED":
        return {
            "ok": False,
            "reason": "a delegation cannot be auto-approved — delegating approval authority requires human signatures",
        }
    bound = _witness_bound_problem(receipt, "delegation")
    if bound:
        return {"ok": False, "reason": bound}
    key_only = _key_only_problem(requirement, approvers)
    if key_only:
        return {"ok": False, "reason": key_only}
    signers, failures, refusal = _count_witnesses(
        receipt, approvers, requirement, requester_fields,
        (expected_origin, expected_rp_id, require_user_verification, allow_cross_origin),
        "four-eyes: requester {did} cannot delegate to themselves",
    )
    if refusal:
        return {"ok": False, "reason": refusal}
    required = requirement["requiredApprovals"]
    if len(signers) < required:
        return {
            "ok": False,
            "reason": f"delegation quorum not met: {len(signers)} of {_js_number_text(required)} required "
                      f"approver signatures verified{_failure_detail(failures)}",
        }

    verified_delegation = {
        # The DEDUPLICATED set: this is what gets enforced against witness DIDs later, and a duplicate
        # entry must not create the illusion of a larger eligible pool.
        "delegatedTo": distinct,
        "delegatedQuorum": delegated_quorum,
        "target": expected["target"],
        "actionType": expected["actionType"],
        "params": expected["params"],
        "nonce": nonce,
        "signers": _sorted_js(signers),
        "expiresAt": expires_at,
        "requesterDid": requester_fields.get("did"),
    }
    if tenant_id is not None:
        verified_delegation["tenantId"] = tenant_id
    return {"ok": True, "delegation": verified_delegation}


def _witnesses_of(receipt: Dict[str, Any]) -> list:
    """Normalize a receipt to a witness list: ``signatures`` if present, else the single-sig fields."""
    sigs = receipt.get("signatures")
    if isinstance(sigs, list) and sigs:
        return sigs
    if receipt.get("signerPublicKey") and receipt.get("signature"):
        return [{
            "signerDid": receipt.get("signerDid") or "",
            "signerPublicKey": receipt.get("signerPublicKey"),
            "signature": receipt.get("signature"),
            "sigAlg": receipt.get("sigAlg"),
            "authenticatorData": receipt.get("authenticatorData"),
            "clientDataJSON": receipt.get("clientDataJSON"),
        }]
    return []

def self_certifying_did(public_key_b64: str) -> str:
    """Commit to exact decoded enrolled key bytes, matching the gateway and TS verifier."""
    return "did:intyga:key:" + base64url_encode(hashlib.sha256(base64_decode_flexible(public_key_b64)).digest())


def _candidate_keys(approvers: Dict[str, Any], witness: Dict[str, Any], restrict_to=None):
    """
    The keys we will accept this witness under, drawn ENTIRELY from the caller's trust anchor (the
    reference's ``candidateKeys``, same order and reasons).

    Keys come from the caller's allowlist/resolver, or are authenticated by hashing the witness's
    carried key against a caller-pinned self-certifying DID. Returns ``(candidates, None)`` or
    ``(None, reason)``; each candidate is ``(key, identity)`` so quorum counts distinct APPROVERS. In
    publicKeys mode the identity is the key itself, because the receipt's ``signerDid`` is an
    unverified string there and counting it would let one approver claim to be three.

    ``resolveKey`` may return a LIST of keys for one DID; every key returned for a DID counts as that
    ONE approver. ``restrict_to`` narrows eligibility to the identities a delegation names (DIV §5a.6
    step 3), applied ON TOP of the trust anchor rather than instead of it.
    """
    shape = "trust anchor must be {'publicKeys': [...]} or {'dids': [...], 'resolveKey': ...}"
    if not isinstance(approvers, dict):
        return None, shape
    if "publicKeys" in approvers and approvers["publicKeys"] is not None:
        public_keys = approvers["publicKeys"]
        if not isinstance(public_keys, list) or any(not isinstance(k, str) for k in public_keys):
            return None, "trust anchor publicKeys must be an array of base64 key strings"
        # A delegation names identities, and in publicKeys mode signerDid is an unverified string —
        # enforcing delegatedTo against it would be security theatre. Refuse rather than pretend.
        if restrict_to is not None:
            return None, (
                "a delegation names approver identities, so it requires a DID-mode trust anchor "
                "({'dids': [...], 'resolveKey': ...}); in publicKeys mode signerDid is unverified and "
                "delegatedTo cannot be enforced"
            )
        if not public_keys:
            return None, "trusted approver allowlist is empty"
        return [(k, k) for k in public_keys], None
    dids = approvers.get("dids")
    if not isinstance(dids, list):
        return None, shape
    resolve = approvers.get("resolveKey") or approvers.get("resolve_key")
    signer_did = witness.get("signerDid")
    if not signer_did or signer_did not in dids:
        return None, f"signer {signer_did or '(unknown)'} is not an authorized approver"
    if restrict_to is not None and signer_did not in restrict_to:
        return None, f"signer {signer_did} is not named in the delegation"
    # PRECEDENCE: the anchor's own key mapping always wins, self-certifying DID or not.
    resolved = resolve(signer_did) if callable(resolve) else None
    keys = list(resolved) if isinstance(resolved, (list, tuple)) else ([resolved] if resolved else [])
    candidates = [(k, signer_did) for k in keys if k]
    if candidates:
        return candidates, None
    # A caller-pinned key-derived DID independently authenticates the carried key.
    if isinstance(signer_did, str) and signer_did.startswith("did:intyga:key:"):
        carried = witness.get("signerPublicKey")
        if not carried:
            return None, f"witness carries no public key to validate against self-certifying {signer_did}"
        if self_certifying_did(carried) != signer_did:
            return None, (
                "witness public key does not hash to the pinned self-certifying DID (did:intyga:key), "
                "and the trust anchor names no keys for it"
            )
        return [(carried, signer_did)], None
    if not callable(resolve):
        return None, (
            f"{signer_did} is not self-certifying (did:intyga:key:…) and the trust anchor provides no resolveKey"
        )
    return None, f"no trusted key could be resolved for {signer_did}"


def _key_fingerprint(key: str) -> bytes:
    """Normalize SPKI and COSE encodings of one P-256 public point — and, ADR 032, a dual key to its
    P-256 component, so for distinct-key counting (quorum, §4.4.6 aliasing) a dual key, its P-256
    component and two dual keys sharing one compare equal. Never a trust decision."""
    dual_point = dual_key_p256_point(key)
    if dual_point is not None:
        return b"p256:" + dual_point[0] + dual_point[1]
    try:
        decoded = base64_decode_flexible(key)
        fingerprint = decoded
        if decoded[:1] == b"\x30":
            public_key = serialization.load_der_public_key(decoded)
            if isinstance(public_key, ec.EllipticCurvePublicKey) and isinstance(public_key.curve, ec.SECP256R1):
                numbers = public_key.public_numbers()
                fingerprint = b"p256:" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
        else:
            x_bytes, y_bytes = parse_cose_public_key(decoded)
            fingerprint = b"p256:" + x_bytes + y_bytes
        return fingerprint
    except Exception:
        try:
            return base64_decode_flexible(key)
        except Exception:
            return key.encode("utf-8", "surrogatepass")


def signing_key_alias_identity(key: str) -> bytes:
    """The distinct-key identity of a key string (DIV §4.4.6, ADR 032): the P-256 point for an SPKI, a
    COSE_Key or a dual key's P-256 component, so encodings of one key — and a dual key and its P-256
    component, or two dual keys sharing one — compare equal; otherwise the decoded bytes. For duplicate
    and aliasing checks only, never a trust decision. The reference's ``signingKeyAliasIdentity``."""
    return _key_fingerprint(key)


KEY_ONLY_FOUR_EYES_REASON = (
    "requesterCannotApprove requires a DID-mode trust anchor; key-only mode cannot authenticate "
    "requester identity"
)


def _excluded_identity_dids(requirement: Dict[str, Any], requester: Dict[str, Any]) -> List[str]:
    """The identities a signed requirement excludes, in the reference's order: the signed
    ``excludedSignerDids`` as signed, then (under ``requesterCannotApprove``) the requester and its
    credential issuer. Duplicates keep their first position (a JavaScript ``Set``)."""
    dids = list(requirement.get("excludedSignerDids") or [])
    if requirement.get("requesterCannotApprove"):
        dids.append(requester.get("did"))
        if requester.get("credentialIssuerDid"):
            dids.append(requester.get("credentialIssuerDid"))
    return list(dict.fromkeys(dids))


def _seed_excluded_signing_keys(counted: Dict[bytes, str], approvers: Dict[str, Any], excluded_dids) -> Optional[str]:
    """Count each excluded identity's resolved keys as already used by it (DIV §4.4.6), so an eligible
    alias signing under one of them is refused by the one-key-one-person check with the shared-key
    reason. Eligibility stays ``dids``; resolution covers excluded identities too.

    A resolver that RAISES for an excluded identity refuses the verification — a lookup outage must
    not drop that identity's keys. One that returns None or no keys contributes none. When two
    excluded identities share a key, the later one labels it, as in the reference.
    """
    resolve = approvers.get("resolveKey") or approvers.get("resolve_key")
    if "dids" not in approvers or not callable(resolve):
        return None
    for did in excluded_dids:
        try:
            resolved = resolve(did)
        except Exception:  # noqa: BLE001 - surfaced as a refusal, never propagated
            return (
                f"could not resolve keys for excluded identity {did}; refusing rather than ignoring its "
                "keys (DIV §4.4.6)"
            )
        keys = [resolved] if isinstance(resolved, str) else list(resolved) if isinstance(resolved, (list, tuple)) else []
        for key in keys:
            if isinstance(key, str):
                counted[_key_fingerprint(key)] = f"excluded identity {did}"
    return None


def _shared_key_problem(counted: Dict[bytes, str], key: str, identity: str) -> Optional[str]:
    """One key, one person (DIV §4.4.6).

    An identity-associating anchor that maps the SAME key to two DIDs would otherwise let that key's
    holder count as two approvers, since quorum counts distinct identities. A key already counted for
    one identity cannot count for another. P-256 keys compare by public point, so COSE and SPKI
    encodings of one credential match. Other encodings compare by decoded bytes.
    """
    fingerprint = _key_fingerprint(key)
    owner = counted.get(fingerprint)
    if owner is not None and owner != identity:
        return (
            f"signer {identity} verified under a key already counted for {owner}; "
            "two approver identities sharing one key count once (DIV §4.4.6)"
        )
    counted[fingerprint] = identity
    return None


def _verify_witness(
    witness: Dict[str, Any],
    trusted_key: str,
    canonical_payload: str,
    expected_origin,
    expected_rp_id,
    require_user_verification: bool,
    allow_cross_origin: bool,
):
    """Verify one witness signature using an already-TRUSTED key. Returns ``(ok, reason)``; the
    reference's ``verifyWitness`` + ``verifyWebAuthnAssertion``, same checks in the same order."""
    sig_alg = witness.get("sigAlg")
    # DIV §4.4.2: unknown/absent labels fall back to ES256, except AUTO_APPROVED.
    if sig_alg == "AUTO_APPROVED" or (sig_alg is not None and not isinstance(sig_alg, str)):
        return False, "unsupported witness signature algorithm"
    signature = witness.get("signature")
    # ADR 032: the dual label is recognised, so it is verified as dual or refused — never retried as
    # ES256 (the match is case-sensitive: any other spelling is an unknown label and falls back). A
    # trusted P-256-only key fails the dual layout check, and a trusted dual key never verifies a plain
    # ES256 witness (verify_ecdsa_p256 takes an exact SPKI only).
    if sig_alg == DUAL_SIG_ALG:
        if not ml_dsa_supported():
            return False, ML_DSA_UNSUPPORTED_REASON
        if not verify_dual_signature(trusted_key, canonical_payload, signature):
            return False, "ES256+ML-DSA-65 dual signature does not verify against the trusted signer key"
        return True, None
    if sig_alg != "WEBAUTHN":
        if not isinstance(signature, str) or not verify_ecdsa_p256(trusted_key, canonical_payload, signature):
            return False, "signature does not verify against the trusted signer key"
        return True, None

    authenticator_data = witness.get("authenticatorData")
    client_data_json = witness.get("clientDataJSON")
    if not authenticator_data or not client_data_json:
        return False, "WebAuthn witness missing authenticatorData or clientDataJSON"
    # FAIL CLOSED: without an expected origin and RP ID there is nothing to pin the assertion to.
    if not expected_origin or not expected_rp_id:
        return False, (
            "WebAuthn receipts require expected_origin and expected_rp_id — without them "
            "an assertion from any relying party would verify"
        )
    return _verify_webauthn_assertion(
        authenticator_data, client_data_json, signature,
        # The COSE key is parsed from the TRUSTED key, not the receipt's copy.
        lambda: _cose_public_key(base64_decode_flexible(trusted_key)),
        canonical_payload, [expected_origin], expected_rp_id,
        require_user_verification, allow_cross_origin,
    )


def _cose_public_key(cose: bytes) -> ec.EllipticCurvePublicKey:
    """A P-256 COSE_Key as a public key object. Raises on anything else (see parse_cose_public_key)."""
    x_bytes, y_bytes = parse_cose_public_key(cose)
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(x_bytes, "big"), int.from_bytes(y_bytes, "big"), ec.SECP256R1()
    ).public_key()


def _webauthn_public_key(der: bytes) -> ec.EllipticCurvePublicKey:
    """A caller-supplied P-256 credential key: DER SPKI (a SEQUENCE, 0x30) or a COSE_Key (a CBOR map)."""
    if der[:1] != b"\x30":
        return _cose_public_key(der)
    key = serialization.load_der_public_key(exact_spki_der(der))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("public key is not a P-256 key")
    return key


def _verify_webauthn_assertion(
    authenticator_data: str,
    client_data_json: str,
    signature: Any,
    key_of,
    signed_payload: str,
    expected_origins: List[str],
    expected_rp_id: str,
    require_user_verification: bool,
    allow_cross_origin: bool,
):
    """The DIV §4.4.5 checks on one assertion — ceremony type, origin, cross-origin flag, challenge
    binding, RP ID hash, UP/UV flags and the DER signature over authenticatorData ‖
    SHA-256(clientDataJSON). Shared by every receipt verifier (through ``_verify_witness``) and by
    :func:`verify_webauthn_witness`, so there is one implementation. ``key_of`` is resolved only after
    the cheaper checks, as in the reference. Returns ``(ok, reason)``; never raises."""
    try:
        client_data_buf = base64_decode_flexible(client_data_json)
        client_data = json.loads(client_data_buf.decode("utf-8", "replace"))
        if not isinstance(client_data, dict):
            client_data = {}

        # An assertion, not a registration.
        if client_data.get("type") != "webauthn.get":
            return False, "clientDataJSON is not a webauthn.get assertion"
        if not isinstance(client_data.get("origin"), str) or client_data["origin"] not in expected_origins:
            return False, "assertion origin does not match expected_origin"
        # crossOrigin is the only signal separating "approved on our page" from "approved inside
        # someone else's page" (W3C WebAuthn L3 §7.2 step 9).
        if client_data.get("crossOrigin") is True and not allow_cross_origin:
            return False, "assertion was produced in a cross-origin frame (crossOrigin=true)"
        # A topOrigin that differs from origin is the same embedding reported another way (DIV §4.4.5
        # rule 5).
        if "topOrigin" in client_data and client_data["topOrigin"] != client_data.get("origin") and not allow_cross_origin:
            return False, "assertion was produced in a frame embedded by another origin (topOrigin differs from origin)"

        expected_challenge = base64url_encode(signed_payload.encode("utf-8"))
        challenge = client_data.get("challenge")
        if not isinstance(challenge, str):
            raise TypeError("Cannot read properties of undefined (reading 'replace')")
        client_challenge_clean = challenge.replace("+", "-").replace("/", "_").replace("=", "")
        if client_challenge_clean != expected_challenge:
            return False, "clientDataJSON challenge does not match canonical payload"

        # authenticatorData carries the RP ID the credential answered for and whether the user was
        # actually present/verified.
        auth_data_buf = base64_decode_flexible(authenticator_data)
        if len(auth_data_buf) < 37:
            return False, "authenticatorData is too short"
        rp_id_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
        if not hmac.compare_digest(auth_data_buf[:32], rp_id_hash):
            return False, "authenticatorData rpIdHash does not match expected_rp_id"
        flags = auth_data_buf[32]
        if not flags & AUTH_DATA_FLAG_UP:
            return False, "authenticatorData user-present flag is not set"
        if require_user_verification and not flags & AUTH_DATA_FLAG_UV:
            return False, "authenticatorData user-verified flag is not set"

        key_object = key_of()
        signature_verify_data = auth_data_buf + hashlib.sha256(client_data_buf).digest()
        try:
            # DER only: the WebAuthn assertion signature is ASN.1, never raw r‖s.
            key_object.verify(
                base64_decode_flexible(signature if isinstance(signature, str) else ""),
                signature_verify_data,
                ec.ECDSA(hashes.SHA256()),
            )
        except InvalidSignature:
            return False, "WebAuthn signature does not verify against the trusted signer key"
        return True, None
    except Exception as e:  # noqa: BLE001 - the reference reports the decoder's message
        return False, f"WebAuthn verification failed: {str(e)}"


_WITNESS_FIELDS = ("signedPayload", "publicKey", "authenticatorData", "clientDataJSON", "signature")


def verify_webauthn_witness(witness: Dict[str, Any], expectation: Dict[str, Any]) -> Dict[str, Any]:
    """Verify ONE WebAuthn assertion on its own — the DIV §4.4.5 checks every receipt verifier here
    applies to each ``WEBAUTHN`` witness, without a receipt around it (one approver of a quorum, a
    console step-up, a row read back out of an audit ledger). Same implementation, not a copy.

    ``witness`` is ``{"signedPayload", "publicKey", "authenticatorData", "clientDataJSON",
    "signature"}`` (strings; ``publicKey`` base64 DER SPKI or COSE_Key from YOUR record of the
    credential, never from what is being verified; ``signature`` the DER assertion signature).
    ``expectation`` is ``{"expected_origin": str | [str, ...], "expected_rp_id": str,
    "require_user_verification": bool = True, "allow_cross_origin": bool = False}``.

    It answers only "did the holder of THIS key sign THIS payload, at THIS relying party, with the
    user present". It knows nothing of quorum, windows, payload type or who the key belongs to: to
    verify an approval use :func:`verify_approval_receipt` (or the delegation, agent-authority and
    platform verifiers). Returns ``{"ok": True}`` or ``{"ok": False, "reason": ...}``; never raises.
    """
    try:
        expectation = expectation if isinstance(expectation, dict) else {}
        origin = expectation.get("expected_origin")
        origins = [origin] if isinstance(origin, str) else origin if isinstance(origin, (list, tuple)) else []
        rp_id = expectation.get("expected_rp_id")
        # Fail closed, as the receipt path does: with nothing pinned, an assertion from any RP would verify.
        if (
            not origins
            or not all(isinstance(o, str) and o for o in origins)
            or not isinstance(rp_id, str)
            or not rp_id
        ):
            return {
                "ok": False,
                "reason": "a WebAuthn witness requires expected_origin and expected_rp_id — without them "
                          "an assertion from any relying party would verify",
            }
        witness = witness if isinstance(witness, dict) else {}
        for field in _WITNESS_FIELDS:
            if not isinstance(witness.get(field), str) or not witness[field]:
                return {"ok": False, "reason": f"WebAuthn witness missing {field}"}
        ok, reason = _verify_webauthn_assertion(
            witness["authenticatorData"], witness["clientDataJSON"], witness["signature"],
            lambda: _webauthn_public_key(base64_decode_flexible(witness["publicKey"])),
            witness["signedPayload"], list(origins), rp_id,
            expectation.get("require_user_verification") is not False,
            expectation.get("allow_cross_origin") is True,
        )
        return {"ok": True} if ok else {"ok": False, "reason": reason}
    except Exception as exc:  # noqa: BLE001 - a verifier never raises on hostile input
        return {"ok": False, "reason": f"WebAuthn verification failed: {exc}"}


def _failure_detail(failures: List[str]) -> str:
    """`` (first reasons; +K more)`` — the reference folds at most MAX_REPORTED_FAILURES reasons."""
    shown = failures[:MAX_REPORTED_FAILURES]
    elided = len(failures) - len(shown)
    return f" ({'; '.join(shown)}{f'; +{elided} more' if elided > 0 else ''})" if shown else ""


@_never_raises
def verify_platform_receipt(receipt: Dict[str, Any], expected: Dict[str, Any], *,
    expected_origin=None, expected_rp_id=None, require_user_verification: bool = True,
    allow_cross_origin: bool = False, allow_expired: bool = False, as_of=None,
    clock_skew_seconds: float = DEFAULT_CLOCK_SKEW_SECONDS,
    expected_tenant_id: str = None,
) -> Dict[str, Any]:
    """Verify a §5c WebAuthn receipt against YOUR digest, RP, nonce and subject trust anchor.

    Does not redeem the nonce. Single use remains the executing application's responsibility.
    No auto-approval override exists for this receipt family.
    """
    canonical_payload = receipt.get("canonicalPayload") if isinstance(receipt, dict) else None
    receipt = receipt if isinstance(receipt, dict) else {}
    expected = expected if isinstance(expected, dict) else {}
    payload = _js_parse_object(canonical_payload)
    tenant_id, tenant_problem = _verify_tenant_binding(payload, expected, expected_tenant_id)
    if tenant_problem:
        return {"ok": False, "reason": tenant_problem}
    payload_type = payload.get("type")
    if payload_type != DIV_PLATFORM_INTENT_TYPE:
        if payload_type in (DIV_INTENT_TYPE, DIV_OFFLINE_INTENT_TYPE):
            return {"ok": False, "reason": "this is an ordinary approval receipt — verify it with verify_approval_receipt"}
        return {"ok": False, "reason": "payload is not a div-platform-intent"}
    if not isinstance(expected.get("nonce"), str) or not expected["nonce"]:
        return {"ok": False, "reason": EXPECTED_NONCE_REQUIRED_REASON}
    if payload.get("nonce", "") != expected["nonce"]:
        return {"ok": False, "reason": "receipt is for a different challenge"}
    approvers = expected.get("approvers")
    if not _js_truthy(approvers):
        return {
            "ok": False,
            "reason": "expected['approvers'] is required — the subject's key MUST come from your own trust "
                      "policy, never from the receipt (DIV Invariant 3)",
        }
    digest = expected.get("payloadHash")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return {
            "ok": False,
            "reason": "expected['payloadHash'] must be the 64-character lowercase hex SHA-256 you recomputed yourself",
        }
    rp_id = expected.get("rpId")
    if not isinstance(rp_id, str) or not rp_id:
        return {
            "ok": False,
            "reason": "expected['rpId'] is required — it must be YOUR registered RP ID, asserted independently "
                      "of the receipt",
        }
    if expected_rp_id is not None and expected_rp_id != rp_id:
        return {"ok": False, "reason": "expected_rp_id conflicts with expected['rpId'] — pass the RP ID once"}
    signed_at, expires_at = payload.get("signedAt"), payload.get("expiresAt")
    if not isinstance(signed_at, str) or not signed_at:
        return {"ok": False, "reason": "receipt missing signedAt"}
    if not isinstance(expires_at, str) or not expires_at:
        return {"ok": False, "reason": "receipt missing expiresAt"}
    subject = payload.get("subject")
    external_id = subject.get("externalId") if isinstance(subject, dict) else None
    if not isinstance(external_id, str) or not external_id:
        return {"ok": False, "reason": "receipt missing subject.externalId"}
    if "subjectExternalId" in expected and expected["subjectExternalId"] != external_id:
        return {"ok": False, "reason": "receipt was signed by a different subject"}
    try:
        recomputed = canonical_platform_intent_payload(
            digest, rp_id, external_id, signed_at, expires_at, expected["nonce"],
            **_tenant_builder_kwargs(tenant_id),
        )
    except (NonCanonicalValue, RecursionError, TypeError, ValueError) as exc:
        return {"ok": False, "reason": f"platform payload is not canonicalizable: {exc}"}
    if recomputed != canonical_payload:
        return {"ok": False, "reason": "payloadHash/rpId do not match what was signed"}
    signed_ms, expiry_ms = _rfc3339_ms(signed_at), _rfc3339_ms(expires_at)
    if signed_ms is None:
        return {"ok": False, "reason": "signedAt is not a valid RFC3339 timestamp"}
    if expiry_ms is None:
        return {"ok": False, "reason": "expiresAt is not a valid RFC3339 timestamp"}
    if expiry_ms < signed_ms:
        return {"ok": False, "reason": "receipt expires before it was signed"}
    now_ms, skew_ms = _now_ms(as_of), clock_skew_seconds * 1000
    if signed_ms > now_ms + skew_ms:
        return {"ok": False, "reason": "receipt is signed in the future (DIV §5c.3)"}
    if not allow_expired and now_ms > expiry_ms + skew_ms:
        return {"ok": False, "reason": "proof has expired (pass allow_expired=True for audit re-verification)"}
    if receipt.get("sigAlg") == "AUTO_APPROVED":
        return {"ok": False, "reason": "a platform receipt cannot be auto-approved — there is no signature to verify"}
    bound = _witness_bound_problem(receipt, "receipt")
    if bound:
        return {"ok": False, "reason": bound}
    # User verification is UNCONDITIONAL on this plane (DIV §5c.3): the ordinary-receipt waiver
    # require_user_verification=False is accepted for signature compatibility but never honoured.
    signers: set = set()
    counted: Dict[bytes, str] = {}
    failures: List[str] = []
    for witness in _witnesses_of(receipt):
        witness = witness if isinstance(witness, dict) else {}
        if witness.get("sigAlg") != "WEBAUTHN":
            failures.append(f"signer {witness.get('signerDid')} used a bare key; platform receipts are WebAuthn-only")
            continue
        candidates, reason = _candidate_keys(approvers, witness)
        if reason is not None:
            failures.append(reason)
            continue
        matched = None
        matched_key = None
        last_reason = "signature does not verify against any trusted subject key"
        for key, identity in candidates:
            ok, why = _verify_witness(witness, key, canonical_payload, expected_origin, rp_id, True, allow_cross_origin)
            if ok:
                matched, matched_key = identity, key
                break
            last_reason = why
        if matched is None:
            failures.append(last_reason)
            continue
        shared = _shared_key_problem(counted, matched_key, matched)
        if shared:
            failures.append(shared)
            continue
        signers.add(matched)
    if not signers:
        return {"ok": False, "reason": f"no valid subject signature{_failure_detail(failures)}"}
    return {"ok": True, "signers": _sorted_js(signers)}


@_never_raises
def verify_agent_authority(receipt: Dict[str, Any], expected: Dict[str, Any], *,
    expected_origin=None, expected_rp_id=None, require_user_verification: bool = True,
    allow_cross_origin: bool = False, allow_expired: bool = False, as_of=None,
    clock_skew_seconds: float = DEFAULT_CLOCK_SKEW_SECONDS,
    expected_tenant_id: str = None,
) -> Dict[str, Any]:
    """Verify §5b governance evidence. This never approves execution or proves non-revocation."""
    canonical_payload = receipt.get("canonicalPayload") if isinstance(receipt, dict) else None
    receipt = receipt if isinstance(receipt, dict) else {}
    expected = expected if isinstance(expected, dict) else {}
    payload = _js_parse_object(canonical_payload)
    tenant_id, tenant_problem = _verify_tenant_binding(payload, expected, expected_tenant_id)
    if tenant_problem:
        return {"ok": False, "reason": tenant_problem}
    if payload.get("type") != DIV_AGENT_AUTHORITY_TYPE:
        return {"ok": False, "reason": "payload is not a div-agent-authority"}
    patterns = payload.get("actionPatterns")
    parent = payload.get("parentReceiptHash", _ABSENT_FIELD)
    if parent is not None and (not isinstance(parent, str) or not _AGENT_DIGEST.fullmatch(parent)):
        return {"ok": False, "reason": "authority is missing a valid parent receipt commitment"}
    if not isinstance(patterns, list) or not patterns or not all(isinstance(p, str) and p for p in patterns):
        return {"ok": False, "reason": "authority is missing a valid actionPatterns set"}
    sealed_at, expires_at = payload.get("sealedAt"), payload.get("expiresAt")
    if not isinstance(sealed_at, str) or not sealed_at:
        return {"ok": False, "reason": "authority is missing sealedAt"}
    if not isinstance(expires_at, str) or not expires_at:
        return {"ok": False, "reason": "authority is missing expiresAt"}
    sealed_ms, expiry_ms = _rfc3339_ms(sealed_at), _rfc3339_ms(expires_at)
    if sealed_ms is None:
        return {"ok": False, "reason": "sealedAt is not a valid RFC3339 timestamp"}
    if expiry_ms is None:
        return {"ok": False, "reason": "expiresAt is not a valid RFC3339 timestamp"}
    if expiry_ms < sealed_ms:
        return {"ok": False, "reason": "authority expires before it was sealed"}
    now_ms, skew_ms = _now_ms(as_of), clock_skew_seconds * 1000
    if sealed_ms > now_ms + skew_ms:
        return {"ok": False, "reason": "authority is sealed in the future (DIV §5b.2)"}
    nonce = payload.get("nonce", "")
    requester = receipt.get("requester")
    if not _js_truthy(requester):
        return {"ok": False, "reason": "authority missing requester"}
    requester_fields = requester if isinstance(requester, dict) else {}
    requirement = payload.get("requirement")
    if not isinstance(requirement, dict) or not _is_json_number(requirement.get("requiredApprovals")):
        return {"ok": False, "reason": "authority payload is missing the signed approval requirement"}
    problem = _signed_requirement_problem(requirement, requester_fields, expected, False)
    if problem:
        return {"ok": False, "reason": problem}
    target, agent_did = expected.get("target"), expected.get("agentDid")
    if not isinstance(target, str) or not target:
        return {
            "ok": False,
            "reason": "expected['target'] is required — it must be YOUR target identifier, asserted "
                      "independently of the authority (DIV Target Isolation)",
        }
    if not isinstance(agent_did, str) or not agent_did:
        return {"ok": False, "reason": "expected['agentDid'] is required — name the agent whose authority you are checking"}
    approvers = expected.get("approvers")
    if not _js_truthy(approvers):
        return {
            "ok": False,
            "reason": "expected['approvers'] is required — the sealing approvers MUST come from your own trust "
                      "policy, never from the artifact (DIV Invariant 3)",
        }
    try:
        recomputed = canonical_agent_authority_payload(
            target, patterns, receipt.get("actionDescription"), {"did": agent_did}, requester,
            _requirement_for_rebuild(requirement, requirement["signerClass"]), nonce, sealed_at, expires_at,
            parent, **_tenant_builder_kwargs(tenant_id),
        )
    except (NonCanonicalValue, RecursionError, TypeError, ValueError, AttributeError) as exc:
        return {"ok": False, "reason": f"authority payload is not canonicalizable: {exc}"}
    if recomputed != canonical_payload:
        return {"ok": False, "reason": "target/agent/actionPatterns do not match what was sealed"}
    if not allow_expired and now_ms > expiry_ms + skew_ms:
        return {"ok": False, "reason": "authority has expired (pass allow_expired=True for audit re-verification)"}
    if receipt.get("sigAlg") == "AUTO_APPROVED":
        return {
            "ok": False,
            "reason": "an agent authority cannot be auto-approved — granting agent scope requires human signatures",
        }
    bound = _witness_bound_problem(receipt, "authority")
    if bound:
        return {"ok": False, "reason": bound}
    key_only = _key_only_problem(requirement, approvers)
    if key_only:
        return {"ok": False, "reason": key_only}
    signers, failures, refusal = _count_witnesses(
        receipt, approvers, requirement, requester_fields,
        (expected_origin, expected_rp_id, require_user_verification, allow_cross_origin),
        "four-eyes: requester {did} cannot seal their own request",
    )
    if refusal:
        return {"ok": False, "reason": refusal}
    if len(signers) < requirement["requiredApprovals"]:
        return {
            "ok": False,
            "reason": f"authority sealing quorum not met: {len(signers)} of "
                      f"{_js_number_text(requirement['requiredApprovals'])} required approver signatures "
                      f"verified{_failure_detail(failures)}",
        }
    authority = {
        "agentDid": agent_did, "target": target,
        "actionPatterns": _sorted_js(set(patterns)),
        "parentReceiptHash": parent,
        "nonce": nonce, "signers": _sorted_js(signers), "sealedAt": sealed_at, "expiresAt": expires_at,
    }
    if tenant_id is not None:
        authority["tenantId"] = tenant_id
    return {"ok": True, "authority": authority}


def agent_receipt_digest(receipt: Dict[str, Any]) -> str:
    """Commit to the complete authority proof, including every witness in canonical order."""
    witnesses = []
    for witness in _witnesses_of(receipt):
        witnesses.append({
            "signerDid": witness.get("signerDid"),
            "signerPublicKey": witness.get("signerPublicKey"),
            "signature": witness.get("signature"),
            "sigAlg": witness.get("sigAlg"),
            "authenticatorData": witness.get("authenticatorData"),
            "clientDataJSON": witness.get("clientDataJSON"),
        })
    witnesses.sort(key=stable_stringify)
    content = stable_stringify({"canonicalPayload": receipt.get("canonicalPayload"), "witnesses": witnesses})
    digest = hashlib.sha256(b"intyga-agent-receipt-v1\0" + content.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


@_never_raises
def verify_agent_delegation_chain(
    chain: list,
    action: Dict[str, Any],
    *,
    expected_origin=None,
    expected_rp_id=None,
    require_user_verification: bool = True,
    allow_cross_origin: bool = False,
    allow_expired: bool = False,
    as_of=None,
    clock_skew_seconds: float = DEFAULT_CLOCK_SKEW_SECONDS,
) -> Dict[str, Any]:
    """Verify a complete root-to-leaf human-sealed authority chain and its tenant continuity."""
    if not isinstance(chain, list) or len(chain) < 2 or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", action.get("delegatedBy", "")
    ):
        return {"ok": False, "reason": "delegation requires a complete root-to-leaf authority chain"}
    parent = None
    parent_hash = None
    for index, link in enumerate(chain):
        if not isinstance(link, dict):
            return {"ok": False, "reason": "authority chain has a missing link"}
        proof = verify_agent_authority(
            link.get("receipt"), link.get("expected"),
            expected_origin=expected_origin, expected_rp_id=expected_rp_id,
            require_user_verification=require_user_verification,
            allow_cross_origin=allow_cross_origin, allow_expired=allow_expired,
            as_of=as_of, clock_skew_seconds=clock_skew_seconds,
        )
        authority = proof.get("authority") if proof.get("ok") else None
        if authority is None:
            return {"ok": False, "reason": f"authority link {index + 1}: {proof.get('reason')}"}
        if authority.get("tenantId") != action.get("tenantId"):
            return {"ok": False, "reason": "authority chain and action belong to different tenants"}
        if authority.get("target") != action.get("target"):
            return {"ok": False, "reason": "delegated authority changes target"}
        if authority.get("parentReceiptHash") != parent_hash:
            return {"ok": False, "reason": "delegated authority has a missing or different parent receipt"}
        if parent is not None:
            if authority.get("tenantId") != parent.get("tenantId"):
                return {"ok": False, "reason": "authority chain crosses tenant boundaries"}
            if (
                _parse_rfc3339(authority.get("sealedAt")) < _parse_rfc3339(parent.get("sealedAt"))
                or _parse_rfc3339(authority.get("expiresAt")) > _parse_rfc3339(parent.get("expiresAt"))
            ):
                return {"ok": False, "reason": "child authority outlives or predates its parent"}
            parent_patterns = [p.lower() for p in parent.get("actionPatterns", [])]
            for child in authority.get("actionPatterns", []):
                if not any(scope == "*" or scope in child.lower() for scope in parent_patterns):
                    return {"ok": False, "reason": "child authority escalates the parent's action scope"}
        parent = authority
        parent_hash = agent_receipt_digest(link["receipt"])
    if parent_hash != action.get("delegatedBy") or parent.get("agentDid") != action.get("agentDid"):
        return {"ok": False, "reason": "action does not name its delegated agent and leaf authority receipt"}
    action_type = str(action.get("actionType", "")).lower()
    if not any(p == "*" or p.lower() in action_type for p in parent.get("actionPatterns", [])):
        return {"ok": False, "reason": "action falls outside the delegated authority"}
    return {"ok": True}


# ── Policy Crypto Namespace ───────────────────────────────────────────────────

_ORG_KEY_FILE_FORMAT = "intyga-org-key-v2"
_ML_KEM_768_PUBLIC_KEY_BYTES = 1184
_ML_KEM_768_SEED_BYTES = 64


def _parse_org_key_file(text: str) -> Tuple[str, Optional[str]]:
    """(rsa PKCS#8 b64, ML-KEM-768 seed b64 or None) from an org key file in either format."""
    t = text.strip() if isinstance(text, str) else ""
    if not t:
        raise ValueError("empty org key file")
    if not t.startswith("{"):
        return t, None
    try:
        o = json.loads(t)
    except ValueError:
        raise ValueError("malformed org key file") from None
    if (
        not isinstance(o, dict)
        or sorted(o.keys()) != ["format", "mlKem768Seed", "rsaPkcs8"]
        or o["format"] != _ORG_KEY_FILE_FORMAT
        or not isinstance(o["rsaPkcs8"], str)
        or not o["rsaPkcs8"]
        or not isinstance(o["mlKem768Seed"], str)
    ):
        raise ValueError("malformed org key file")
    if len(base64_decode_flexible(o["mlKem768Seed"])) != 64:
        raise ValueError("malformed org key file")
    return o["rsaPkcs8"], o["mlKem768Seed"]


def _mlkem_module():
    """``cryptography``'s ML-KEM module, or a stated refusal when the installed version lacks it."""
    import importlib

    try:
        mlkem = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mlkem")  # cryptography >= 48
    except ImportError:
        raise ValueError(
            "v2 policy blobs need ML-KEM-768, which the installed 'cryptography' does not provide "
            "(install intyga-sdk[pq] / cryptography>=48)"
        ) from None
    return mlkem


def _hkdf_sha256_32(ikm: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 with an empty salt and L = 32 (RFC 5869), over HMAC. Written out because the v2
    info (16 + 1088 + RSA modulus bytes) exceeds the 1024-byte info cap some HKDF backends enforce;
    an empty salt is HashLen zero bytes (§2.2), which HMAC treats as an empty key."""
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


