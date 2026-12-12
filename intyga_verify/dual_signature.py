"""ADR 032 / DIV §4.4.2a: the INTYGA hybrid witness ``ES256+ML-DSA-65``. Port of
``packages/verify/src/dual-signature.ts``. Two standard primitives over one tagged message, both of
which MUST verify.

Byte contract (normative, identical in every port)::

    M         = ASCII("INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65") || 0x00 || UTF-8(signed payload)
    publicKey = P-256 SPKI (91 bytes, uncompressed point) || ML-DSA-65 SPKI (1974 bytes) = 2065 bytes
    signature = ECDSA r || s (IEEE P1363, 64 bytes) || ML-DSA-65 signature (3309 bytes) = 3373 bytes

The ES256 half is ECDSA P-256 / SHA-256 over M; the ML-DSA half is pure ML-DSA-65 with an EMPTY
context over M. DER is never accepted inside the dual layout.

ML-DSA comes from ``cryptography >= 48`` (the ``pq`` extra, ``pip install intyga-sdk[pq]``). Without
it every dual witness and every ML-DSA-65 anchor is REFUSED with :data:`ML_DSA_UNSUPPORTED_REASON` —
never verified, never silently skipped. The base dependency floor is unchanged (ADR 032 decision 9).
"""

import base64
import binascii
import hashlib
import importlib
import re
from typing import Any, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

#: The ``sigAlg`` label of a dual witness. Recognised: verified as dual or refused, never as ES256.
DUAL_SIG_ALG = "ES256+ML-DSA-65"
#: The DEWP anchor algorithm label for a pure ML-DSA-65 anchor signature.
ML_DSA_65 = "ML-DSA-65"
#: Domain tag; the trailing 0x00 is appended by :func:`dual_signature_message` (never occurs in JCS).
DUAL_SIG_TAG = "INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65"

P256_SPKI_PREFIX_HEX = "3059301306072a8648ce3d020106082a8648ce3d030107034200"
ML_DSA_65_SPKI_PREFIX_HEX = "308207b2300b0609608648016503040312038207a100"
P256_SPKI_LENGTH = 91
ML_DSA_65_SPKI_LENGTH = 1974
DUAL_PUBLIC_KEY_LENGTH = P256_SPKI_LENGTH + ML_DSA_65_SPKI_LENGTH  # 2065
ML_DSA_65_PUBLIC_KEY_LENGTH = 1952
ML_DSA_65_SIGNATURE_LENGTH = 3309
DUAL_SIGNATURE_LENGTH = 64 + ML_DSA_65_SIGNATURE_LENGTH  # 3373

_P256_PREFIX = bytes.fromhex(P256_SPKI_PREFIX_HEX)
_ML_DSA_PREFIX = bytes.fromhex(ML_DSA_65_SPKI_PREFIX_HEX)

#: The reason a runtime without ML-DSA gives for a dual witness or an ML-DSA-65 anchor. The TS
#: reference names its own runtime floor (Node 24.8); this port names the package extra instead.
ML_DSA_UNSUPPORTED_REASON = (
    "ES256+ML-DSA-65 is unsupported: this runtime has no ML-DSA-65 implementation "
    "(install intyga-sdk[pq], which needs cryptography>=48)"
)

# RFC 4648 §4 base64, standard alphabet, padded — the only spelling ADR 032 defines for the dual key
# and signature. A lenient decoder would also take base64url and stray characters.
_STRICT_BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


def _strict_base64(value: Any) -> Optional[bytes]:
    if not isinstance(value, str) or _STRICT_BASE64.fullmatch(value) is None:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    # Canonical only: non-zero trailing bits in the last quantum decode to the same bytes, so the
    # re-encoding must reproduce the input exactly.
    return raw if base64.b64encode(raw).decode("ascii") == value else None


def _mldsa_module():
    """``cryptography``'s ML-DSA module, or None when the installed version lacks it (< 48)."""
    try:
        return importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    except ImportError:
        return None


_SUPPORT: Optional[bool] = None


def ml_dsa_supported() -> bool:
    """Whether this runtime implements ML-DSA-65 (``cryptography >= 48`` with a backend that has it).

    A runtime without it must report a dual witness as UNSUPPORTED — never verified, never silently
    skipped, and never "invalid". Probed once by deriving a key from a fixed seed, so a module that
    imports but whose backend lacks the algorithm also reads as unsupported.
    """
    global _SUPPORT
    if _SUPPORT is None:
        module = _mldsa_module()
        try:
            _SUPPORT = module is not None and len(
                module.MLDSA65PrivateKey.from_seed_bytes(b"\x00" * 32).public_key().public_bytes_raw()
            ) == ML_DSA_65_PUBLIC_KEY_LENGTH
        except Exception:  # noqa: BLE001 - any failure to run the primitive is "unsupported"
            _SUPPORT = False
    return _SUPPORT


def dual_signature_message(payload: str) -> bytes:
    """M = tag || 0x00 || UTF-8(payload)."""
    return DUAL_SIG_TAG.encode("ascii") + b"\x00" + payload.encode("utf-8")


def parse_dual_public_key_bytes(raw: bytes) -> Optional[Tuple[bytes, bytes]]:
    """Split a decoded 2065-byte dual key into ``(p256_spki, ml_dsa_spki)`` after checking the length,
    both fixed prefixes byte for byte and the uncompressed-point byte. None on any deviation. The
    on-curve check happens at import (:func:`_p256_public_key`)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != DUAL_PUBLIC_KEY_LENGTH:
        return None
    raw = bytes(raw)
    p256_spki, ml_dsa_spki = raw[:P256_SPKI_LENGTH], raw[P256_SPKI_LENGTH:]
    if p256_spki[: len(_P256_PREFIX)] != _P256_PREFIX or ml_dsa_spki[: len(_ML_DSA_PREFIX)] != _ML_DSA_PREFIX:
        return None
    # 0x04 = uncompressed point (the prefix ends in the BIT STRING header, so this is the point byte).
    if p256_spki[len(_P256_PREFIX)] != 0x04:
        return None
    return p256_spki, ml_dsa_spki


def parse_dual_public_key(public_key_b64: Any) -> Optional[Tuple[bytes, bytes]]:
    """Parse a base64 dual key (strict standard alphabet, padded). None when it is not one."""
    raw = _strict_base64(public_key_b64)
    return parse_dual_public_key_bytes(raw) if raw is not None else None


def is_dual_public_key(public_key_b64: Any) -> bool:
    """True when ``public_key_b64`` is a well-formed dual key by layout (prefixes and length)."""
    return parse_dual_public_key(public_key_b64) is not None


def exact_spki_der(der: bytes) -> bytes:
    """Refuse DER whose outer SEQUENCE length does not account for every byte.

    A P-256 key as an exact SPKI and nothing else: a DER reader that tolerated TRAILING bytes would let
    a 2065-byte dual key import as its P-256 component — and a trusted dual key must never verify a
    plain ES256 witness (ADR 032 key identity). Current ``cryptography`` already refuses trailing data;
    this check keeps that true on every supported version.
    """
    if len(der) < 2 or der[0] != 0x30:
        raise ValueError("not a DER SEQUENCE")
    first = der[1]
    if first < 0x80:
        length, header = first, 2
    else:
        n = first & 0x7F
        if n < 1 or n > 3 or len(der) < 2 + n:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(der[2:2 + n], "big")
        header = 2 + n
    if header + length != len(der):
        raise ValueError("trailing or missing bytes after the SPKI")
    return der


def _p256_public_key(p256_spki: bytes) -> ec.EllipticCurvePublicKey:
    """Import the P-256 half, pinned to P-256 (an off-curve point raises)."""
    key = serialization.load_der_public_key(exact_spki_der(p256_spki))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("dual key's first component is not P-256")
    return key


def ml_dsa_65_public_key(spki: bytes) -> Any:
    """An ML-DSA-65 SPKI as a public key, pinned to ML-DSA-65 (ML-DSA-44/87 and other types raise).
    Raises when this runtime has no ML-DSA."""
    module = _mldsa_module()
    if module is None or not ml_dsa_supported():
        raise ValueError(ML_DSA_UNSUPPORTED_REASON)
    key = serialization.load_der_public_key(exact_spki_der(spki))
    if not isinstance(key, module.MLDSA65PublicKey):
        raise ValueError("not an ML-DSA-65 key")
    return key


def ml_dsa_65_public_key_raw(raw: bytes) -> Any:
    """A raw 1952-byte ML-DSA-65 public key (an AKP JWK ``pub``) as a public key object."""
    if len(raw) != ML_DSA_65_PUBLIC_KEY_LENGTH:
        raise ValueError("not a 1952-byte ML-DSA-65 public key")
    return ml_dsa_65_public_key(_ML_DSA_PREFIX + raw)


def verify_ml_dsa_65(public_key: Any, message: bytes, signature: bytes) -> bool:
    """Pure ML-DSA-65 with an EMPTY context. Never raises."""
    try:
        public_key.verify(signature, message)
        return True
    except Exception:  # noqa: BLE001 - InvalidSignature or a malformed signature: not verified
        return False


def dual_key_p256_point(public_key_b64: Any) -> Optional[Tuple[bytes, bytes]]:
    """The P-256 component of a dual key as its 32-byte ``(x, y)``, or None. Used ONLY for
    distinct-key counting (quorum, DIV §4.4.6), where a dual key and its P-256 component are the same
    key. Never a trust decision, and independent of ML-DSA support."""
    parts = parse_dual_public_key(public_key_b64)
    if parts is None:
        return None
    try:
        numbers = _p256_public_key(parts[0]).public_numbers()
    except Exception:  # noqa: BLE001 - an off-curve point is no identity
        return None
    return numbers.x.to_bytes(32, "big"), numbers.y.to_bytes(32, "big")


def verify_dual_signature(public_key_b64: Any, payload: Any, signature_b64: Any) -> bool:
    """Verify an ``ES256+ML-DSA-65`` dual signature over ``payload`` (the canonical payload, or a DEWP
    leaf's ``signedPayload``) under a TRUSTED dual key. Both halves must verify; any other outcome is
    False. Never raises. Callers report an unsupported runtime separately (:func:`ml_dsa_supported`)."""
    try:
        if not isinstance(payload, str):
            return False
        parts = parse_dual_public_key(public_key_b64)
        if parts is None:
            return False
        signature = _strict_base64(signature_b64)
        if signature is None or len(signature) != DUAL_SIGNATURE_LENGTH:
            return False
        ec_key = _p256_public_key(parts[0])
        ml_key = ml_dsa_65_public_key(parts[1])
        message = dual_signature_message(payload)
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:64], "big")
        try:
            ec_key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
            ec_ok = True
        except Exception:  # noqa: BLE001
            ec_ok = False
        ml_ok = verify_ml_dsa_65(ml_key, message, signature[64:])
        return ec_ok and ml_ok
    except Exception:  # noqa: BLE001 - a verifier must not propagate
        return False


def sign_dual(payload: str, ec_private_key: Any, ml_dsa_private_key: Any) -> str:
    """Produce a base64 dual signature (helper for producers and tests; a relying party never needs it).
    The P-256 private key MUST be one generated for this pair and never used for a plain ES256 witness
    (ADR 032)."""
    message = dual_signature_message(payload)
    r, s = decode_dss_signature(ec_private_key.sign(message, ec.ECDSA(hashes.SHA256())))
    ml = ml_dsa_private_key.sign(message)
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big") + ml).decode("ascii")


def encode_dual_public_key(ec_public_key: Any, ml_dsa_public_key: Any) -> str:
    """Encode a dual public key (base64 of the 2065 bytes) from its P-256 and ML-DSA-65 public keys."""
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    raw = ec_public_key.public_bytes(*spki) + ml_dsa_public_key.public_bytes(*spki)
    if parse_dual_public_key_bytes(raw) is None:
        raise ValueError("keys do not form an ES256+ML-DSA-65 dual key")
    return base64.b64encode(raw).decode("ascii")


_ML_DSA_65_ALGORITHM_ID = bytes.fromhex("300b0609608648016503040312")
_SEED_ONLY_PKCS8_PREFIX = bytes.fromhex("3034020100") + _ML_DSA_65_ALGORITHM_ID + bytes.fromhex("04228020")
_ML_DSA_65_EXPANDED_LENGTH = 4032


def _der_tlv(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """(tag, content start, content end) of the DER element at ``pos``; raises on a malformed length."""
    if pos + 2 > len(buf):
        raise ValueError("truncated DER")
    tag, first = buf[pos], buf[pos + 1]
    if first < 0x80:
        start, length = pos + 2, first
    else:
        n = first & 0x7F
        if n < 1 or n > 3 or pos + 2 + n > len(buf):
            raise ValueError("unsupported DER length")
        start, length = pos + 2 + n, int.from_bytes(buf[pos + 2:pos + 2 + n], "big")
    if start + length > len(buf):
        raise ValueError("truncated DER")
    return tag, start, start + length


def ml_dsa_65_seed_only_pkcs8(seed: bytes) -> bytes:
    """The RFC 9881 seed-only PKCS#8 (``seed [0]``, 54 bytes DER) for a 32-byte ML-DSA-65 seed."""
    if len(seed) != 32:
        raise ValueError("an ML-DSA-65 seed is 32 bytes")
    return _SEED_ONLY_PKCS8_PREFIX + seed


def load_ml_dsa_65_private_key_der(der: bytes) -> Any:
    """An ML-DSA-65 PKCS#8 private key, in the seed-only form (``seed [0]``) or the ``both`` form
    (``SEQUENCE { seed, expandedKey }``, what OpenSSL writes by default). The seed is authoritative:
    ``both`` is reduced to its seed after checking the expanded key's length and that its embedded
    ``rho`` and ``tr`` match the key the seed derives. The expanded-only form carries no seed and is
    refused. Raises without ML-DSA support or on any other shape."""
    module = _mldsa_module()
    if module is None or not ml_dsa_supported():
        raise ValueError(ML_DSA_UNSUPPORTED_REASON)
    tag, start, end = _der_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a PKCS#8 PrivateKeyInfo")
    tag, v_start, v_end = _der_tlv(der, start)
    if tag != 0x02 or der[v_start:v_end] != b"\x00":
        raise ValueError("unsupported PKCS#8 version")
    if der[v_end:v_end + len(_ML_DSA_65_ALGORITHM_ID)] != _ML_DSA_65_ALGORITHM_ID:
        raise ValueError("not an ML-DSA-65 PKCS#8 key")
    tag, o_start, o_end = _der_tlv(der, v_end + len(_ML_DSA_65_ALGORITHM_ID))
    if tag != 0x04 or o_end != end:
        raise ValueError("unexpected ML-DSA-65 PKCS#8 layout")
    tag, c_start, c_end = _der_tlv(der, o_start)
    if c_end != o_end:
        raise ValueError("unexpected ML-DSA-65 PKCS#8 layout")
    if tag == 0x80:  # seed [0] IMPLICIT OCTET STRING
        seed, expanded = der[c_start:c_end], None
    elif tag == 0x30:  # both: SEQUENCE { OCTET STRING seed, OCTET STRING expandedKey }
        tag, s_start, s_end = _der_tlv(der, c_start)
        tag2, e_start, e_end = _der_tlv(der, s_end)
        if tag != 0x04 or tag2 != 0x04 or e_end != c_end:
            raise ValueError("unexpected ML-DSA-65 PKCS#8 layout")
        seed, expanded = der[s_start:s_end], der[e_start:e_end]
    else:
        raise ValueError("ML-DSA-65 key carries no seed")
    key = module.MLDSA65PrivateKey.from_seed_bytes(bytes(seed)) if len(seed) == 32 else None
    if key is None:
        raise ValueError("an ML-DSA-65 seed is 32 bytes")
    if expanded is not None:
        pub = key.public_key().public_bytes_raw()
        tr = hashlib.shake_256(pub).digest(64)
        # FIPS 204 skEncode: rho (32) || K (32) || tr (64) || s1 || s2 || t0.
        if len(expanded) != _ML_DSA_65_EXPANDED_LENGTH or expanded[:32] != pub[:32] or expanded[64:128] != tr:
            raise ValueError("ML-DSA-65 expanded key does not match its seed")
    return key


def dual_key_identity(public_key_b64: str) -> bytes:
    """EXACT identity of a dual key for the enrolled-device list: SHA-256 of the whole 2065 bytes. An
    enrolled dual key matches only a witness verified under that dual key (DIV §4.3.2, ADR 032)."""
    return b"dual:" + hashlib.sha256(base64.b64decode(public_key_b64)).digest()
