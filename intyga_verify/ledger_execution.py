"""DEWP §4.7 execution evidence, mirroring ``ledger-execution.ts`` in @intyga/verify.

A Dispatch Record says the executing party sent an approved action; an Evidence Record carries a
statement an independent evidence source signed about whether it took effect. The status derived
here reports what a CALLER-TRUSTED source observed, never what physically happened (§4.7.6), and it
never changes commitment, content, signature or anchor verification.

The executing party writes Dispatch Records, so nothing it writes may decide the verdict on its own:
a statement binds to ANY Dispatch Record whose hash matches (an early record with another hash is a
reported conflict, not a way to unbind a trusted contradiction), the evidence window is bounded by
the caller and never by the dispatch alone, every Approval Record's nonce is reported so a silent
approval shows as ``not_reported``, and a trusted ``contradicted`` sampled after the deadline is its
own alert rather than a dropped statement.
"""
import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from .crypto import NonCanonicalValue, stable_stringify

#: Signed statement ``type`` (DEWP §4.7.2). Distinct from every DIV payload type.
DEWP_EXECUTION_EVIDENCE_TYPE = "dewp-execution-evidence"
#: DEWP §4.7.1 event types.
EXECUTION_DISPATCHED = "EXECUTION_DISPATCHED"
EXECUTION_CONFIRMED = "EXECUTION_CONFIRMED"
EXECUTION_CONTRADICTED = "EXECUTION_CONTRADICTED"
EXECUTION_UNCONFIRMED = "EXECUTION_UNCONFIRMED"
#: DEWP §4.7.2 rule 10.
MAX_EXECUTION_EVIDENCE_BYTES = 16_384
#: DEWP §4.7.3 step 6: the default allowance before the dispatch time, caller-overridable. It covers
#: clock error between the source and the producer and nothing else — it also admits a measurement
#: taken just before dispatch, which for an action with no visible change confirms a no-op — so it
#: is small.
DEFAULT_EVIDENCE_SKEW_SECONDS = 30
#: DEWP §4.7.3 step 6: the default maximum evidence window, caller-overridable. The executing party
#: chooses ``evidenceDeadline``; without this bound a far-out deadline keeps a nonce ``pending``
#: forever and ``unconfirmed`` never fires.
DEFAULT_MAX_EVIDENCE_WINDOW_SECONDS = 86_400

#: DEWP §4.7.7: arrays and objects nest at most this deep, the outermost value counting as 1.
MAX_SIGNED_PAYLOAD_DEPTH = 64
#: DEWP §4.7.2 rules 8 and 12: every statement number's magnitude is at most 2^53 - 1.
_MAX_STATEMENT_NUMBER = 9_007_199_254_740_991

_DIV_INTENT_TYPE = "div-intent-verification"
_HEX64 = re.compile(r"[0-9a-f]{64}")
# ASCII digits only (DEWP §4.7.7): Python's \d also matches Arabic-Indic and full-width digits.
_DEWP_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
_STATEMENT_KEYS = ["approval", "observation", "observedAt", "sampledAt", "sequence", "source", "type", "v",
                   "verdict"]
_VERDICT_EVENT = {"confirmed": EXECUTION_CONFIRMED, "contradicted": EXECUTION_CONTRADICTED}
_VERDICT_OUTCOME = {"confirmed": "SUCCESS", "contradicted": "FAILURE"}


def _timestamp_ms(value: Any) -> Optional[int]:
    """A DEWP §4.3 timestamp naming a real instant, as epoch milliseconds; None otherwise.

    Integer arithmetic throughout: ``datetime.timestamp()`` is a float and came out 1 ms early for
    some values, and ``datetime`` refuses year 0000, which every other port accepts (DEWP §4.7.7).
    """
    if not isinstance(value, str) or not _DEWP_TIMESTAMP.fullmatch(value):
        return None
    year, month, day = int(value[0:4]), int(value[5:7]), int(value[8:10])
    hour, minute, second, millis = int(value[11:13]), int(value[14:16]), int(value[17:19]), int(value[20:23])
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days_in_month = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if not 1 <= month <= 12 or not 1 <= day <= days_in_month[month - 1]:
        return None
    if hour > 23 or minute > 59 or second > 59:
        return None
    # days_from_civil (Howard Hinnant), as the Rust port does.
    y = year - (1 if month <= 2 else 0)
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    mp = month - 3 if month > 2 else month + 9
    doy = (153 * mp + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    days = era * 146097 + doe - 719468
    return ((days * 86400 + hour * 3600 + minute * 60 + second) * 1000) + millis


def _ms_to_timestamp(ms: int) -> str:
    """Epoch milliseconds as a DEWP §4.3 timestamp — what ``Date.prototype.toISOString`` prints.

    The inverse of ``_timestamp_ms`` (civil_from_days, Howard Hinnant), in integers for the same
    reasons, and over the same proleptic Gregorian range including year 0000.
    """
    days, rem = divmod(ms, 86_400_000)
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    year = yoe + era * 400 + (1 if month <= 2 else 0)
    hour, rem = divmod(rem, 3_600_000)
    minute, rem = divmod(rem, 60_000)
    second, millis = divmod(rem, 1000)
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{millis:03d}Z"


def _nests_deeper_than(text: str, limit: int) -> bool:
    """True when ``text`` nests arrays/objects deeper than ``limit``, scanned without parsing."""
    depth, in_string, i = 0, False, 0
    while i < len(text):
        c = text[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            if depth > limit:
                return True
        elif c in "]}":
            depth -= 1
        i += 1
    return False


def _every_number(value: Any, ok) -> bool:
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return ok(value)
    if isinstance(value, list):
        return all(_every_number(v, ok) for v in value)
    if isinstance(value, dict):
        return all(_every_number(v, ok) for v in value.values())
    return True


def _finite_as_double(n) -> bool:
    try:
        return math.isfinite(float(n))
    except OverflowError:
        return False


def _refuse_constant(name):
    raise ValueError(f"{name} is not JSON")


def parse_signed_payload(text: Any):
    """DEWP §4.7.7: the one way §4.7 parses a signed payload. Returns ``(True, value)`` or ``(False, None)``.

    Whole text (``json.loads`` already refuses trailing data), no NaN/Infinity literals, nesting at
    most 64 deep (scanned first, so Python's recursion limit never decides), and every number finite
    as a double — ``1e400`` and a 400-digit integer both fail here, as they do in Go and Rust.
    """
    if not isinstance(text, str) or _nests_deeper_than(text, MAX_SIGNED_PAYLOAD_DEPTH):
        return False, None
    try:
        value = json.loads(text, parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        return False, None
    if not _every_number(value, _finite_as_double):
        return False, None
    return True, value


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def parse_execution_evidence_statement(statement_bytes: Any) -> Dict[str, Any]:
    """DEWP §4.7.2 rules 1-3 and 5-12. Returns ``{"ok": True, "statement": ...}`` or a reason.

    Rule 4 (``source`` equals the record's signer) needs the record and is checked by the caller.
    """
    def fail(reason):
        return {"ok": False, "reason": reason}
    if not isinstance(statement_bytes, str):
        return fail("statement is not a string")
    if _utf8_len(statement_bytes) > MAX_EXECUTION_EVIDENCE_BYTES:
        return fail(f"statement exceeds {MAX_EXECUTION_EVIDENCE_BYTES} bytes")
    ok, value = parse_signed_payload(statement_bytes)
    if not ok:
        return fail("statement does not parse (DEWP §4.7.7)")
    if not _every_number(value, lambda n: abs(n) <= _MAX_STATEMENT_NUMBER):
        return fail("a statement number exceeds 2^53 - 1")
    # Re-serializing must reproduce the bytes: refuses duplicate members, whitespace, non-portable
    # numbers and unpaired surrogates, so every port reads one statement from one byte string.
    try:
        if stable_stringify(value) != statement_bytes:
            return fail("statement is not in RFC 8785 canonical form")
    except NonCanonicalValue as exc:
        return fail(f"statement is not canonical: {exc}")
    if not isinstance(value, dict):
        return fail("statement is not a JSON object")
    if sorted(value.keys()) != _STATEMENT_KEYS:
        return fail(f"statement must have exactly the members {', '.join(_STATEMENT_KEYS)}")
    if value["type"] != DEWP_EXECUTION_EVIDENCE_TYPE:
        return fail(f"statement type is not {DEWP_EXECUTION_EVIDENCE_TYPE}")
    if type(value["v"]) is not int or value["v"] != 1:
        return fail("statement version v must be 1")
    approval = value["approval"]
    if not isinstance(approval, dict):
        return fail("approval must be an object")
    if sorted(approval.keys()) != ["nonce", "payloadSha256"]:
        return fail("approval must have exactly the members nonce, payloadSha256")
    if not isinstance(approval["nonce"], str) or not approval["nonce"]:
        return fail("approval.nonce must be a non-empty string")
    if not isinstance(approval["payloadSha256"], str) or not _HEX64.fullmatch(approval["payloadSha256"]):
        return fail("approval.payloadSha256 must be 64 lowercase hex characters")
    if not isinstance(value["source"], str) or not value["source"]:
        return fail("source must be a non-empty string")
    if value["verdict"] not in ("confirmed", "contradicted"):
        return fail("verdict must be confirmed or contradicted")
    observed_ms = _timestamp_ms(value["observedAt"])
    if observed_ms is None:
        return fail("observedAt must be a YYYY-MM-DDTHH:mm:ss.sssZ timestamp")
    sampled_ms = _timestamp_ms(value["sampledAt"])
    if sampled_ms is None:
        return fail("sampledAt must be a YYYY-MM-DDTHH:mm:ss.sssZ timestamp")
    if sampled_ms > observed_ms:
        return fail("sampledAt must not be later than observedAt")
    # ``json.loads`` reads ``418.0`` as a float: a float is never a conformant counter, even when
    # integral (the canonical-form check above already refused the spelling), and a bool is not an
    # integer here although Python derives it from int. The upper bound was checked with every number.
    sequence = value["sequence"]
    if type(sequence) is not int or sequence < 1:
        return fail("sequence must be an integer from 1 to 2^53 - 1")
    if not isinstance(value["observation"], dict):
        return fail("observation must be an object")
    return {"ok": True, "statement": value}


def canonical_execution_evidence_statement(nonce: str, payload_sha256: str, source: str, verdict: str,
                                           observed_at: str, sampled_at: str, sequence: int,
                                           observation: Dict[str, Any]) -> str:
    """Canonical statement bytes an evidence source signs (DEWP §4.7.2).

    ``sampled_at`` is when the measurement behind ``observation`` was taken (rule 11; the evidence
    window is evaluated on it) and ``sequence`` the source's own gapless per-log counter (rule 12).
    Raises ``NonCanonicalValue`` on input the statement rules refuse, so a source never signs bytes a
    verifier rejects as malformed.
    """
    statement_bytes = stable_stringify({
        "approval": {"nonce": nonce, "payloadSha256": payload_sha256},
        "observation": observation,
        "observedAt": observed_at,
        "sampledAt": sampled_at,
        "sequence": sequence,
        "source": source,
        "type": DEWP_EXECUTION_EVIDENCE_TYPE,
        "v": 1,
        "verdict": verdict,
    })
    parsed = parse_execution_evidence_statement(statement_bytes)
    if not parsed["ok"]:
        raise NonCanonicalValue(parsed["reason"])
    return statement_bytes


def execution_payload_sha256(canonical_payload: str) -> str:
    """Lowercase hex SHA-256 of a DIV Intent Payload's UTF-8 bytes — the statement's payloadSha256."""
    return hashlib.sha256(canonical_payload.encode("utf-8", "surrogatepass")).hexdigest()


def _payload_object(signed_payload: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(signed_payload, str) or not signed_payload:
        return None
    ok, value = parse_signed_payload(signed_payload)
    return value if ok and isinstance(value, dict) else None


def is_execution_evidence_payload(signed_payload: Any) -> bool:
    """True when a leaf's signed payload is an Execution Evidence Statement (DEWP §4.7.3)."""
    obj = _payload_object(signed_payload)
    return obj is not None and obj.get("type") == DEWP_EXECUTION_EVIDENCE_TYPE


def is_execution_evidence_leaf(leaf: Dict[str, Any]) -> bool:
    """An Evidence Record: its event says so, or its payload is a statement — either suffices."""
    return (leaf.get("event") in (EXECUTION_CONFIRMED, EXECUTION_CONTRADICTED)
            or is_execution_evidence_payload(leaf.get("signedPayload")))


_KEY_ENTRY_MEMBERS = frozenset(("key", "notBefore", "notAfter"))


def _trusted_keys_for(policy: Any, source: Any) -> List[Dict[str, Any]]:
    """The caller's keys for a source as ``{key, notBefore, notAfter, malformed}``.

    Each entry is a bare base64 SPKI string (valid at any time) or ``{"key", "notBefore"?,
    "notAfter"?}`` with §4.3 timestamps, both inclusive (DEWP §4.7.5). An entry with no usable key is
    dropped (nothing can verify under it). An entry with any other member, or a bound that is present
    but not a string, is kept with its key and marked malformed: a misspelt ``notafter`` or a numeric
    bound must fail closed, never read as "no bound".
    """
    sources = policy.get("trustedSources") if isinstance(policy, dict) else None
    if not isinstance(source, str) or not source or not isinstance(sources, dict) or source not in sources:
        return []
    raw = sources[source]
    if not isinstance(raw, list):
        return []
    out = []
    for entry in raw:
        if isinstance(entry, str):
            if entry:
                out.append({"key": entry, "notBefore": None, "notAfter": None, "malformed": None})
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("key"), str) or not entry["key"]:
            continue
        unknown = [str(m) for m in entry if m not in _KEY_ENTRY_MEMBERS]
        # A bound that is present (JSON null included) but not a string.
        bad_bound = next((m for m in ("notBefore", "notAfter") if m in entry and not isinstance(entry[m], str)), None)
        if unknown:
            malformed = f"Caller key entry has unexpected member(s) {', '.join(unknown)}; it does not establish trust."
        elif bad_bound is not None:
            malformed = f"Caller key entry's {bad_bound} is not a timestamp string; it does not establish trust."
        else:
            malformed = None
        out.append({"key": entry["key"],
                    "notBefore": entry["notBefore"] if isinstance(entry.get("notBefore"), str) else None,
                    "notAfter": entry["notAfter"] if isinstance(entry.get("notAfter"), str) else None,
                    "malformed": malformed})
    return out


def _key_invalid_at(key: Dict[str, Any], anchored_time_ms: Optional[int]) -> Optional[str]:
    """DEWP §4.7.5: why a bounded key does not establish trust at the record's anchored time, or None.

    ``observedAt`` and ``sampledAt`` are the source's own claims and are never used here — a
    compromised key could place a statement inside the period when it was still valid; a witness
    cannot be backdated.
    """
    if key["malformed"] is not None:
        return key["malformed"]
    if key["notBefore"] is None and key["notAfter"] is None:
        return None
    start = -math.inf if key["notBefore"] is None else _timestamp_ms(key["notBefore"])
    end = math.inf if key["notAfter"] is None else _timestamp_ms(key["notAfter"])
    if start is None or end is None:
        return "Caller key carries a malformed validity interval; it does not establish trust."
    if anchored_time_ms is None:
        return ("Caller key carries a validity interval but no counting anchor covers this record, so the key "
                "cannot be placed in time (DEWP §4.7.5); it does not establish trust.")
    if anchored_time_ms < start or anchored_time_ms > end:
        return "Caller key was not valid at this record's anchored time (DEWP §4.7.5); it does not establish trust."
    return None


def verify_evidence_signature(leaf: Dict[str, Any], policy: Optional[Dict[str, Any]] = None,
                              anchored_time_ms: Optional[int] = None) -> Dict[str, Any]:
    """ES256 under caller-provisioned keys for the statement's source (evidence-source trust only).

    An approver key never verifies a statement and an evidence key never verifies an approval
    (§4.7.5). A key with a validity interval verifies the signature but establishes trust only at the
    record's anchored time (``anchored_time_ms``, None when no counting anchor covers the record).
    """
    from .ledger_advanced import verify_embedded_signature
    if policy is None:
        if verify_embedded_signature(leaf):
            return {"status": "verified", "reason": "Signature valid under embedded key; source identity is not established.",
                    "trusted": False}
        return {"status": "invalid", "reason": "Statement signature does not verify.", "trusted": False}
    keys = _trusted_keys_for(policy, leaf.get("signerDid"))
    if not keys:
        return {"status": "not_checked", "reason": "No caller-trusted key for this evidence source.", "trusted": False}
    untrusted_reason = None
    for key in keys:
        if not verify_embedded_signature({**leaf, "signerPublicKey": key["key"]}):
            continue
        reason = _key_invalid_at(key, anchored_time_ms)
        if reason is None:
            return {"status": "verified", "reason": "Statement valid under caller-trusted source key.", "trusted": True}
        if untrusted_reason is None:
            untrusted_reason = reason
    if untrusted_reason is not None:
        return {"status": "verified", "reason": untrusted_reason, "trusted": False}
    return {"status": "invalid", "reason": "Statement signature does not verify under caller trust.", "trusted": False}


def _check(status, reason, statement=None, trusted=False):
    return {"status": status, "reason": reason, "trusted": trusted,
            "nonce": statement["approval"]["nonce"] if statement else None,
            "verdict": statement["verdict"] if statement else None,
            # The statement's source and sequence once it parsed; None before that.
            "source": statement["source"] if statement else None,
            "sequence": statement["sequence"] if statement else None}


def _with_note(reason: str, note: Optional[str]) -> str:
    return f"{reason} {note}" if note else reason


def _check_leaf(leaf, policy, anchored_time_ms):
    """DEWP §4.7.3 steps 1-4. Returns (decided_check, None) or (None, (statement, trusted, note))."""
    if (leaf.get("sigAlg") != "ES256" or not leaf.get("signature") or not leaf.get("signerPublicKey")
            or not leaf.get("signedPayload")):
        return _check("invalid", "Evidence Records must carry an ES256 signature, public key and statement."), None
    parsed = parse_execution_evidence_statement(leaf["signedPayload"])
    if not parsed["ok"]:
        return _check("invalid", f"Malformed statement: {parsed['reason']}."), None
    statement = parsed["statement"]
    if statement["source"] != leaf.get("signerDid"):
        return _check("invalid", "Statement source does not match the record's signerDid.", statement), None
    if (leaf.get("event") != _VERDICT_EVENT[statement["verdict"]]
            or leaf.get("outcome") != _VERDICT_OUTCOME[statement["verdict"]]):
        return _check("invalid", "Record event/outcome do not match the signed verdict.", statement), None
    signature = verify_evidence_signature(leaf, policy, anchored_time_ms)
    if signature["status"] != "verified":
        return _check(signature["status"], signature["reason"], statement), None
    # A verified-but-untrusted signature under a policy carries the reason (a bounded key outside its
    # interval, or no anchored time); the embedded-key case needs no note, the status says it.
    note = signature["reason"] if policy is not None and not signature["trusted"] else None
    return None, (statement, signature["trusted"], note)


def check_execution_evidence_leaf(leaf: Dict[str, Any], policy: Optional[Dict[str, Any]] = None,
                                  anchored_time_ms: Optional[int] = None) -> Dict[str, Any]:
    """DEWP §4.7.3 for a leaf seen alone (a single proof): never ``verified``, at best ``unbound``."""
    decided, ok = _check_leaf(leaf, policy, anchored_time_ms)
    if decided is not None:
        return decided
    statement, trusted, note = ok
    return _check("unbound", _with_note("A single proof cannot bind a statement to its dispatch and approval records.", note),
                  statement, trusted)


def _dispatch_of(leaf):
    if leaf.get("event") != EXECUTION_DISPATCHED:
        return None
    m = leaf.get("metadata")
    if not isinstance(m, dict) or not isinstance(m.get("nonce"), str) or not m["nonce"]:
        return None
    if not isinstance(m.get("payloadSha256"), str) or not _HEX64.fullmatch(m["payloadSha256"]):
        return None
    deadline_ms, created_ms = _timestamp_ms(m.get("evidenceDeadline")), _timestamp_ms(leaf.get("createdAt"))
    if deadline_ms is None or created_ms is None:
        return None
    return {"nonce": m["nonce"], "seq": leaf.get("seq"), "createdAtMs": created_ms,
            "deadline": m["evidenceDeadline"], "deadlineMs": deadline_ms, "payloadSha256": m["payloadSha256"]}


def _seq_key(seq):
    """Numeric ``seq`` order; a non-numeric seq (which a verified entry cannot have) sorts last."""
    return (0, int(seq)) if isinstance(seq, str) and seq.isdigit() and seq.isascii() else (1, 0)


def _utf16_key(text: str) -> bytes:
    """JavaScript's default sort order: UTF-16 code units."""
    return text.encode("utf-16-be", "surrogatepass")


def _effective_deadline(dispatch: Dict[str, Any], max_window_ms) -> Tuple[int, bool]:
    """The deadline a status is evaluated against: the record's own, cut to the caller's window."""
    bound = dispatch["createdAtMs"] + max_window_ms
    if dispatch["deadlineMs"] > bound:
        return bound, True
    return dispatch["deadlineMs"], False


def _seconds(value: Any, fallback: int):
    """A caller bound in seconds, or the default when it is not a finite, non-negative number.

    A bound that is not one is no bound at all: fall back rather than let NaN remove the window cap
    or the early-sample limit. A bool is not a number here although Python derives it from int.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        return fallback
    return value


def _continuity(records: Dict[str, List[Tuple[int, str]]]) -> Dict[str, Dict[str, Any]]:
    """DEWP §4.7.3 "Source continuity" over the records that passed step 4."""
    out: Dict[str, Dict[str, Any]] = {}
    for source in sorted(records, key=_utf16_key):
        by_sequence: Dict[int, set] = {}
        for sequence, raw in records[source]:
            by_sequence.setdefault(sequence, set()).add(raw)
        seen = sorted(by_sequence)
        # Gaps as ranges: a source that signed 1 and 2^53 - 1 must not make the verifier enumerate
        # the numbers in between.
        gaps = [[prev + 1, nxt - 1] for prev, nxt in zip(seen, seen[1:]) if nxt - prev > 1]
        divergent = [s for s in seen if len(by_sequence[s]) > 1]
        out[source] = {"first": seen[0], "last": seen[-1], "gaps": gaps, "divergent": divergent}
    return out


def evaluate_execution_evidence(entries: List[Dict[str, Any]], *, policy: Optional[Dict[str, Any]] = None,
                                now: Optional[datetime] = None, skew_seconds: Optional[int] = None,
                                max_window_seconds: Optional[int] = None,
                                anchored_time: Optional[Callable[[Any], Optional[int]]] = None) -> Dict[str, Any]:
    """DEWP §4.7.3-§4.7.4 over the CONTENT-VERIFIED entries (``{"seq", "leaf"}``) of one bundle.

    ``now`` is the evaluation time (default: the current time) and is an input so a status is
    reproducible; ``skew_seconds`` defaults to 30 and ``max_window_seconds`` to 86 400 (§4.7.3 step
    6), and either falls back to its default unless it is a finite, non-negative number.
    ``anchored_time(seq)`` returns the record's anchored time in epoch milliseconds — the earliest
    external witness time among anchors that counted toward quorum for the checkpoint its own proof
    names — or None when none does (§4.7.5); it is consulted only for caller keys that carry a
    validity interval.
    """
    at = now or datetime.now(timezone.utc)
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)  # a naive datetime means UTC, never the host's zone
    delta = at - datetime(1970, 1, 1, tzinfo=timezone.utc)
    now_ms = (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000
    skew_ms = _seconds(skew_seconds, DEFAULT_EVIDENCE_SKEW_SECONDS) * 1000
    max_window_ms = _seconds(max_window_seconds, DEFAULT_MAX_EVIDENCE_WINDOW_SECONDS) * 1000
    anchored_at = anchored_time if callable(anchored_time) else (lambda seq: None)
    # Every valid Dispatch Record per nonce, in seq order.
    dispatches: Dict[str, List[Dict[str, Any]]] = {}
    approval_hashes: Dict[str, set] = {}
    for item in sorted(entries, key=lambda e: _seq_key(e["seq"])):
        leaf = item["leaf"]
        d = _dispatch_of(leaf)
        if d:
            dispatches.setdefault(d["nonce"], []).append(d)
        p = _payload_object(leaf.get("signedPayload"))
        if p is not None and p.get("type") == _DIV_INTENT_TYPE and isinstance(p.get("nonce"), str):
            try:
                approval_hashes.setdefault(p["nonce"], set()).add(execution_payload_sha256(leaf["signedPayload"]))
            except UnicodeError:
                pass

    checks: List[Dict[str, Any]] = []
    evidence_seqs: Dict[str, List[str]] = {}
    # Per nonce: the governing Dispatch Record of its bound statements (first seen).
    governing_by_nonce: Dict[str, Dict[str, Any]] = {}
    late_contradictions: Dict[str, List[str]] = {}
    late_confirmations: Dict[str, List[str]] = {}
    untrusted_contradictions: Dict[str, List[str]] = {}
    continuity_records: Dict[str, List[Tuple[int, str]]] = {}
    for item in entries:
        seq, leaf = item["seq"], item["leaf"]
        if not is_execution_evidence_leaf(leaf):
            continue
        decided, ok = _check_leaf(leaf, policy, anchored_at(seq))
        if decided is not None:
            check = decided
        else:
            statement, trusted, note = ok
            nonce, digest = statement["approval"]["nonce"], statement["approval"]["payloadSha256"]
            continuity_records.setdefault(statement["source"], []).append((statement["sequence"], leaf["signedPayload"]))
            all_dispatches = dispatches.get(nonce, [])
            matching = [d for d in all_dispatches if d["payloadSha256"] == digest]
            if not matching:
                reason = ("No Dispatch Record for this approval nonce." if not all_dispatches
                          else "No Dispatch Record for this nonce carries the statement's payload hash.")
                check = _check("unbound", _with_note(reason, note), statement, trusted)
            elif digest not in approval_hashes.get(nonce, set()):
                check = _check("unbound", _with_note("No Approval Record with this nonce and payload hash.", note),
                               statement, trusted)
            else:
                governing = matching[0]
                governing_by_nonce.setdefault(nonce, governing)
                sampled_ms = _timestamp_ms(statement["sampledAt"])
                deadline_ms, _ = _effective_deadline(governing, max_window_ms)
                # A provisioned key signed this contradiction but established no trust (``note`` is
                # set only then). In-window or late, it cannot decide the status and must not be silent (§4.7.4).
                if (sampled_ms >= governing["createdAtMs"] - skew_ms
                        and not trusted and note is not None and statement["verdict"] == "contradicted"):
                    untrusted_contradictions.setdefault(nonce, []).append(seq)
                if sampled_ms < governing["createdAtMs"] - skew_ms:
                    check = _check("stale", _with_note("Sampled before the dispatch evidence window (early).", note),
                                   statement, trusted)
                elif sampled_ms > deadline_ms:
                    check = _check("stale", _with_note("Sampled after the dispatch evidence window (late).", note),
                                   statement, trusted)
                    if trusted:
                        # Both verdicts are findings of their own (§4.7.4); neither is counted by the status.
                        late = late_contradictions if statement["verdict"] == "contradicted" else late_confirmations
                        late.setdefault(nonce, []).append(seq)
                else:
                    check = _check("verified", _with_note("Statement verified and bound to its dispatch and approval.", note),
                                   statement, trusted)
        checks.append({"seq": seq, **check})
        if check["nonce"]:
            evidence_seqs.setdefault(check["nonce"], []).append(seq)

    result: Dict[str, Any] = {"checks": checks, "byNonce": {}, "confirmed": [], "contradicted": [],
                              "unconfirmed": [], "pending": [], "notReported": [],
                              "lateContradicted": [], "lateConfirmed": [], "untrustedContradicted": [],
                              "dispatchConflicts": [],
                              "sources": _continuity(continuity_records)}
    for nonce in sorted(set(approval_hashes) | set(dispatches) | set(evidence_seqs), key=_utf16_key):
        counted = [c for c in checks if c["nonce"] == nonce and c["status"] == "verified" and c["trusted"]]
        all_dispatches = dispatches.get(nonce, [])
        # The governing record: the one the nonce's bound statements bound to, else the first that names it.
        dispatch = governing_by_nonce.get(nonce) or (all_dispatches[0] if all_dispatches else None)
        deadline = _effective_deadline(dispatch, max_window_ms) if dispatch else None
        if any(c["verdict"] == "contradicted" for c in counted):
            status = "contradicted"
        elif any(c["verdict"] == "confirmed" for c in counted):
            status = "confirmed"
        elif dispatch is None or deadline is None:
            status = "not_reported"
        elif deadline[0] < now_ms:
            status = "unconfirmed"
        else:
            status = "pending"
        conflict = [d["seq"] for d in all_dispatches] if len({d["payloadSha256"] for d in all_dispatches}) > 1 else []
        late = late_contradictions.get(nonce, [])
        late_confirmation = late_confirmations.get(nonce, [])
        untrusted = untrusted_contradictions.get(nonce, [])
        result["byNonce"][nonce] = {"status": status,
                                    "dispatchSeq": dispatch["seq"] if dispatch else None,
                                    "evidenceDeadline": dispatch["deadline"] if dispatch else None,
                                    # A fractional caller window gives a fractional bound; the ISO form
                                    # truncates to the millisecond, as Date.toISOString does.
                                    "effectiveDeadline": _ms_to_timestamp(int(deadline[0])) if deadline else None,
                                    "windowCapped": deadline[1] if deadline else False,
                                    "dispatchConflict": conflict,
                                    "lateContradiction": late,
                                    "lateConfirmation": late_confirmation,
                                    "untrustedContradiction": untrusted,
                                    "evidenceSeqs": evidence_seqs.get(nonce, [])}
        result["notReported" if status == "not_reported" else status].append(nonce)
        if conflict:
            result["dispatchConflicts"].append(nonce)
        if untrusted:
            result["untrustedContradicted"].append(nonce)
        if late:
            result["lateContradicted"].append(nonce)
        if late_confirmation:
            result["lateConfirmed"].append(nonce)
    return result
