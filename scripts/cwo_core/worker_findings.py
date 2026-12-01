"""Validate findings reports against an original host command transcript."""

from __future__ import annotations

from hashlib import sha256
import re
from typing import Any, TypeGuard

from .frozen_protocol import canonical_json_bytes
from .native_authority import canonical_authority_sha256, is_sha256
from .outbound_screen import OutboundRefused, require_clean
from .policy_schema import strict_json_loads


FINDINGS_REPORT = "findings-report"
MAX_REPORT_BYTES = 16_384
MAX_COMMAND_COUNT = 12
MAX_COMMAND_BYTES = 1_024
MAX_OUTPUT_BYTES = 1_024
MAX_EVIDENCE_EXCERPT_BYTES = 512
MAX_FINDINGS = 32
MAX_CITATIONS_PER_FINDING = 8
MAX_FINDINGS_ASSESSMENT_BYTES = 16_384

_MAX_CLAIM_BYTES = 2_048
_CALL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_CONFIDENCE = ("low", "medium", "high")
_CITATION_FIELDS = frozenset({"call_id", "command", "output_sha256", "excerpt"})
_TRANSCRIPT_FIELDS = _CITATION_FIELDS | {"exit_code"}
_WIRE_DIGESTS = ("request_sha256", "reply_sha256", "completion_sha256")
_WIRE_FIELDS = frozenset({"call_id", "tool", "request_id", *_WIRE_DIGESTS})
_ASSESSMENT_FIELDS = frozenset({"material_false_claims", "unsupported_findings", "missing_items", "completeness_items"})


class FindingsReportError(ValueError):
    """A bounded refusal that withholds worker and transcript text."""


def _bounded_text(value: object, maximum: int, *, allow_empty: bool = False) -> TypeGuard[str]:
    if type(value) is not str or len(value) > maximum or _CONTROL.search(value):
        return False
    try:
        return (allow_empty or bool(value.strip())) and len(value.encode("utf-8")) <= maximum
    except UnicodeError:
        return False


def _checked_report_text(raw: str | bytes) -> str:
    if type(raw) not in (str, bytes):
        raise FindingsReportError("Findings report must be UTF-8 text.")
    if not 0 < len(raw) <= MAX_REPORT_BYTES:
        raise FindingsReportError("Findings report exceeds its byte limit or is empty.")
    try:
        data = raw.encode("utf-8") if isinstance(raw, str) else raw
        if len(data) > MAX_REPORT_BYTES:
            raise FindingsReportError("Findings report exceeds its byte limit.")
        return data.decode("utf-8")
    except UnicodeError:
        raise FindingsReportError("Findings report must be UTF-8 text.") from None


def _checked_transcript(transcript: object, command_budget: int, *, version: int) -> dict[str, dict[str, Any]]:
    if type(command_budget) is not int or not 1 <= command_budget <= MAX_COMMAND_COUNT:
        raise FindingsReportError("Findings command budget is invalid.")
    if type(transcript) is not list and type(transcript) is not tuple:
        raise FindingsReportError("Findings command transcript is invalid.")
    if len(transcript) > command_budget:
        raise FindingsReportError("Findings command transcript exceeds the approved command budget.")
    observed: dict[str, dict[str, Any]] = {}
    for row in transcript:
        _check_transcript_row(row, require_output=version == 2)
        call_id = row["call_id"]
        if call_id in observed:
            raise FindingsReportError("Findings command transcript repeats a call ID.")
        observed[call_id] = {key: value for key, value in row.items() if version == 2 or key != "output"}
    return observed


def _check_transcript_row(row: Any, *, require_output: bool) -> None:
    if type(row) is not dict or row.keys() - {"output"} != _TRANSCRIPT_FIELDS:
        raise FindingsReportError("Findings command transcript row is invalid.")
    call_id, exit_code = row["call_id"], row["exit_code"]
    if (type(call_id) is not str or _CALL_ID.fullmatch(call_id) is None
            or type(exit_code) is not int or not -(2**31) <= exit_code < 2**31
            or not _bounded_text(row["command"], MAX_COMMAND_BYTES)
            or not _bounded_text(row["excerpt"], MAX_EVIDENCE_EXCERPT_BYTES, allow_empty=True)
            or not is_sha256(row["output_sha256"])):
        raise FindingsReportError("Findings command transcript row is invalid.")
    if require_output or "output" in row:
        output = row.get("output")
        if not _bounded_text(output, MAX_OUTPUT_BYTES, allow_empty=True):
            raise FindingsReportError("Findings command transcript row is invalid.")
        data = output.encode("utf-8")
        if sha256(data).hexdigest() != row["output_sha256"] or _excerpt(data) != row["excerpt"]:
            raise FindingsReportError("Findings command transcript row is invalid.")


def _excerpt(output: bytes) -> str:
    return output[:MAX_EVIDENCE_EXCERPT_BYTES].decode("utf-8", "ignore")


def _check_exact_citations(citations: object, observed: dict[str, dict[str, Any]], command_budget: int) -> None:
    if type(citations) is not list or len(citations) > command_budget:
        raise FindingsReportError("Finding evidence must be a list within the approved command budget.")
    seen: set[str] = set()
    for citation in citations:
        if type(citation) is not dict or citation.keys() != _CITATION_FIELDS:
            raise FindingsReportError("Finding evidence citation is invalid.")
        call_id = citation["call_id"]
        if (type(call_id) is not str or call_id not in observed
                or any(citation[key] != observed[call_id][key] for key in _CITATION_FIELDS)):
            raise FindingsReportError("Finding evidence does not match an observed command.")
        if call_id in seen:
            raise FindingsReportError("Finding evidence repeats a command citation.")
        seen.add(call_id)


def _check_report(
    report: dict[str, Any], observed: dict[str, dict[str, Any]], command_budget: int, citation_cap: int,
) -> dict[str, Any]:
    findings = report["findings"]
    if type(findings) is not list or len(findings) > MAX_FINDINGS:
        raise FindingsReportError("Findings report requires a bounded list of findings.")
    normalized = []
    references: dict[str | int, dict[str, Any]] = dict(observed.items())
    references.update(enumerate(observed.values(), 1))
    for finding in findings:
        if (type(finding) is not dict or finding.keys() != {"claim", "confidence", "evidence"}
                or not _bounded_text(finding["claim"], _MAX_CLAIM_BYTES)
                or type(finding["confidence"]) is not str or finding["confidence"] not in _CONFIDENCE):
            raise FindingsReportError("Finding claim or confidence is invalid.")
        if report["version"] == 1:
            _check_exact_citations(finding["evidence"], observed, command_budget)
        else:
            finding = finding | _attach_citations(finding["evidence"], references, citation_cap)
        normalized.append(finding)
    return dict(report, findings=normalized)


def _attach_citations(references: object, commands: dict[str | int, dict[str, Any]], citation_cap: int) -> dict[str, Any]:
    if type(references) is not list:
        return {"evidence": [], "evidence_reason": "citation-invalid"}
    if len(references) > citation_cap:
        return {"evidence": [], "evidence_reason": "citation-cap"}
    evidence = []
    for reference in references:
        if type(reference) is not dict or not _bounded_text(reference.get("quote"), MAX_REPORT_BYTES, allow_empty=True):
            return {"evidence": [], "evidence_reason": "citation-invalid"}
        if reference.keys() == {"call_id", "quote"} and _bounded_text(reference["call_id"], 128):
            row = commands.get(reference["call_id"])
        elif reference.keys() == {"sequence", "quote"} and type(reference["sequence"]) is int:
            row = commands.get(reference["sequence"])
        else:
            return {"evidence": [], "evidence_reason": "citation-invalid"}
        if row is not None and (excerpt := _matched_excerpt(row["output"], reference["quote"])) is not None:
            evidence.append({key: row[key] for key in _CITATION_FIELDS} | {"excerpt": excerpt})
    return {"evidence": evidence if len(evidence) == len(references) else []}


def _matched_excerpt(output: str, quote: str) -> str | None:
    if not quote.strip() and quote != output:
        return None
    start = output.find(quote)
    if start == -1:
        pattern = r"\s+".join(re.escape(word) for word in quote.split())
        match = re.search(pattern, output)
        if match is None:
            return None
        start = match.start()
    return _excerpt(output[start:].encode("utf-8"))


def validate_findings_report(report: str | bytes, transcript: object, *, command_budget: int) -> dict[str, Any]:
    """Bind the worker report and attach verified host evidence for each finding."""
    return _validate_findings_report(report, transcript, command_budget, MAX_CITATIONS_PER_FINDING)


def _validate_findings_report(report: str | bytes, transcript: object, command_budget: int, citation_cap: int) -> dict[str, Any]:
    text = _checked_report_text(report)
    try:
        parsed = strict_json_loads(text)
        report_bytes = canonical_json_bytes(parsed)
    except (ValueError, RecursionError):
        raise FindingsReportError("Findings report requires one strict JSON object.") from None
    version = parsed.get("version") if type(parsed) is dict else None
    if type(version) is not int or version not in (1, 2) or parsed.keys() != {"version", "findings"}:
        raise FindingsReportError("Findings report requires a version 1 or 2 object.")
    observed = _checked_transcript(transcript, command_budget, version=version)
    normalized = _check_report(parsed, observed, command_budget, citation_cap)
    if len(report_bytes) > MAX_REPORT_BYTES:
        raise FindingsReportError("Findings report exceeds its byte limit.")
    rows = list(observed.values())
    receipt = {"type": "cwo-findings-report-receipt", "version": version, "command_budget": command_budget,
               "report": normalized, "transcript": rows,
               "finding_statuses": ["backed" if row["evidence"] else "unbacked" for row in normalized["findings"]],
               "report_sha256": sha256(report_bytes).hexdigest(), "report_bytes_sha256": sha256(text.encode("utf-8")).hexdigest(),
               "transcript_sha256": canonical_authority_sha256(rows)}
    try:
        if version == 2:
            require_clean(report_bytes, surface="original findings report", content_type="application/json")
        require_clean(canonical_json_bytes(receipt), surface="findings report and transcript", content_type="application/json")
    except OutboundRefused:
        raise FindingsReportError("Findings report or transcript failed screening.") from None
    receipt["report_text"] = text
    return {**receipt, "receipt_sha256": sha256(canonical_json_bytes(receipt)).hexdigest()}


def verify_findings_receipt(receipt: object, *, command_budget: int) -> None:
    """Recheck the budget and digests of a receipt whose original custody the caller pins."""
    if type(receipt) is not dict or type(receipt.get("report_text")) is not str or "transcript" not in receipt:
        raise FindingsReportError("Findings receipt fields are invalid.")
    text, transcript = receipt["report_text"], receipt["transcript"]
    expected = validate_findings_report(text, transcript, command_budget=command_budget)
    if receipt != expected and command_budget > MAX_CITATIONS_PER_FINDING and any(
            row.get("evidence_reason") == "citation-cap" for row in expected["report"]["findings"]):
        historical = _validate_findings_report(text, transcript, command_budget, command_budget)
        if all("evidence_reason" not in row for row in historical["report"]["findings"]):
            expected = historical
    if receipt != expected or canonical_json_bytes(receipt) != canonical_json_bytes(expected):
        raise FindingsReportError("Findings receipt differs from its report or transcript.")


def _assessment_numbers(assessment: dict[str, Any], field: str, count: int) -> set[int]:
    values = assessment.get(field, [])
    if (type(values) is not list or len(values) > count
            or any(type(value) is not int or not 1 <= value <= count for value in values)
            or len(set(values)) != len(values)):
        raise FindingsReportError("Findings assessment requires unique, one-based report finding numbers.")
    return set(values)


def _missing_gaps(assessment: dict[str, Any], field: str, kind: str) -> list[dict[str, Any]]:
    values = assessment.get(field, [])
    if (type(values) is not list or len(values) > MAX_FINDINGS
            or not all(_bounded_text(value, _MAX_CLAIM_BYTES) for value in values)
            or len(set(values)) != len(values)):
        raise FindingsReportError("Findings assessment requires bounded, distinct gap descriptions.")
    return [{"kind": kind, "item": value} for value in values]


def assess_findings(receipt: dict[str, Any], assessment: object, *, backed_target_percent: int) -> dict[str, Any]:
    """Count evidence in a verified host receipt and apply the architect's adjudication."""
    if assessment is None:
        assessment = {}
    if type(assessment) is not dict or assessment.keys() - _ASSESSMENT_FIELDS:
        raise FindingsReportError("Findings assessment fields are invalid.")
    findings = receipt["report"]["findings"]
    reported = len(findings)
    false_claims = _assessment_numbers(assessment, "material_false_claims", reported)
    unsupported = _assessment_numbers(assessment, "unsupported_findings", reported) | false_claims
    missing = _missing_gaps(assessment, "missing_items", "missing")
    completeness = _missing_gaps(assessment, "completeness_items", "completeness")
    raw = canonical_json_bytes(assessment)
    if len(raw) > MAX_FINDINGS_ASSESSMENT_BYTES:
        raise FindingsReportError("Findings assessment exceeds its byte limit.")
    try:
        require_clean(raw, surface="architect findings assessment", content_type="application/json")
    except OutboundRefused:
        raise FindingsReportError("Findings assessment failed screening.") from None
    unbacked = [{"kind": "unbacked", "finding_number": number, "item": finding["claim"]}
                for number, finding in enumerate(findings, 1)
                if number in unsupported or not finding["evidence"]]
    backed = reported - len(unbacked)
    return {"reported_facts": reported, "backed_facts": backed,
            "backed_fraction": backed / reported if reported else None,
            "backed_target_percent": backed_target_percent,
            "meets_backed_target": bool(reported) and 100 * backed >= backed_target_percent * reported,
            "material_false_claims": sorted(false_claims), "gaps": [*unbacked, *missing, *completeness]}


def _wire_proof_ids(proof: Any) -> tuple[str, tuple[type, int | str]]:
    from .protocol_frames import PreparationError, request_id_key

    if type(proof) is not dict or proof.keys() != _WIRE_FIELDS:
        raise FindingsReportError("Findings wire proof fields are invalid.")
    call_id = proof["call_id"]
    if (type(call_id) is not str or _CALL_ID.fullmatch(call_id) is None
            or proof["tool"] not in ("exec_command", "write_stdin")
            or not all(is_sha256(proof[key]) for key in _WIRE_DIGESTS)):
        raise FindingsReportError("Findings wire proof fields are invalid.")
    request_id = proof["request_id"]
    if type(request_id) is str and not _bounded_text(request_id, 1024):
        raise FindingsReportError("Findings wire proof request identity is invalid.")
    try:
        return call_id, request_id_key(request_id)
    except PreparationError:
        raise FindingsReportError("Findings wire proof request identity is invalid.") from None


def verify_findings_wire_proofs(proofs: object, transcript: list[dict[str, Any]]) -> None:
    """Verify that the original committed wire evidence covers the ordered command transcript."""
    if type(proofs) is not list or len(proofs) > 2 * len(transcript):
        raise FindingsReportError("Findings wire proof count does not match the command transcript.")
    calls, requests, commands = set(), set(), []
    polls = 0
    for proof in proofs:
        call, request = _wire_proof_ids(proof)
        if call in calls or request in requests:
            raise FindingsReportError("Findings wire proof repeats an original identity.")
        calls.add(call)
        requests.add(request)
        if proof["tool"] == "exec_command":
            commands.append(call)
        else:
            polls += 1
            if polls > len(commands):
                raise FindingsReportError("Findings wire proof contains an unmatched poll.")
    if commands != [row["call_id"] for row in transcript]:
        raise FindingsReportError("Findings wire proof order or command identity differs from its transcript.")
    try:
        require_clean(canonical_json_bytes({"wire_proofs": proofs}), surface="findings command wire evidence",
                      content_type="application/json")
    except (OutboundRefused, UnicodeError):
        raise FindingsReportError("Findings command wire evidence failed screening.") from None
