"""Offline coverage for worker report and original transcript binding."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from cwo_core.worker_findings import (
    MAX_COMMAND_COUNT,
    MAX_EVIDENCE_EXCERPT_BYTES,
    MAX_REPORT_BYTES,
    FindingsReportError,
    validate_findings_report,
    verify_findings_receipt,
    verify_findings_wire_proofs,
)


def _command(call_id="call-first", command="rg -n example README.md", output="7:An example report.\n"):
    return {"call_id": call_id, "command": command, "exit_code": 0,
            "output_sha256": sha256(output.encode("utf-8")).hexdigest(), "excerpt": output}


def _finding(*rows, claim="The readme contains an example report."):
    evidence = [{key: value for key, value in row.items() if key != "exit_code"} for row in rows]
    return {"claim": claim, "confidence": "high", "evidence": evidence}


def _report(*findings):
    return json.dumps({"version": 1, "findings": findings}, ensure_ascii=False)


class WorkerFindingsTests(unittest.TestCase):
    def test_backed_and_unbacked_retained_with_exact_transcript(self):
        first = _command()
        second = _command("call-second", "rg -n guide README.md", "") | {"exit_code": 1}
        report = _report(_finding(first, second), _finding(claim="An assertion without observed evidence."))
        receipt = validate_findings_report(report, (first, second), command_budget=2)
        self.assertEqual(receipt["finding_statuses"], ["backed", "unbacked"])
        self.assertEqual(receipt["transcript"], [first, second])
        saved = json.dumps(receipt)
        first["exit_code"] = 19
        self.assertEqual(receipt["transcript"][0]["exit_code"], 0)
        verify_findings_receipt(json.loads(saved), command_budget=2)

    def test_canonical_digests_bind_order_exit_code_and_claim(self):
        first = _command()
        second = _command("call-second", "rg -n plan README.md", "2:An example plan.\n")
        text = _report(_finding(first))
        receipt = validate_findings_report(text, [first, second], command_budget=2)
        wrapped = "\n" + text + "\r\n"
        exact = validate_findings_report(wrapped.encode("utf-8"), [first, second], command_budget=2)
        self.assertEqual(receipt["report_sha256"], exact["report_sha256"])
        self.assertNotEqual(receipt["receipt_sha256"], exact["receipt_sha256"])
        self.assertEqual(exact["report_text"], wrapped)
        self.assertEqual(exact["report_bytes_sha256"], sha256(wrapped.encode("utf-8")).hexdigest())
        verify_findings_receipt(exact, command_budget=2)
        reordered = validate_findings_report(text, [second, first], command_budget=2)
        self.assertNotEqual(receipt["transcript_sha256"], reordered["transcript_sha256"])
        nonzero = validate_findings_report(text, [first | {"exit_code": 2}, second], command_budget=2)
        self.assertNotEqual(receipt["transcript_sha256"], nonzero["transcript_sha256"])
        revised = validate_findings_report(_report(_finding(first, claim="An example exists.")), [first, second],
                                          command_budget=2)
        self.assertNotEqual(receipt["report_sha256"], revised["report_sha256"])
        self.assertNotEqual(receipt["receipt_sha256"], revised["receipt_sha256"])

    def test_wrong_call_command_digest_and_excerpt_are_all_refused(self):
        observed = _command()
        for key, replacement in {"call_id": "call-missing", "command": "rg -n unrelated README.md",
                                 "output_sha256": "1" * 64, "excerpt": "Output the worker never saw."}.items():
            with self.subTest(key=key):
                report = _report(_finding(observed | {key: replacement}))
                with self.assertRaisesRegex(FindingsReportError, "does not match an observed command") as failure:
                    validate_findings_report(report, [observed], command_budget=1)
                self.assertNotIn(replacement, str(failure.exception))

    def test_actual_and_cited_commands_cannot_exceed_approval(self):
        first = _command()
        second = _command("call-second")
        with self.assertRaisesRegex(FindingsReportError, "transcript exceeds the approved command budget"):
            validate_findings_report(_report(_finding(first)), [first, second], command_budget=1)
        with self.assertRaisesRegex(FindingsReportError, "evidence.*within the approved command budget"):
            validate_findings_report(_report(_finding(first, second)), [first], command_budget=1)
        for invalid in (0, True, MAX_COMMAND_COUNT + 1):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(FindingsReportError, "budget is invalid"):
                validate_findings_report(_report(_finding(first)), [first], command_budget=invalid)

    def test_report_and_excerpt_limits_are_utf8_byte_limits(self):
        raw = _report().encode("utf-8").ljust(MAX_REPORT_BYTES, b" ")
        validate_findings_report(raw, [], command_budget=1)
        with self.assertRaisesRegex(FindingsReportError, "report exceeds its byte limit"):
            validate_findings_report(raw + b" ", [], command_budget=1)
        with self.assertRaisesRegex(FindingsReportError, "report exceeds its byte limit"):
            validate_findings_report("é" * MAX_REPORT_BYTES, [], command_budget=1)
        row = _command(output="é" * (MAX_EVIDENCE_EXCERPT_BYTES // 2 + 1))
        with self.assertRaisesRegex(FindingsReportError, "transcript row is invalid"):
            validate_findings_report(_report(), [row], command_budget=1)

    def test_refuses_malformed_report_without_disclosing_content(self):
        cases = (b"\xff", '{"version":1,"version":1,"findings":[]}',
                 '{"version":true,"findings":[]}', '{"version":1,"findings":NaN}',
                 _report(_finding() | {"confidence": 0.95}), _report(_finding() | {"status": "backed"}),
                 _report(_finding(claim="Terminal escape \x1b")), '[' * 2_000 + ']' * 2_000)
        for index, invalid in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(FindingsReportError):
                validate_findings_report(invalid, [], command_budget=1)

    def test_duplicate_calls_and_duplicate_citations_are_refused(self):
        first = _command()
        with self.assertRaisesRegex(FindingsReportError, "transcript repeats a call ID"):
            validate_findings_report(_report(_finding(first)), [first, first], command_budget=2)
        with self.assertRaisesRegex(FindingsReportError, "evidence repeats a command citation"):
            validate_findings_report(_report(_finding(first, first)), [first], command_budget=2)

    def test_screen_report_claim_and_uncited_transcript_text(self):
        screened_marker = "-----BEGIN PRIVATE KEY-----"
        for report, transcript in ((_report(_finding(claim=screened_marker)), []),
                                   (_report(), [_command(output=screened_marker)])):
            with self.assertRaisesRegex(FindingsReportError, "failed screening") as failure:
                validate_findings_report(report, transcript, command_budget=1)
            self.assertNotIn(screened_marker, str(failure.exception))

    def test_review_refuses_tampered_tags_budget_and_digests(self):
        row = _command()
        receipt = validate_findings_report(_report(_finding(row)), [row], command_budget=2)
        for field, value in (("finding_statuses", ["unbacked"]), ("command_budget", 1), ("version", True),
                             ("transcript_sha256", "0" * 64), ("report_sha256", "0" * 64),
                             ("receipt_sha256", "0" * 64), ("report_bytes_sha256", "0" * 64),
                             ("report_text", receipt["report_text"] + "\n")):
            with self.subTest(field=field), self.assertRaises(FindingsReportError):
                verify_findings_receipt(receipt | {field: value}, command_budget=2)
        changed = deepcopy(receipt)
        changed["transcript"][0]["exit_code"] = 1
        with self.assertRaisesRegex(FindingsReportError, "differs from its report or transcript"):
            verify_findings_receipt(changed, command_budget=2)

    def test_wire_proof_requires_exact_committed_command_order_and_typed_request_ids(self):
        command = {"call_id": "call-first", "tool": "exec_command", "request_id": 7,
                   "request_sha256": "a" * 64, "reply_sha256": "b" * 64, "completion_sha256": "c" * 64}
        poll = command | {"call_id": "call-readback", "tool": "write_stdin", "request_id": "7"}
        transcript = [_command()]
        verify_findings_wire_proofs([command, poll], transcript)
        for proofs in ([poll, command], [command, poll | {"request_id": 7}], [command | {"call_id": "call-forged"}],
                       [command | {"completion_sha256": "missing"}], [], [command | {"request_id": True}]):
            with self.assertRaises(FindingsReportError):
                verify_findings_wire_proofs(proofs, transcript)
