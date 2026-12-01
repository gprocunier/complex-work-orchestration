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
    MAX_FINDINGS,
    MAX_OUTPUT_BYTES,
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


def _report(*findings, version=1):
    return json.dumps({"version": version, "findings": findings}, ensure_ascii=False)


def _observation(output="The host observed a result.\n", **arguments):
    excerpt = output.encode("utf-8")[:MAX_EVIDENCE_EXCERPT_BYTES].decode("utf-8", "ignore")
    return _command(output=output, **arguments) | {"output": output, "excerpt": excerpt}


def _referenced_finding(*references):
    return _finding() | {"evidence": list(references)}


class WorkerFindingsTests(unittest.TestCase):
    def test_host_attaches_original_evidence_by_call_id_and_command_sequence(self):
        first = _observation()
        second = _observation("Another result.\n", call_id="call-second")
        worker_findings = (
            _referenced_finding({"call_id": "call-first", "quote": "The host observed a result."}),
            _referenced_finding({"sequence": 2, "quote": "Another result."}),
        )
        text = _report(*worker_findings, version=2)
        receipt = validate_findings_report(text, [first, second], command_budget=2)
        self.assertEqual(receipt["version"], 2)
        self.assertEqual(receipt["report"]["version"], 2)
        self.assertEqual(receipt["finding_statuses"], ["backed", "backed"])
        self.assertEqual(receipt["transcript"], [first, second])
        for finding, original in zip(receipt["report"]["findings"], [first, second], strict=True):
            self.assertEqual(finding["evidence"],
                             [{key: original[key] for key in ("call_id", "command", "output_sha256", "excerpt")}])
        raw_report = json.dumps(json.loads(text), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.assertEqual(receipt["report_sha256"], sha256(raw_report.encode()).hexdigest())
        self.assertEqual(receipt["report_text"], text)
        self.assertEqual(receipt["report_bytes_sha256"], sha256(text.encode()).hexdigest())
        verify_findings_receipt(json.loads(json.dumps(receipt)), command_budget=2)

    def test_missing_or_mismatched_references_leave_the_finding_unbacked(self):
        observed = _observation()
        valid = {"call_id": "call-first", "quote": "observed a result"}
        miss = {"call_id": "call-first", "quote": "The host observed a RESULT."}
        text = _report(
            _referenced_finding({"call_id": "missing", "quote": "observed a result"}),
            _referenced_finding({"sequence": 2, "quote": "observed a result"}),
            _referenced_finding(miss),
            _referenced_finding(valid, miss),
            _referenced_finding(),
            _referenced_finding(valid),
            version=2,
        )
        receipt = validate_findings_report(text, [observed], command_budget=2)
        self.assertEqual(receipt["finding_statuses"], ["unbacked"] * 5 + ["backed"])
        self.assertEqual([row["evidence"] for row in receipt["report"]["findings"][:5]], [[]] * 5)
        verify_findings_receipt(receipt, command_budget=2)

    def test_host_excerpt_is_bounded_even_when_the_quote_is_longer(self):
        quote = "résumé " * 65 + "last entry"
        output = "prefix line\n" * 30 + quote + "\n"
        observed = _observation(output)
        text = _report(_referenced_finding({"sequence": 1, "quote": quote}), version=2)
        receipt = validate_findings_report(text, [observed], command_budget=1)
        self.assertEqual(receipt["finding_statuses"], ["backed"])
        evidence, = receipt["report"]["findings"][0]["evidence"]
        self.assertEqual(evidence["excerpt"],
                         (quote + "\n").encode()[:MAX_EVIDENCE_EXCERPT_BYTES].decode("utf-8", "ignore"))
        self.assertEqual(evidence["output_sha256"], sha256(output.encode()).hexdigest())
        verify_findings_receipt(receipt, command_budget=1)

    def test_version_two_isolates_invalid_citations(self):
        row = _observation()
        valid = {"sequence": 1, "quote": "observed"}
        for evidence in ([valid, {"sequence": True, "quote": "observed"}],
                         [{"sequence": 1, "call_id": "call-first", "quote": "observed"}],
                         [{"call_id": "call-first", "quote": 42}], [None], valid, None):
            with self.subTest(evidence=evidence):
                text = _report(_finding() | {"evidence": evidence}, _referenced_finding(valid), version=2)
                receipt = validate_findings_report(text, [row], command_budget=2)
                self.assertEqual(receipt["finding_statuses"], ["unbacked", "backed"])
                isolated, backed = receipt["report"]["findings"]
                self.assertEqual(isolated["evidence"], [])
                self.assertEqual(isolated["evidence_reason"], "citation-invalid")
                self.assertNotIn("evidence_reason", backed)
                verify_findings_receipt(receipt, command_budget=2)

    def test_version_two_caps_each_finding_independently_of_command_budget(self):
        lines = [f"Line {number}.\n" for number in range(9)]
        row = _observation("".join(lines))
        references = [{"call_id": row["call_id"], "quote": line.strip()} for line in lines]
        text = _report(_referenced_finding(*references), _referenced_finding(*references[:8]), version=2)
        for budget in (1, 9):
            with self.subTest(budget=budget):
                receipt = validate_findings_report(text, [row], command_budget=budget)
                self.assertEqual(receipt["finding_statuses"], ["unbacked", "backed"])
                over_cap, at_cap = receipt["report"]["findings"]
                self.assertEqual(over_cap["evidence"], [])
                self.assertEqual(over_cap["evidence_reason"], "citation-cap")
                self.assertEqual([entry["excerpt"] for entry in at_cap["evidence"]],
                                 ["".join(lines[number:]) for number in range(8)])
                verify_findings_receipt(receipt, command_budget=budget)
                over_cap["evidence_reason"] = "citation-invalid"
                with self.assertRaisesRegex(FindingsReportError, "differs from its report or transcript"):
                    verify_findings_receipt(receipt, command_budget=budget)

    def test_version_two_verifies_historical_receipts_above_the_new_cap(self):
        row = _observation()
        reference = {"sequence": 1, "quote": "observed"}
        historical = validate_findings_report(_report(_referenced_finding(reference), version=2),
                                              [row], command_budget=9)
        historical["report"]["findings"][0]["evidence"] *= 9
        text = _report(_referenced_finding(*[reference] * 9), version=2)
        compact = {"ensure_ascii": False, "sort_keys": True, "separators": (",", ":")}
        historical.update(report_text=text, report_bytes_sha256=sha256(text.encode()).hexdigest(),
                          report_sha256=sha256(json.dumps(json.loads(text), **compact).encode()).hexdigest())
        del historical["receipt_sha256"]
        historical["receipt_sha256"] = sha256(json.dumps(historical, **compact).encode()).hexdigest()
        verify_findings_receipt(historical, command_budget=9)
        with self.assertRaises(FindingsReportError):
            verify_findings_receipt(historical, command_budget=8)

    def test_version_two_rejects_joined_nonadjacent_output(self):
        row = _observation("First fact.\nOther text.\nSecond fact.\n")
        text = _report(_referenced_finding({"sequence": 1, "quote": "First fact.\nSecond fact."}), version=2)
        receipt = validate_findings_report(text, [row], command_budget=1)
        self.assertEqual(receipt["finding_statuses"], ["unbacked"])
        self.assertEqual(receipt["report"]["findings"][0]["evidence"], [])

    def test_blank_quotes_match_only_the_exact_complete_blank_output(self):
        rows = [_observation(""), _observation("\n\t", call_id="call-second"),
                _observation(" \nResult", call_id="call-third")]
        for sequence, quote, expected in ((1, "", "backed"), (2, "\n\t", "backed"), (2, "", "unbacked"),
                                          (3, "", "unbacked"), (3, " ", "unbacked")):
            with self.subTest(sequence=sequence, quote=quote):
                report = _report(_referenced_finding({"sequence": sequence, "quote": quote}), version=2)
                receipt = validate_findings_report(report, rows, command_budget=3)
                self.assertEqual(receipt["finding_statuses"], [expected])
                if expected == "backed":
                    evidence, = receipt["report"]["findings"][0]["evidence"]
                    self.assertEqual(evidence["excerpt"], quote)
                verify_findings_receipt(receipt, command_budget=3)

    def test_normalized_whitespace_matches_the_original_bytes_beyond_the_prefix(self):
        value = "The observed\n\t value is 42."
        row = _observation("Unrelated line.\n" * 34 + value + "\n")
        text = _report(_referenced_finding({"call_id": row["call_id"], "quote": "The observed value is 42."}), version=2)
        receipt = validate_findings_report(text, [row], command_budget=1)
        self.assertEqual(receipt["finding_statuses"], ["backed"])
        evidence, = receipt["report"]["findings"][0]["evidence"]
        self.assertEqual(evidence["excerpt"], value + "\n")
        self.assertNotIn(value, row["excerpt"])

    def test_version_one_still_emits_the_exact_legacy_receipt_with_full_wire_rows(self):
        full = _observation()
        legacy = {key: value for key, value in full.items() if key != "output"}
        text = _report(_finding(legacy))
        historical = validate_findings_report(text, [legacy], command_budget=1)
        self.assertEqual(validate_findings_report(text, [full], command_budget=1), historical)
        self.assertEqual(historical["version"], 1)
        verify_findings_receipt(historical, command_budget=1)

    def test_version_two_validates_and_binds_original_full_output(self):
        row = _observation()
        text = _report(_referenced_finding({"sequence": 1, "quote": "observed"}), version=2)
        invalid_rows = ({key: value for key, value in row.items() if key != "output"},
                        row | {"output": "Changed output"},
                        row | {"excerpt": "Changed excerpt"},
                        _observation("é" * (MAX_OUTPUT_BYTES // 2 + 1)))
        for invalid in invalid_rows:
            with self.assertRaisesRegex(FindingsReportError, "transcript row is invalid"):
                validate_findings_report(text, [invalid], command_budget=1)
        receipt = validate_findings_report(text, [row], command_budget=1)
        change = deepcopy(receipt)
        change["report"]["findings"][0]["evidence"][0]["excerpt"] = "Changed host excerpt."
        with self.assertRaisesRegex(FindingsReportError, "differs from its report or transcript"):
            verify_findings_receipt(change, command_budget=1)

    def test_version_two_screens_uncited_full_output_and_unattached_worker_quotes(self):
        marker = "-----BEGIN PRIVATE KEY-----"
        text = _report(_referenced_finding({"call_id": "missing", "quote": marker}), version=2)
        invalid = _report(_finding() | {"evidence": {"invalid": marker}}, version=2)
        over_cap = _report(_referenced_finding(*[{"sequence": 1, "quote": marker}] * 9), version=2)
        for report, transcript in ((text, []), (invalid, []), (over_cap, []),
                                   (_report(version=2), [_observation("Preface line.\n" * 41 + marker)])):
            with self.assertRaisesRegex(FindingsReportError, "failed screening") as failure:
                validate_findings_report(report, transcript, command_budget=1)
            self.assertNotIn(marker, str(failure.exception))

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
                 '{"version":2,"findings":[]} {"version":2,"findings":[]}',
                 _report(version=3), _report(*[_finding()] * (MAX_FINDINGS + 1), version=2),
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
