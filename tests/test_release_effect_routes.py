"""Small functioning EXAMPLE release; no real candidate acceptance is authored."""
import ast
import copy
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT)]
from cwo_core import release_effect_routes as R


class ReleaseEffectRoutesTests(unittest.TestCase):
    def example(self, compact=False, admission="guarded-effect"):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name) / "evidence"
        root, output = directory / "EXAMPLE-source", directory / "EXAMPLE-evidence"
        for relative in ("scripts", "tests", "policy"):
            (root / relative).mkdir(parents=True)
        (root / "scripts/__init__.py").write_text("")
        (root / "tests/__init__.py").write_text("")
        (root / "scripts/example.py").write_text(
            "def run(allowed, effects):\n"
            "    if not allowed:\n"
            "        raise ValueError('EXAMPLE held')\n"
            "    effects.append('EXAMPLE send')\n")
        test_id = "tests.test_example.ExampleTests.test_zero_and_positive"
        (root / "tests/test_example.py").write_text(
            "import unittest\nfrom scripts.example import run\n"
            "class ExampleTests(unittest.TestCase):\n"
            "    def test_zero_and_positive(self):\n"
            "        \"\"\"EXAMPLE zero and matched positive.\"\"\"\n"
            "        effects = []\n"
            "        with self.assertRaises(ValueError):\n"
            "            run(False, effects)\n"
            "        self.assertEqual(effects, [])\n"
            "        run(True, effects)\n"
            "        self.assertEqual(effects, ['EXAMPLE send'])\n")
        files, contents = R.source(root)
        entry, _text = R.body(contents, {"path": "scripts/example.py", "symbol": "run"})
        witness, _text = R.body(contents, {"path": "tests/test_example.py", "symbol": "ExampleTests.test_zero_and_positive"})
        route = {"id": "EXAMPLE-send", "entrypoint": entry, "effect": "append to disposable list",
                 "gates": [{"path": "scripts/example.py", "line": 2, "text": "if not allowed:"}],
                 "effect_points": [{"path": "scripts/example.py", "line": 4, "text": "effects.append('EXAMPLE send')"}],
                 "authority": "EXAMPLE fixture Boolean only", "earlier_effects": "none",
                 "trace_files": ["scripts/example.py"],
                 "witnesses": [{"test_id": test_id, "body": witness,
                                "assertion": "self.assertEqual(effects, [])",
                                "positive": "self.assertEqual(effects, ['EXAMPLE send'])"}],
                 "manual_review": {"status": "external-review-required", "conclusion": "EXAMPLE explicit direct call",
                                   "limits": "EXAMPLE fixture only; no actual author approval"}}
        route["admission"] = admission
        if admission != "guarded-effect":
            route["gates"] = []
            route["witnesses"][0]["kind"] = "operator-contract"
        value = {"schema": "compact-release-routes-v1", "routes": [route], "source_bindings": files,
                 "primitive_coverage": {"schema": "bounded-primitives-v1", "hits": [], "exclusions": {}}}
        if compact:
            value = self.compact_example(value)
        (root / R.INVENTORY).write_bytes(R.inventory_bytes(value))
        index = R.write_trace(root, output)
        # A real harmless fixture method executes both its refusal and positive.
        result = subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", test_id], cwd=root,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout.decode())
        (output / "EXAMPLE.log").write_bytes(result.stdout)
        receipt = {"status": "complete", "returncode": result.returncode, "log_sha256": R.digest(result.stdout)}
        (output / "EXAMPLE-receipt.json").write_bytes(R.encoded(receipt))
        artifact = lambda name: {"path": name, "sha256": R.digest((output / name).read_bytes())}
        observation = {"body_sha256": witness["sha256"], "source_sha256": index["source_sha256"],
                       "semantic_review": R.WITNESS_SEMANTICS[route["witnesses"][0].get("kind", "zero-effect-refusal")],
                       "receipt": artifact("EXAMPLE-receipt.json"), "log": artifact("EXAMPLE.log")}
        review = {"schema": "release-route-review-v1", "role": "independent-reviewer", "reviewer": "EXAMPLE-fixture",
                  "verdict": "ACCEPT", **{key: index[key] for key in ("source_sha256", "inventory_sha256", "trace_sha256")},
                  "decisions": {route["id"]: {"verdict": "ACCEPT", "conclusion": "EXAMPLE-only exercised both paths",
                      "decision_sha256": json.loads((output / "trace.json").read_bytes())["routes"][0]["decision_sha256"],
                      "observations": {test_id: observation}}}}
        return root, output, review

    def compact_example(self, value):
        route = copy.deepcopy(value["routes"][0])
        witness = route.pop("witnesses")[0]
        witness["body"] = "test"
        route.update(entrypoint="entry", gates=["gate"] if route["gates"] else [], witnesses=["pair"],
                     effect_points=["effect"], ordering="EXAMPLE direct call", limits="EXAMPLE only", manual_decisions=[])
        route.pop("id")
        return {**value, "point_files": ["scripts/example.py", "tests/test_example.py"],
                "points": {"entry": [0, "run", 1, value["routes"][0]["entrypoint"]["sha256"]],
                           "gate": [0, 2, "if not allowed:"], "effect": [0, 4, "effects.append('EXAMPLE send')"],
                           "test": [1, "ExampleTests.test_zero_and_positive", 4,
                                    value["routes"][0]["witnesses"][0]["body"]["sha256"]]},
                "contracts": {"EXAMPLE": route}, "witnesses": {"pair": witness}, "manual_decisions": {},
                "routes": [{"id": "EXAMPLE-send", "contract": "EXAMPLE", "entrypoint": "entry"}]}

    def select(self, root, output, review):
        raw = R.encoded(review)
        (output / "EXAMPLE-review.json").write_bytes(raw)
        return R.check(root, output, "EXAMPLE-review.json", R.digest(raw))

    def test_registered_pipe_keeps_actual_release_declarations_unambiguous(self):
        for path, symbol in (
            ("scripts/cwo_core/supervision/transport/protocol_pipes.py", "ProtocolPipeChild"),
            ("scripts/cwo_core/supervision/registered_containment.py", "RetainedNamespace.launch"),
            ("scripts/cwo_core/supervision/transport/app_server.py", "_RegisteredServer.request"),
        ):
            with self.subTest(path=path, symbol=symbol):
                point, text = R.body({path: (ROOT / path).read_bytes()}, {"path": path, "symbol": symbol})
                self.assertEqual((point["path"], point["symbol"]), (path, symbol))
                self.assertTrue(text.strip())

    def test_example_positive_and_missing_review_refuse_without_effects(self):
        root, output, review = self.example()
        result = self.select(root, output, review)
        self.assertTrue(result["complete_effect_trace"], "functioning selected EXAMPLE must complete")
        self.assertFalse(result["f8_complete"])
        with self.assertRaises(R.Refused, msg="missing independent selection must refuse"):
            R.check(root, output)
        command = [sys.executable, "-B", str(ROOT / "scripts/check_release_effect_routes.py"),
                   "--root", str(root), "--evidence-dir", str(output)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, "unselected CLI must refuse")
        self.assertFalse(json.loads(result.stdout)["complete_effect_trace"])
        raw = (output / "EXAMPLE-review.json").read_bytes()
        result = subprocess.run(command + ["--review", "EXAMPLE-review.json", "--review-sha256", R.digest(raw)],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(json.loads(result.stdout)["complete_effect_trace"])
        self.assertEqual(sorted(path.name for path in root.iterdir()), ["policy", "scripts", "tests"])
        for admission in ("guarded-effect", "manual-program"):
            with self.subTest(compact_table_admission=admission):
                root, output, review = self.example(compact=True, admission=admission)
                self.assertTrue(self.select(root, output, review)["complete_effect_trace"],
                                "explicit EXAMPLE compact/manual contract must function")

    def test_stale_source_inventory_modes_and_trace_refuse(self):
        root, output, review = self.example()
        source = root / "scripts/example.py"
        original, mode = source.read_bytes(), source.stat().st_mode & 0o777
        self.assertTrue(self.select(root, output, review)["complete_effect_trace"])
        for row in ("bytes", "mode", "extra", "inventory", "trace", "index"):
            with self.subTest(row=row):
                path = {"inventory": root / R.INVENTORY, "trace": output / "trace.json",
                        "index": output / "index.json"}.get(row, source)
                before = path.read_bytes()
                if row == "mode":
                    source.chmod(mode ^ 0o100)
                elif row == "extra":
                    (root / "scripts/extra.py").write_text("call = lambda: None\n")
                else:
                    path.write_bytes(before + b"\n")
                with self.assertRaises(R.Refused, msg=f"{row} stale evidence admitted"):
                    self.select(root, output, review)
                if row == "mode":
                    with self.assertRaises(R.Refused, msg="stale inventory mode admitted by fresh generation"):
                        R.trace(root)
                path.write_bytes(before)
                source.chmod(mode)
                (root / "scripts/extra.py").unlink(missing_ok=True)
        self.assertEqual(source.read_bytes(), original)
        # Keep review/index coherent with a same-size incorrect lexical edge.
        # Only comparison with the freshly generated trace can reject this.
        current = json.loads((output / "trace.json").read_bytes())
        changed = copy.deepcopy(current)
        changed["sites"][0][-1] = "0" * 64
        raw = R.encoded(changed) + b"\n"
        (output / "trace.json").write_bytes(raw)
        (output / "index.json").write_bytes(R.encoded(R._index(current, raw)) + b"\n")
        review["trace_sha256"] = R.digest(raw)
        with self.assertRaises(R.Refused, msg="coherently indexed unrelated lexical edge admitted"):
            self.select(root, output, review)

    def test_unrelated_review_test_receipt_and_manual_decisions_refuse(self):
        root, output, review = self.example()
        route = review["decisions"]["EXAMPLE-send"]
        test_id = next(iter(route["observations"]))
        changes = {
            "rejected": lambda x: x.update(verdict="REJECT"),
            "author": lambda x: x.update(role="author"),
            "source": lambda x: x.update(source_sha256="0" * 64),
            "inventory": lambda x: x.update(inventory_sha256="0" * 64),
            "trace": lambda x: x.update(trace_sha256="0" * 64),
            "missing-route": lambda x: x["decisions"].clear(),
            "mismapped-route": lambda x: x["decisions"]["EXAMPLE-send"].update(decision_sha256="0" * 64),
            "unreviewed": lambda x: x["decisions"]["EXAMPLE-send"].update(verdict="PENDING"),
            "missing-observation": lambda x: x["decisions"]["EXAMPLE-send"]["observations"].clear(),
            "body": lambda x: x["decisions"]["EXAMPLE-send"]["observations"][test_id].update(body_sha256="0" * 64),
            "observed-source": lambda x: x["decisions"]["EXAMPLE-send"]["observations"][test_id].update(source_sha256="0" * 64),
            "extra-observation": lambda x: x["decisions"]["EXAMPLE-send"]["observations"].update({"tests.unrelated": {}}),
        }
        self.assertTrue(self.select(root, output, review)["complete_effect_trace"])
        for name, change in changes.items():
            with self.subTest(row=name):
                value = copy.deepcopy(review)
                change(value)
                with self.assertRaises(R.Refused, msg=f"{name} unrelated selection admitted"):
                    self.select(root, output, value)
        for name in ("EXAMPLE.log", "EXAMPLE-receipt.json"):
            with self.subTest(row=name):
                original = (output / name).read_bytes()
                (output / name).write_bytes(original + b"\n")
                with self.assertRaises(R.Refused, msg="changed raw evidence admitted"):
                    self.select(root, output, review)
                (output / name).write_bytes(original)
        log_before = (output / "EXAMPLE.log").read_bytes()
        receipt_before = (output / "EXAMPLE-receipt.json").read_bytes()
        for name in ("failed-receipt", "unrelated-pass-line"):
            with self.subTest(row=name):
                observed = copy.deepcopy(review)
                record = json.loads(receipt_before)
                if name == "failed-receipt":
                    record["returncode"] = 1
                else:
                    raw = log_before.replace(test_id.encode(), (test_id + "_unrelated").encode())
                    (output / "EXAMPLE.log").write_bytes(raw)
                    record["log_sha256"] = R.digest(raw)
                (output / "EXAMPLE-receipt.json").write_bytes(R.encoded(record))
                row = observed["decisions"]["EXAMPLE-send"]["observations"][test_id]
                for key, path in (("receipt", "EXAMPLE-receipt.json"), ("log", "EXAMPLE.log")):
                    row[key]["sha256"] = R.digest((output / path).read_bytes())
                with self.assertRaises(R.Refused, msg=f"{name} wrong execution evidence admitted"):
                    self.select(root, output, observed)
                (output / "EXAMPLE.log").write_bytes(log_before)
                (output / "EXAMPLE-receipt.json").write_bytes(receipt_before)

    def test_current_body_assertion_locations_and_custody_refuse(self):
        root, output, review = self.example()
        inventory = root / R.INVENTORY
        original = inventory.read_bytes()
        value = json.loads(original)
        changes = {
            "body": lambda x: x["routes"][0]["entrypoint"].update(sha256="0" * 64),
            "entry-is-test": lambda x: x["routes"][0].update(entrypoint=copy.deepcopy(x["routes"][0]["witnesses"][0]["body"])),
            "gate": lambda x: x["routes"][0]["gates"][0].update(line=3),
            "test": lambda x: x["routes"][0]["witnesses"][0].update(test_id="tests.unrelated.test_other"),
            "witness-body": lambda x: x["routes"][0]["witnesses"][0]["body"].update(sha256="0" * 64),
            "assertion": lambda x: x["routes"][0]["witnesses"][0].update(assertion="self.assertEqual(unrelated, 0)"),
            "empty-assertion": lambda x: x["routes"][0]["witnesses"][0].update(assertion=""),
            "empty-positive": lambda x: x["routes"][0]["witnesses"][0].update(positive=""),
            "manual": lambda x: x["routes"][0]["manual_review"].update(status="author-approved"),
            "binding": lambda x: x["source_bindings"].pop("scripts/example.py"),
            "duplicate": lambda x: x["routes"].append(copy.deepcopy(x["routes"][0])),
            "missing-gates": lambda x: x["routes"][0].update(gates=[]),
            "unknown-admission": lambda x: x["routes"][0].update(admission="invented"),
            "wrong-witness-kind": lambda x: x["routes"][0]["witnesses"][0].update(kind="operator-contract"),
            "unknown-witness-kind": lambda x: x["routes"][0]["witnesses"][0].update(kind="invented"),
            "helper-body": lambda x: x["routes"][0]["witnesses"][0].update(support=[{
                **x["routes"][0]["witnesses"][0]["body"], "sha256": "0" * 64}]),
        }
        for name, change in changes.items():
            with self.subTest(row=name):
                changed = copy.deepcopy(value)
                change(changed)
                inventory.write_bytes(R.inventory_bytes(changed))
                with self.assertRaises(R.Refused, msg=f"{name} invalid route admitted"):
                    R.trace(root)
        inventory.write_bytes(original)
        self.assertTrue(self.select(root, output, review)["complete_effect_trace"])
        table_root, table_output, table_review = self.example(compact=True)
        self.assertTrue(self.select(table_root, table_output, table_review)["complete_effect_trace"])
        table = json.loads((table_root / R.INVENTORY).read_bytes())
        for point_kind in ("gate", "manual-declaration"):
            invalid = copy.deepcopy(table)
            if point_kind == "gate":
                invalid["points"]["gate"][1] = 99
            else:
                invalid["points"]["manual-only"] = [0, "run", 1, "0" * 64]
            (table_root / R.INVENTORY).write_bytes(R.inventory_bytes(invalid))
            with self.assertRaises(R.Refused, msg="stale compact source point admitted"):
                R.trace(table_root)
        real_read = R.read_file
        for selected in ("EXAMPLE-review.json", "EXAMPLE.log"):
            with self.subTest(replaced_after_first_read=selected):
                changed = False
                def read_then_replace(directory, relative, limit=R.MAX_FILE):
                    nonlocal changed
                    result = real_read(directory, relative, limit)
                    if Path(directory) == output and relative == selected and not changed:
                        changed = True
                        (output / relative).write_bytes(result[0] + b"\n")
                    return result
                with patch.object(R, "read_file", side_effect=read_then_replace), self.assertRaises(R.Refused,
                        msg="custody input replaced after first read must refuse"):
                    self.select(root, output, review)

    def test_generated_data_stays_external_and_unsafe_reads_refuse(self):
        root, output, review = self.example()
        with self.assertRaises(R.Refused):
            R.write_trace(root, root / "evidence")
        with self.assertRaises(R.Refused):
            R.write_trace(root, output.parent.parent / "not-an-evidence-destination")
        path = root / "scripts/example.py"
        original = path.read_bytes()
        path.unlink()
        path.symlink_to(output / "EXAMPLE.log")
        with self.assertRaises((R.Refused, OSError), msg="symlink source must refuse"):
            R.trace(root)
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(R.Refused, msg="FIFO source must refuse without waiting"):
            R.trace(root)
        path.unlink()
        path.write_bytes(original)
        path.write_bytes(b"x" * (R.MAX_FILE + 1))
        with self.assertRaises(R.Refused, msg="unbounded source read must refuse"):
            R.trace(root)
        # Exercise the actual installer's selector, then a passive copy only.
        result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/check_installed_skill.py"),
                                 "--source-dir", str(ROOT), "--list-files"],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        selected = result.stdout.splitlines()
        self.assertIn(R.INVENTORY, selected)
        self.assertFalse(any("evidence" in Path(name).parts or "__pycache__" in Path(name).parts
                             or Path(name).name in {"trace.json", "index.json"} for name in selected),
                         "generated trace/intermediate/cache entered installed selection")
        projection = output / "passive-projection"
        for relative in selected:
            target = projection / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        self.assertEqual(sorted(str(path.relative_to(projection)) for path in projection.rglob("*") if path.is_file()),
                         sorted(selected), "passive projection differs from actual installer selection")
        self.assertLessEqual((projection / R.INVENTORY).stat().st_size, R.MAX_INVENTORY)


    def primitive_example(self, code, disposition=None, path="scripts/primitive.py"):
        """Rebind every source identity; classifier failures cannot hide behind drift."""
        root, _output, _review = self.example()
        selected = root / path
        selected.parent.mkdir(parents=True, exist_ok=True)
        prefix = selected.read_text() + "\n" if selected.exists() else ""
        selected.write_text(prefix + code)
        value = json.loads((root / R.INVENTORY).read_bytes())
        files, contents = R.source(root)
        value["source_bindings"].update({path: identity for path, identity in files.items()
                                         if path.startswith("scripts/")})
        hits = R.primitive_hits(contents)
        coverage = value["primitive_coverage"]
        if disposition == "route":
            # These classifier fixtures deliberately place unexecuted calls in
            # other functions/files. They make no guard-order claim for them.
            value["routes"][0].update(gates=[], admission="inspection-only")
            value["routes"][0]["witnesses"][0]["kind"] = "inspection-only"
        if disposition:
            for index, hit in enumerate(hits):
                if disposition == "exclude":
                    key = f"EXAMPLE-inspection-{index}"
                    coverage["exclusions"][key] = {
                        "reason": "This exact EXAMPLE call is never executed by the tracer.",
                        "conclusion": "EXAMPLE inspection only, no authority for a real effect.",
                        "route": "EXAMPLE-send"}
                    selected = ["exclude", key]
                else:
                    path, line, col, end_line, end_col, _family, _sha = hit
                    lines = contents[path].splitlines(keepends=True)[line - 1:end_line]
                    lines[-1] = lines[-1][:end_col]
                    lines[0] = lines[0][col:]
                    point = {"path": path, "line": line, "text": b"".join(lines).decode(),
                             "col": col, "end_line": end_line, "end_col": end_col}
                    value["routes"][0].setdefault("effect_points", []).append(point)
                    selected = ["route", "EXAMPLE-send", point]
                coverage["hits"].append([*hit, selected])
        (root / R.INVENTORY).write_bytes(R.inventory_bytes(value))
        return root, value, hits

    def test_inventory_headroom_is_bounded(self):
        self.assertEqual(R.MAX_INVENTORY, 620 * 1024)
        root, _output, _review = self.example()
        path = root / R.INVENTORY
        value = json.loads(path.read_bytes())
        value["capacity_example"] = ""
        base = len(R.inventory_bytes(value))
        for size in (200001, 528 * 1024 + 1, 540 * 1024 + 1, 564 * 1024 + 1,
                     568 * 1024 + 1, 576 * 1024 + 1, 580 * 1024 + 1, 612 * 1024 + 1,
                     620 * 1024 + 1, 624 * 1024 + 1, 644 * 1024 + 1):
            with self.subTest(previous_limit_positive=size):
                value["capacity_example"] = "x" * (size - base)
                path.write_bytes(R.inventory_bytes(value))
                if size > R.MAX_INVENTORY:
                    with self.assertRaisesRegex(R.Refused, "regular bounded file required"):
                        R.inventory(root)
                else:
                    loaded = R.inventory(root)[0]
                    self.assertEqual(loaded["schema"], "compact-release-routes-v1",
                                     "valid inventory within the current cap must load")
        value["capacity_example"] = "x" * (R.MAX_INVENTORY - base)
        path.write_bytes(R.inventory_bytes(value))
        self.assertEqual(path.stat().st_size, R.MAX_INVENTORY)
        self.assertEqual(R.inventory(root)[0]["schema"], "compact-release-routes-v1")
        value["capacity_example"] += "x"
        path.write_bytes(R.inventory_bytes(value))
        with self.assertRaisesRegex(R.Refused, "regular bounded file required"):
            R.inventory(root)

    def test_installed_inventory_reserves_fifteen_percent_headroom(self):
        size = (ROOT / R.INVENTORY).stat().st_size
        self.assertGreaterEqual((R.MAX_INVENTORY - size) * 100, R.MAX_INVENTORY * 15,
                                "installed route inventory must reserve at least 15% of its finite byte cap")

    def test_sparse_route_columns_preserve_named_routes_and_effects(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        original, _identity = R.inventory(root)
        trace = R.trace(root)
        columns = sorted({key for row in original["routes"] for key in row})
        compact = R.inventory_bytes({**original, "route_columns": columns})
        path.write_bytes(compact)
        stored = json.loads(compact)
        self.assertTrue(all(type(row) is list and type(row[0]) is int for row in stored["routes"]))
        loaded, _current = R.inventory(root)
        self.assertEqual(loaded["routes"], original["routes"])
        self.assertEqual(R.inventory_bytes(loaded), compact)
        self.assertEqual(R._routes(stored), R._routes(original))
        after = R.trace(root)
        self.assertEqual(after["routes"], trace["routes"])
        self.assertEqual(after["primitive_hits"], trace["primitive_hits"])

    def test_sparse_route_columns_refuse_malformed_tables_and_masks(self):
        for columns in ([], ["id", "id"], ["id", False], ["id", "authority"], [""]):
            with self.subTest(columns=columns), self.assertRaisesRegex(R.Refused, "route columns refused"):
                R._route_layout({"route_columns": columns, "routes": []}, compact=False)
        for row in ([], [0], [True, "r"], [2, "r"], [1], [1, "r", "extra"], {"other": "r"}):
            with self.subTest(row=row), self.assertRaisesRegex(R.Refused, "route column|route fields"):
                R._route_layout({"route_columns": ["id"], "routes": [row]}, compact=False)

    def test_contract_templates_share_declared_route_columns(self):
        original = {
            "route_columns": ["admission", "effect", "id"],
            "routes": [{"id": "EXAMPLE.1"}],
            "contracts": {"EXAMPLE": {"admission": "manual-program", "effect": "Read the input."}},
            "contract_row_encoding": "route-columns-v1",
        }
        compact = R._route_layout(original, compact=True)
        self.assertEqual(compact["contracts"], {"EXAMPLE": [3, "manual-program", "Read the input."]})
        self.assertEqual(R._route_layout(compact, compact=False), original)
        with self.assertRaisesRegex(R.Refused, "contract row encoding refused"):
            R._route_layout({**compact, "contract_row_encoding": "unknown"}, compact=False)

    def test_shared_inventory_strings_preserve_expanded_routes_and_full_identities(self):
        root, _output, _review = self.example(compact=True)
        expected = R.trace(root)
        path = root / R.INVENTORY
        value = json.loads(path.read_bytes())
        sha = value["points"]["entry"][3]
        value.update(source_binding_columns=["sha256", "mode", "size"],
                     shared_strings={"3": "scripts/example.py", "18": sha, "7": "EXAMPLE only"})
        path.write_bytes(R.inventory_bytes(value))
        stored = json.loads(path.read_bytes())
        self.assertEqual(stored["point_files"][0], {"$": 3})
        self.assertEqual(stored["points"]["entry"][3], {"$": 18})
        self.assertEqual(stored["contracts"]["EXAMPLE"]["limits"], {"$": 7})
        self.assertEqual(R._routes(stored), R._routes(value))
        loaded = R.inventory(root)[0]
        self.assertEqual(loaded["points"]["entry"][3], sha)
        self.assertEqual(loaded["source_bindings"], value["source_bindings"])
        observed = R.trace(root)
        for field in ("routes", "primitive_hits", "primitive_coverage"):
            self.assertEqual(observed[field], expected[field])
        lines = {line.removesuffix(b",") for line in path.read_bytes().splitlines()}
        for key, text in value["shared_strings"].items():
            self.assertIn(R.encoded(key) + b":" + R.encoded(text), lines)

    def test_shared_inventory_strings_refuse_invalid_tables_and_references(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        value = json.loads(path.read_bytes())
        value["shared_strings"] = {"3": "scripts/example.py"}
        original = json.loads(R.inventory_bytes(value))
        changes = {
            "undeclared": lambda x: x.pop("shared_strings"),
            "wrong-table": lambda x: x.update(shared_strings=[]),
            "duplicate-text": lambda x: x["shared_strings"].update({"4": "scripts/example.py"}),
            "unused-text": lambda x: x["shared_strings"].update({"4": "EXAMPLE unused"}),
            "empty-text": lambda x: x["shared_strings"].update({"3": ""}),
            "nonstring-text": lambda x: x["shared_strings"].update({"3": []}),
            "bad-key": lambda x: x["shared_strings"].update({"03": x["shared_strings"].pop("3")}),
            "negative-key": lambda x: x["shared_strings"].update({"-1": x["shared_strings"].pop("3")}),
            "key-bound": lambda x: x["shared_strings"].update({str(R.MAX_FILES): x["shared_strings"].pop("3")}),
            "extra-marker-field": lambda x: x["point_files"].__setitem__(0, {"$": 3, "extra": 0}),
            "nested-marker": lambda x: x["point_files"].__setitem__(0, {"$": {"$": 3}}),
        }
        for index in (False, True, -1, 0, 4, R.MAX_FILES, "3", None, [], 3.0):
            changes[f"reference-{index!r}"] = lambda x, index=index: x["point_files"].__setitem__(0, {"$": index})
        for name, change in changes.items():
            with self.subTest(invalid=name):
                changed = copy.deepcopy(original)
                change(changed)
                path.write_bytes(R._inventory_sections(changed) + b"\n")
                with self.assertRaises(R.Refused):
                    R.inventory(root)

    def test_shared_inventory_strings_bound_depth_table_count_and_expanded_bytes(self):
        value = {"shared_strings": {"3": "é" * 4}, "values": [{"$": 3}] * 12}
        expected = {"shared_strings": {"3": "é" * 4}, "values": ["é" * 4] * 12}
        size = len(R.encoded(expected))
        self.assertLess(len(R.encoded(value)), size)
        with patch.object(R, "MAX_FILE", size):
            self.assertEqual(R._string_layout(value, compact=False), expected)
        with patch.object(R, "MAX_FILE", size - 1), \
             self.assertRaisesRegex(R.Refused, "decoded inventory string budget"):
            R._string_layout(value, compact=False)
        nested = 0
        for _ in range(31):
            nested = [nested]
        self.assertEqual(R._string_layout({"value": nested}, compact=False), {"value": nested})
        with self.assertRaisesRegex(R.Refused, "shared string nesting budget"):
            R._string_layout({"value": [nested]}, compact=False)
        with self.assertRaisesRegex(R.Refused, "shared string table"):
            R._shared_strings({"shared_strings": {str(i): f"value-{i}" for i in range(R.MAX_FILES + 1)}})

    def test_inventory_prefixes_preserve_routes_and_require_canonical_markers(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        expected, _ = R.inventory(root)
        value = {**expected, "shared_string_prefixes": {"2": "scripts/example.", "5": "scripts/example.py"},
                 "labels": ["scripts/example.trace"]}
        path.write_bytes(R.inventory_bytes(value))
        observed, _ = R.inventory(root)
        self.assertEqual(observed, value)
        self.assertEqual(R._routes(observed), R._routes(expected))
        original = json.loads(path.read_bytes())
        self.assertEqual(original["point_files"][0], {"$": [5, ""]})
        self.assertEqual(original["labels"], [{"$": [2, "trace"]}])
        for invalid in ([2, "py"], [6, ""], [True, ""], [5, {}], [5], [5, "", ""]):
            with self.subTest(marker=invalid), self.assertRaises(R.Refused):
                changed = copy.deepcopy(original)
                changed["point_files"][0] = {"$": invalid}
                path.write_bytes(R._inventory_sections(changed) + b"\n")
                R.inventory(root)

    def test_inventory_prefixes_bound_the_expanded_string_bytes(self):
        prefix = "reviewed command output: "
        value = {"shared_string_prefixes": {"0": prefix}, "values": [{"$": [0, "x"]}] * 30}
        expanded = {**value, "values": [prefix + "x"] * 30}
        size = len(R.encoded(expanded))
        with patch.object(R, "MAX_FILE", size):
            self.assertEqual(R._string_layout(value, compact=False), expanded)
        with patch.object(R, "MAX_FILE", size - 1), self.assertRaisesRegex(R.Refused, "decoded inventory string budget"):
            R._string_layout(value, compact=False)
        for malformed in ("too short", "x" * 257):
            with self.subTest(prefix=malformed), self.assertRaisesRegex(R.Refused, "shared string prefix length"):
                R._string_layout({**value, "shared_string_prefixes": {"0": malformed}}, compact=False)

    def compact_primitive_paths(self, value):
        coverage = value["primitive_coverage"]
        paths = sorted({row[0] for row in coverage["hits"]})
        coverage.update(schema="bounded-primitives-v2", paths=paths,
                        hits=[[paths.index(row[0]), *row[1:]] for row in coverage["hits"]])

    def test_compact_primitive_paths_preserve_expanded_spans_and_decisions(self):
        code = "import subprocess\nlabel = 'é'; result = subprocess.run(\n    ['true']\n)\n"
        for disposition in ("route", "exclude"):
            with self.subTest(disposition=disposition):
                root, value, _hits = self.primitive_example(code, disposition)
                shell = "scripts/second.sh"
                (root / shell).write_text("# EXAMPLE bd close and curl are lexical candidates\n")
                files, contents = R.source(root)
                value["source_bindings"][shell] = files[shell]
                coverage = value["primitive_coverage"]
                for index, hit in enumerate(R.primitive_hits({shell: contents[shell]})):
                    key = f"EXAMPLE-shell-{index}"
                    coverage["exclusions"][key] = {"reason": "EXAMPLE comment only",
                                                   "conclusion": "no effect is executed"}
                    coverage["hits"].append([*hit, ["exclude", key]])
                path = root / R.INVENTORY
                path.write_bytes(R.inventory_bytes(value))
                expanded = R.trace(root)
                original = copy.deepcopy(coverage)
                self.compact_primitive_paths(value)
                path.write_bytes(R.inventory_bytes(value))
                compact = R.trace(root)
                self.assertEqual(compact["primitive_hits"], expanded["primitive_hits"])
                self.assertEqual(compact["routes"], expanded["routes"])
                self.assertEqual(compact["primitive_coverage"], original)
                for row in value["primitive_coverage"]["hits"]:
                    self.assertEqual(len(row[6]), 64)
                # Table order has no meaning beyond each explicit index.
                coverage = value["primitive_coverage"]
                coverage["paths"].reverse()
                for row in coverage["hits"]:
                    row[0] = len(coverage["paths"]) - 1 - row[0]
                path.write_bytes(R.inventory_bytes(value))
                self.assertEqual(R.trace(root)["primitive_coverage"], original)
                coverage["hits"][0][0], coverage["hits"][1][0] = coverage["hits"][1][0], coverage["hits"][0][0]
                path.write_bytes(R.inventory_bytes(value))
                with self.assertRaisesRegex(R.Refused, "primitive hit coverage mismatch"):
                    R.trace(root)
        # An empty table is the exact representation of no candidates.
        root, _output, _review = self.example()
        value = json.loads((root / R.INVENTORY).read_bytes())
        self.compact_primitive_paths(value)
        (root / R.INVENTORY).write_bytes(R.inventory_bytes(value))
        self.assertEqual(R.trace(root)["primitive_hits"], [])

    def compact_exclusions(self, coverage):
        texts = list(dict.fromkeys(text for row in coverage["exclusions"].values()
                                   for text in (row["reason"], row["conclusion"])))
        coverage.update(exclusion_columns=["reason", "conclusion", "route"], exclusion_texts=texts,
                        exclusions={key: [texts.index(row["reason"]), texts.index(row["conclusion"]),
                                          row.get("route")] for key, row in coverage["exclusions"].items()})

    def test_compact_exclusion_columns_and_shared_text_preserve_individual_decisions(self):
        code = "import subprocess\nsubprocess.run(['true'])\nsubprocess.check_call(['true'])\n"
        for compact_paths in (False, True):
            with self.subTest(compact_paths=compact_paths):
                root, value, _hits = self.primitive_example(code, "exclude")
                coverage = value["primitive_coverage"]
                first, second = coverage["exclusions"]
                coverage["exclusions"][first]["route"] = "EXAMPLE-send"
                coverage["exclusions"][second].update(coverage["exclusions"][first])
                del coverage["exclusions"][second]["route"]
                path = root / R.INVENTORY
                path.write_bytes(R.inventory_bytes(value))
                expanded = R.trace(root)
                if compact_paths:
                    self.compact_primitive_paths(value)
                self.compact_exclusions(coverage)
                path.write_bytes(R.inventory_bytes(value))
                compact = R.trace(root)
                for field in ("primitive_hits", "primitive_coverage", "routes"):
                    self.assertEqual(compact[field], expanded[field])
                # Both literal text and reordered explicit indices retain exact meaning.
                coverage["exclusion_texts"].reverse()
                for row in coverage["exclusions"].values():
                    row[:2] = [len(coverage["exclusion_texts"]) - 1 - index for index in row[:2]]
                path.write_bytes(R.inventory_bytes(value))
                self.assertEqual(R.trace(root)["primitive_coverage"], expanded["primitive_coverage"])
                for row in coverage["exclusions"].values():
                    row[:2] = [coverage["exclusion_texts"][index] for index in row[:2]]
                del coverage["exclusion_texts"]
                path.write_bytes(R.inventory_bytes(value))
                self.assertEqual(R.trace(root)["primitive_coverage"], expanded["primitive_coverage"])

    def test_compact_exclusion_columns_text_and_references_refuse_malformed_input(self):
        root, value, _hits = self.primitive_example("import subprocess\nsubprocess.run(['true'])\n", "exclude")
        self.compact_primitive_paths(value)
        coverage = value["primitive_coverage"]
        self.compact_exclusions(coverage)
        key = next(iter(coverage["exclusions"]))
        changes = {
            "missing-columns": lambda x: x.pop("exclusion_columns"),
            "reversed-columns": lambda x: x["exclusion_columns"].reverse(),
            "malformed-columns": lambda x: x.update(exclusion_columns=None),
            "short-row": lambda x: x["exclusions"][key].pop(),
            "long-row": lambda x: x["exclusions"][key].append("extra"),
            "mapping-row": lambda x: x["exclusions"].update({key: {"reason": "a", "conclusion": "b"}}),
            "nonmapping-exclusions": lambda x: x.update(exclusions=[]),
            "unknown-route": lambda x: x["exclusions"][key].__setitem__(2, "missing"),
            "malformed-route": lambda x: x["exclusions"][key].__setitem__(2, []),
            "empty-literal": lambda x: x["exclusions"][key].__setitem__(0, " "),
            "wrong-table-type": lambda x: x.update(exclusion_texts={}),
            "duplicate-text": lambda x: x["exclusion_texts"].append(x["exclusion_texts"][0]),
            "unused-text": lambda x: x["exclusion_texts"].append("EXAMPLE unused text"),
            "empty-text": lambda x: x["exclusion_texts"].__setitem__(0, " "),
            "nonstring-text": lambda x: x["exclusion_texts"].__setitem__(0, []),
            "table-bound": lambda x: x.update(exclusion_texts=["EXAMPLE"] * (R.MAX_FILES + 1)),
        }
        for index in (False, True, -1, 2, 0.0, None, [], {}):
            changes[f"reference-{index!r}"] = lambda x, index=index: x["exclusions"][key].__setitem__(0, index)
        for name, change in changes.items():
            with self.subTest(invalid=name):
                changed = copy.deepcopy(coverage)
                change(changed)
                (root / R.INVENTORY).write_bytes(R.inventory_bytes({**value, "primitive_coverage": changed}))
                with self.assertRaises(R.Refused, msg=f"invalid compact exclusion {name} admitted"):
                    R.trace(root)

    def test_compact_exclusion_fragments_preserve_exact_wording_and_bound_expansion(self):
        self.assertEqual(R.MAX_DECODED_EXCLUSION_TEXT, 580 * 1024)
        root, value, _hits = self.primitive_example("import subprocess\nsubprocess.run(['true'])\n", "exclude")
        expanded = R.trace(root)["primitive_coverage"]
        coverage = value["primitive_coverage"]
        key = next(iter(coverage["exclusions"]))
        reason = coverage["exclusions"][key]["reason"]
        self.compact_exclusions(coverage)
        coverage["exclusion_texts"][0] = reason[10:]
        coverage["exclusions"][key][0] = [reason[:10], 0]
        (root / R.INVENTORY).write_bytes(R.inventory_bytes(value))
        self.assertEqual(R.trace(root)["primitive_coverage"], expanded)
        for fragments in ([], [0] * 13, [[0]], [False], [True], [-1], [2], [None], [{}], [0.0]):
            with self.subTest(fragments=fragments):
                coverage["exclusions"][key][0] = fragments
                (root / R.INVENTORY).write_bytes(R.inventory_bytes(value))
                with self.assertRaises(R.Refused):
                    R.trace(root)
        coverage["exclusions"][key][0] = [0] * 12
        decoded = reason[10:] * 12
        with patch.object(R, "MAX_DECODED_EXCLUSION_TEXT", len(decoded.encode())):
            self.assertEqual(R._exclusion_text([0] * 12, coverage["exclusion_texts"], set()), decoded)
        with patch.object(R, "MAX_DECODED_EXCLUSION_TEXT", len(reason[10:]) * 12 - 1), \
             self.assertRaisesRegex(R.Refused, "decoded exclusion text length"):
            R._expanded_exclusions(coverage)
        coverage["exclusions"][key][0] = [0]
        coverage["exclusions"]["EXAMPLE-second"] = [0, 1, None]
        size = sum(len(text.encode()) for text in coverage["exclusion_texts"])
        with patch.object(R, "MAX_FILE", size * 2 - 1), \
             self.assertRaisesRegex(R.Refused, "decoded exclusion text budget"):
            R._expanded_exclusions(coverage)
        with patch.object(R, "MAX_DECODED_EXCLUSION_TEXT", 1), \
             self.assertRaisesRegex(R.Refused, "decoded exclusion text length"):
            R._exclusion_text(["é"], [], set())

    def test_compact_primitive_path_tables_and_indices_refuse_malformed_input(self):
        root, value, _hits = self.primitive_example("import subprocess\nsubprocess.run(['true'])\n", "exclude")
        self.compact_primitive_paths(value)
        coverage = value["primitive_coverage"]
        changes = {
            "missing-table": (lambda x: x.pop("paths"), "primitive path table"),
            "wrong-table-type": (lambda x: x.update(paths={"0": "scripts/primitive.py"}), "primitive path table"),
            "duplicate-path": (lambda x: x["paths"].append(x["paths"][0]), "duplicate primitive path"),
            "nonstring-path": (lambda x: x["paths"].__setitem__(0, []), "primitive path entry"),
            "missing-source": (lambda x: x["paths"].__setitem__(0, "scripts/missing.py"), "primitive path entry"),
            "unnormalized-path": (lambda x: x["paths"].__setitem__(0, "scripts/../scripts/primitive.py"),
                                  "primitive path entry"),
            "unused-path": (lambda x: x["paths"].append("scripts/example.py"), "unused primitive path"),
            "table-bound": (lambda x: x.update(paths=[x["paths"][0]] * (R.MAX_FILES + 1)), "primitive path table"),
            "v1-with-table": (lambda x: x.update(schema="bounded-primitives-v1"), "unexpected primitive path table"),
            "malformed-schema": (lambda x: x.update(schema=[]), "primitive coverage schema"),
        }
        for index in (False, True, -1, 1, 0.0, "0", None, []):
            changes[f"index-{index!r}"] = (
                lambda x, index=index: x["hits"][0].__setitem__(0, index), "primitive path index")
        for name, (change, message) in changes.items():
            with self.subTest(invalid=name):
                changed = copy.deepcopy(coverage)
                change(changed)
                (root / R.INVENTORY).write_bytes(R.inventory_bytes({**value, "primitive_coverage": changed}))
                with self.assertRaisesRegex(R.Refused, message):
                    R.trace(root)

    def test_compact_primitive_hits_and_exclusions_require_exact_coverage(self):
        code = "import subprocess\nsubprocess.run(['true'])\nsubprocess.check_call(['true'])\n"
        root, value, _hits = self.primitive_example(code, "exclude")
        self.compact_primitive_paths(value)
        coverage = value["primitive_coverage"]
        first, second = [row[-1][1] for row in coverage["hits"]]
        changes = {
            "missing": lambda x: x["hits"].pop(),
            "extra": lambda x: x["hits"].append([*x["hits"][0][:6], "0" * 64, x["hits"][0][-1]]),
            "duplicate": lambda x: x["hits"].append(copy.deepcopy(x["hits"][0])),
            "stale-span": lambda x: x["hits"][0].__setitem__(4, 999),
            "stale-hash": lambda x: x["hits"][0].__setitem__(6, "0" * 64),
            "short-hash": lambda x: x["hits"][0].__setitem__(6, x["hits"][0][6][:16]),
            "bool-column": lambda x: x["hits"][0].__setitem__(2, False),
            "malformed-row": lambda x: x["hits"][0].pop(),
            "nonlist-hits": lambda x: x.update(hits={}),
            "unknown-exclusion": lambda x: x["hits"][0].__setitem__(7, ["exclude", "missing"]),
            "malformed-exclusion": lambda x: x["exclusions"].__setitem__(first, []),
            "nonmapping-exclusions": lambda x: x.update(exclusions=[]),
            "missing-exclusion": lambda x: x["exclusions"].pop(first),
            "duplicate-exclusion": lambda x: x["hits"][1].__setitem__(7, ["exclude", first]),
            "orphan-exclusion": lambda x: x["exclusions"].update({"EXAMPLE-orphan": x["exclusions"][second]}),
            "missing-conclusion": lambda x: x["exclusions"][first].pop("conclusion"),
            "malformed-exclusion-route": lambda x: x["exclusions"][first].update(route=[]),
        }
        for name, change in changes.items():
            with self.subTest(invalid=name):
                changed = copy.deepcopy(coverage)
                change(changed)
                (root / R.INVENTORY).write_bytes(R.inventory_bytes({**value, "primitive_coverage": changed}))
                with self.assertRaises(R.Refused, msg=f"invalid compact {name} admitted"):
                    R.trace(root)

    def test_compact_primitive_route_dispositions_require_exact_selection(self):
        root, value, _hits = self.primitive_example("import subprocess\nsubprocess.run(['true'])\n", "route")
        self.compact_primitive_paths(value)
        coverage = value["primitive_coverage"]
        changes = {
            "malformed-route": lambda x: x["hits"][0][-1].__setitem__(1, []),
            "unknown-route": lambda x: x["hits"][0][-1].__setitem__(1, "missing"),
            "unknown-point": lambda x: x["hits"][0][-1].__setitem__(2, "missing"),
            "unrelated-point": lambda x: x["hits"][0][-1][2].update(line=1, text="import subprocess"),
        }
        for name, change in changes.items():
            with self.subTest(invalid=name):
                changed = copy.deepcopy(coverage)
                change(changed)
                (root / R.INVENTORY).write_bytes(R.inventory_bytes({**value, "primitive_coverage": changed}))
                with self.assertRaises(R.Refused, msg=f"invalid compact {name} admitted"):
                    R.trace(root)

    def test_unmapped_primitives_refuse_after_coherent_rebinding(self):
        cases = [
            ("process", "import subprocess\nsubprocess.run(['bd', 'close', 'EXAMPLE'])\n"),
            ("process", "from subprocess import check_output as launch\nlaunch(['true'])\n"),
            ("process", "import subprocess as sp\nlaunch = sp.Popen\nlaunch(['true'])\n"),
            ("process", "import importlib as il\nmod = il.import_module('subprocess')\nmod.run(['true'])\n"),
            ("process", "import subprocess\nlaunch = getattr(subprocess, 'run')\nlaunch(['true'])\n"),
            ("process", "import os\nos.execve('EXAMPLE', [], {})\n"),
            ("network", "import socket as sk\nsk.create_connection(('EXAMPLE', 1))\n"),
            ("network", "from urllib.request import urlopen as open_url\nopen_url('EXAMPLE')\n"),
            ("network", "import http.client\nhttp.client.HTTPSConnection('EXAMPLE')\n"),
            ("network", "from http.server import ThreadingHTTPServer as Listener\nListener(('EXAMPLE', 0), Handler)\n"),
            ("browser", "from playwright.sync_api import sync_playwright as browser\nbrowser()\n"),
            ("browser", "page.goto('EXAMPLE')\n"),
            ("appserver", "RegisteredAppServer('EXAMPLE')\n"),
            ("appserver", "transport.send_request('EXAMPLE')\n"),
            ("beads", "run_bd(['close', 'EXAMPLE'])\n"),
            ("beads", "run_bd_structured(['close', 'EXAMPLE'])\n"),
            ("beads", "beads.run_bd_structured(['close', 'EXAMPLE'])\n"),
            ("beads", "create_bead('EXAMPLE')\n"),
            ("install-copy", "from shutil import copytree as copy_skill\ncopy_skill('EXAMPLE', 'skills')\n"),
            ("dynamic", "import importlib\nimportlib.import_module(module_name)\n"),
            ("dynamic", "getattr(client, method_name)('EXAMPLE')\n"),
            ("dynamic", "import importlib\nimportlib.import_module('unknown.EXAMPLE').call()\n"),
            ("dynamic", "__import__('unknown.EXAMPLE')\n"),
        ]
        constructed = [
            ("browser", "page.locator('EXAMPLE').first.click()\n"),
            ("browser", "page.get_by_text('EXAMPLE').first.click()\n"),
            ("appserver", "super().request('EXAMPLE')\n"),
            ("browser", "pages[0].click('EXAMPLE')\n"),
            ("browser", "wrappers()[0].first.click()\n"),
            ("browser", "[page][0].click('EXAMPLE')\n"),
            ("appserver", "servers[0].send_request('EXAMPLE')\n"),
            ("browser", "invoke = page.locator('EXAMPLE').first.click\ninvoke()\n"),
            ("browser", "getattr(page.locator('EXAMPLE').first, 'click')()\n"),
            ("browser", "getattr(factory(), 'click')()\n"),
            ("process", "import subprocess\nsubprocess.registry()[0].run(['true'])\n"),
            ("process", "import os\nos.runners[0].execve('EXAMPLE', [], {})\n"),
            ("process", "import subprocess\nexecute = subprocess.registry()[0].run\nexecute(['true'])\n"),
            ("network", "import requests\nrequests.sessions()[0].get('EXAMPLE')\n"),
            ("network", "import urllib.request\nurllib.request.openers()[0].urlopen('EXAMPLE')\n"),
            ("network", "import socket\nsocket.factories()[0].socket()\n"),
            ("network", "import http.client\nhttp.client.factories()[0].HTTPConnection('EXAMPLE')\n"),
            ("network", "import socketserver\nmodule = socketserver\nmodule.servers()[0].TCPServer(('EXAMPLE', 0), Handler)\n"),
            ("browser", "import playwright.sync_api as api\napi.providers()[0].start()\n"),
            ("beads", "makers()[0].create_bead('EXAMPLE')\n"),
            ("install-copy", "import shutil\nshutil.handlers()[0].copytree('EXAMPLE', 'skills')\n"),
            ("process", "import subprocess\n[subprocess][0].run(['true'])\n"),
            ("process", "import subprocess\n(subprocess,)[0].run(['true'])\n"),
            ("process", "import subprocess\nmodules = {'p': subprocess}\nmodules['p'].run(['true'])\n"),
            ("install-copy", "import shutil\n{'s': shutil}['s'].copy2('EXAMPLE', 'skills')\n"),
            ("dynamic", "import importlib\ngetattr(importlib.import_module(module_name).factory()[0], method_name)()\n"),
        ]
        cases += constructed
        for family, code in cases:
            with self.subTest(family=family, code=code):
                root, _value, hits = self.primitive_example(code)
                with self.assertRaisesRegex(R.Refused, "primitive hit coverage mismatch",
                                            msg="coherently rebound unmapped primitive admitted"):
                    R.trace(root)
                self.assertIn(family, [hit[5] for hit in hits], "primitive family not surfaced")

        for code in (cases[0][1], cases[3][1]):
            with self.subTest(existing_script=code):
                root, _value, _hits = self.primitive_example(code, path="scripts/example.py")
                with self.assertRaisesRegex(R.Refused, "primitive hit coverage mismatch"):
                    R.trace(root)

        for code in (constructed[0][1], constructed[2][1], constructed[10][1]):
            for disposition in ("route", "exclude"):
                with self.subTest(constructed_positive=disposition, code=code):
                    root, _value, hits = self.primitive_example(code, disposition)
                    self.assertTrue(hits, "constructed primitive must have an exact disposition")
                    self.assertEqual(R.trace(root)["primitive_hits"], hits)

    def test_module_local_beads_helpers_require_dispositions_after_rebinding(self):
        helpers = {
            "scripts/qualified_closure.py": "_bd",
            "scripts/cwo_core/native_activation_preview.py": "_bd",
            "scripts/continue_sprint.py": "bd_json",
            "scripts/summarize_resume_state.py": "bd_json",
        }
        for path, helper in helpers.items():
            for code in (f"{helper}(['close', 'EXAMPLE'])\n",
                         f"invoke = {helper}\ninvoke(['close', 'EXAMPLE'])\n"):
                with self.subTest(path=path, code=code):
                    root, _value, hits = self.primitive_example(code, path=path)
                    with self.assertRaisesRegex(R.Refused, "primitive hit coverage mismatch"):
                        R.trace(root)
                    self.assertEqual([hit[5] for hit in hits], ["beads"])
                    root, _value, hits = self.primitive_example(code, "route", path)
                    self.assertEqual(R.trace(root)["primitive_hits"], hits)
        self.assertEqual(R.primitive_hits({"scripts/unrelated.py": b"_bd([])\nbd_json([])\n"}), [])

    def test_shell_candidates_require_per_line_dispositions_after_rebinding(self):
        cases = (("beads", '  bd close "$1"\n'),
                 ("process", 'systemctl --user stop EXAMPLE\n'),
                 ("network", 'curl --fail https://EXAMPLE.invalid\n'))
        for path in ("scripts/primitive.sh", "scripts/nested/primitive.sh", "scripts/cwo-codex"):
            for family, code in cases:
                with self.subTest(path=path, code=code):
                    root, _value, hits = self.primitive_example(code, path=path)
                    with self.assertRaisesRegex(R.Refused, "primitive hit coverage mismatch"):
                        R.trace(root)
                    self.assertEqual([hit[5] for hit in hits], [family])
                    self.assertEqual(hits[0][1:5], [1, 0, 1, len(code.rstrip().encode())])
                    for disposition in ("route", "exclude"):
                        root, _value, hits = self.primitive_example(code, disposition, path)
                        self.assertEqual(R.trace(root)["primitive_hits"], hits)

    def test_shell_lexical_candidates_include_text_and_bind_each_line(self):
        code = ('# bd close EXAMPLE\n'
                'printf "curl EXAMPLE"\n'
                "cat <<'EXAMPLE'\n"
                'systemctl stop EXAMPLE\n'
                'EXAMPLE\n'
                'printf "caf\u00e9"; bd version; bd --version; curl EXAMPLE\n'
                'cwo-bd systemctl-helper curl_helper\n')
        root, value, hits = self.primitive_example(code, "exclude", "scripts/primitive.sh")
        self.assertEqual([(row[1], row[5]) for row in hits],
                         [(1, "beads"), (2, "network"), (4, "process"), (6, "beads"), (6, "network")])
        self.assertEqual(hits[-1][4], len(code.splitlines()[5].encode()))
        self.assertEqual(R.trace(root)["primitive_hits"], hits)
        value["primitive_coverage"]["hits"].pop()
        (root / R.INVENTORY).write_bytes(R.inventory_bytes(value))
        with self.assertRaisesRegex(R.Refused, "primitive hit coverage mismatch"):
            R.trace(root)

    def test_effect_points_and_named_manual_exclusions_cover_each_hit(self):
        code = "import subprocess\nresult = subprocess.run(\n    ['true']\n)\n"
        for disposition in ("route", "exclude"):
            with self.subTest(disposition=disposition):
                root, value, hits = self.primitive_example(code, disposition)
                self.assertEqual(R.trace(root)["primitive_hits"], hits, "explicit exact disposition must work")
                coverage = value["primitive_coverage"]
                changes = {
                    "missing": lambda x: x["hits"].clear(),
                    "extra": lambda x: x["hits"].append([*hits[0][:-1], "0" * 64, x["hits"][0][-1]]),
                    "duplicate": lambda x: x["hits"].append(copy.deepcopy(x["hits"][0])),
                    "stale-span": lambda x: x["hits"][0].__setitem__(4, hits[0][4] + 1),
                    "stale-bytes": lambda x: x["hits"][0].__setitem__(6, "0" * 64),
                    "unknown-disposition": lambda x: x["hits"][0].__setitem__(7, ["file-exempt", "scripts/primitive.py"]),
                    "unknown-family": lambda x: x["hits"][0].__setitem__(5, "invented"),
                    "malformed-row": lambda x: x["hits"][0].pop(),
                    "unknown-schema": lambda x: x.update(schema="invented"),
                    "orphan": lambda x: x["exclusions"].update({"EXAMPLE-orphan": {
                        "reason": "not selected by any source hit", "conclusion": "must refuse"}}),
                }
                if disposition == "exclude":
                    key = coverage["hits"][0][-1][1]
                    changes.update({
                        "unknown-exclusion": lambda x: x["hits"][0].__setitem__(7, ["exclude", "missing"]),
                        "extra-exclusion-argument": lambda x: x["hits"][0][-1].append("unrelated"),
                        "missing-reason": lambda x: x["exclusions"][key].update(reason=""),
                        "missing-conclusion": lambda x: x["exclusions"][key].update(conclusion=" "),
                        "unknown-exclusion-route": lambda x: x["exclusions"][key].update(route="missing"),
                    })
                else:
                    changes.update({
                        "unknown-route": lambda x: x["hits"][0].__setitem__(7, ["route", "missing", {}]),
                        "unrelated-effect": lambda x: x["hits"][0][-1].__setitem__(2, {
                            "path": "scripts/primitive.py", "line": 1, "text": "import subprocess"}),
                    })
                for name, change in changes.items():
                    with self.subTest(invalid=name):
                        changed = copy.deepcopy(coverage)
                        change(changed)
                        (root / R.INVENTORY).write_bytes(R.inventory_bytes({**value, "primitive_coverage": changed}))
                        with self.assertRaises(R.Refused, msg=f"{name} primitive disposition admitted"):
                            R.trace(root)
                if disposition == "route":
                    # This current, selected route point is valid source, but
                    # cannot stand in for the actual classified call.
                    wrong = copy.deepcopy(value)
                    wrong_point = {"path": "scripts/primitive.py", "line": 1, "text": "import subprocess"}
                    wrong["routes"][0]["effect_points"] = [wrong_point]
                    wrong["primitive_coverage"]["hits"][0][-1][2] = wrong_point
                    (root / R.INVENTORY).write_bytes(R.inventory_bytes(wrong))
                    with self.assertRaisesRegex(R.Refused, "primitive effect point must equal exact hit"):
                        R.trace(root)
                    # Exercise the actual compact table path with an assigned,
                    # multiline call; line-only points cannot select that span.
                    valid = copy.deepcopy(value)
                    point = valid["routes"][0]["effect_points"][-1]
                    valid["point_files"] = [point["path"]]
                    valid["points"] = {"EXAMPLE-primitive": [0, point["line"], point["text"],
                                                             point["col"], point["end_line"], point["end_col"]]}
                    valid["primitive_coverage"]["hits"][0][-1][2] = "EXAMPLE-primitive"
                    (root / R.INVENTORY).write_bytes(R.inventory_bytes(valid))
                    self.assertEqual(R.trace(root)["primitive_hits"], hits)
                    for change in ("span-column", "span-end", "point-text", "point-not-selected"):
                        with self.subTest(compact_invalid=change):
                            invalid = copy.deepcopy(valid)
                            if change == "span-column":
                                invalid["points"]["EXAMPLE-primitive"][3] += 1
                            elif change == "span-end":
                                invalid["points"]["EXAMPLE-primitive"][4] = 999
                            elif change == "point-text":
                                invalid["points"]["EXAMPLE-primitive"][2] = "unrelated"
                            else:
                                invalid["routes"][0]["effect_points"] = []
                            (root / R.INVENTORY).write_bytes(R.inventory_bytes(invalid))
                            with self.assertRaises(R.Refused):
                                R.trace(root)
                if disposition == "exclude":
                    pair_root, pair, pair_hits = self.primitive_example(
                        "import subprocess\nsubprocess.run(['true'])\nsubprocess.check_call(['true'])\n", "exclude")
                    self.assertEqual(len(pair_hits), 2)
                    first, second = [row[-1][1] for row in pair["primitive_coverage"]["hits"]]
                    pair["primitive_coverage"]["hits"][1][-1][1] = first
                    pair["primitive_coverage"]["exclusions"].pop(second)
                    (pair_root / R.INVENTORY).write_bytes(R.inventory_bytes(pair))
                    with self.assertRaisesRegex(R.Refused, "duplicate primitive exclusion"):
                        R.trace(pair_root)
                # Change only excluded bytes and rebind all script identities. The
                # old per-hit hash must be the decisive refusal, not file drift.
                (root / "scripts/primitive.py").write_text(code.replace("true", "false"))
                files, _contents = R.source(root)
                value["source_bindings"].update({p: i for p, i in files.items() if p.startswith("scripts/")})
                (root / R.INVENTORY).write_bytes(R.inventory_bytes(value))
                with self.assertRaisesRegex(R.Refused, "primitive hit coverage mismatch"):
                    R.trace(root)

    def test_dynamic_candidates_require_individual_exclusions_and_aliases_are_bounded(self):
        root, _value, hits = self.primitive_example("getattr(client, method_name)('EXAMPLE')\n", "exclude")
        self.assertIn("dynamic", [hit[5] for hit in hits])
        self.assertEqual(R.trace(root)["primitive_hits"], hits)
        root, _value, _hits = self.primitive_example("getattr(client, method_name)('EXAMPLE')\n", "route")
        with self.assertRaisesRegex(R.Refused, "unresolved dynamic candidate requires exclusion"):
            R.trace(root)
        # A union preserves the effect-capable alias after a later reassignment;
        # conservative false positives receive individual manual dispositions.
        code = "import subprocess\nlaunch = subprocess.run\nlaunch = harmless\nlaunch(['true'])\n"
        root, _value, hits = self.primitive_example(code, "exclude")
        self.assertIn("process", [hit[5] for hit in hits])
        self.assertEqual(R.trace(root)["primitive_hits"], hits)
        chain = "import subprocess\n" + "\n".join(f"a{i} = a{i+1}" for i in range(10)) + "\na10 = subprocess.run\na0(['true'])\n"
        with self.assertRaisesRegex(R.Refused, "primitive alias resolution budget exceeded"):
            R.primitive_hits({"scripts/EXAMPLE.py": chain.encode()})

    def test_complete_scripts_binding_set_refuses_benign_drift(self):
        root, _output, _review = self.example()
        path = root / R.INVENTORY
        value = json.loads(path.read_bytes())
        (root / "scripts/benign.py").write_text("# EXAMPLE no primitive\n")
        with self.assertRaisesRegex(R.Refused, "complete scripts binding set required"):
            R.trace(root)
        files, _contents = R.source(root)
        value["source_bindings"]["scripts/benign.py"] = files["scripts/benign.py"]
        path.write_bytes(R.inventory_bytes(value))
        self.assertEqual(R.trace(root)["primitive_hits"], [])
        (root / "scripts/benign.py").unlink()
        with self.assertRaisesRegex(R.Refused, "complete scripts binding set required"):
            R.trace(root)
        (root / "scripts/benign.py").write_text("# EXAMPLE no primitive\n")
        value["source_bindings"].pop("scripts/benign.py")
        path.write_bytes(R.inventory_bytes(value))
        with self.assertRaisesRegex(R.Refused, "complete scripts binding set required"):
            R.trace(root)

    def gate_point(self, code, line=1, *, callee=None, predicate=False, shell=False):
        path = "scripts/gates.sh" if shell else "scripts/gates.py"
        point = {"path": path, "line": line, "text": code.splitlines()[line - 1].strip()}
        if callee is not None or predicate:
            tree = ast.parse(code)
            if predicate:
                node = next(n.test for n in ast.walk(tree) if isinstance(n, ast.If) and n.lineno == line)
            else:
                node = next(n for n in ast.walk(tree) if isinstance(n, ast.Call) and
                            n.lineno == line and ast.unparse(n.func) == callee)
            point.update(line=node.lineno, col=node.col_offset, end_line=node.end_lineno,
                         end_col=node.end_col_offset, text=R._span(code.encode(), node).decode())
        return point

    def structural_route(self, code, gate_line, effect_line, *, shell=False):
        gate = self.gate_point(code, gate_line, shell=shell)
        effect = self.gate_point(code, effect_line, shell=shell)
        return {gate["path"]: code.encode()}, {"id": "EXAMPLE-order", "gates": [gate],
                                                "effect_points": [effect]}

    def test_gate_must_dominate_its_effect(self):
        negatives = [
            ("def unrelated(allowed):\n    need(allowed)\ndef run(effects):\n    effects.append(1)\n", 2, 4),
            ("def run(allowed, effects):\n    if allowed:\n        need(allowed)\n    else:\n        effects.append(1)\n", 3, 5),
            ("def run(allowed, effects):\n    if allowed:\n        need(allowed)\n    effects.append(1)\n", 3, 4),
            ("def run(allowed, effects):\n    if allowed:\n        pass\n    effects.append(1)\n", 2, 4),
            ("def run(allowed, effects):\n    effects.append(1)\n    need(allowed)\n", 3, 2),
            ("def run(allowed, effects):\n    try:\n        need(allowed)\n    except ValueError:\n        pass\n    effects.append(1)\n", 3, 6),
            ("def run(allowed, effects):\n    def deferred():\n        need(allowed)\n    effects.append(1)\n", 3, 4),
            ("def run(allowed, effects):\n    if allowed:\n        try:\n            need(allowed)\n        except ValueError:\n            pass\n    effects.append(1)\n", 2, 7),
        ]
        for code, gate, effect in negatives:
            with self.subTest(code=code):
                contents, route = self.structural_route(code, gate, effect)
                with self.assertRaisesRegex(R.Refused, "gate does not dominate"):
                    R._check_gate_effects(contents, [route], [])

    def test_supported_refusal_order_and_positive_effect(self):
        sources = [
            ("def run(allowed, effects):\n    if not allowed:\n        raise ValueError('held')\n    effects.append(1)\n", 2, 4),
            ("def run(allowed, effects):\n    if not allowed:\n        return\n    effects.append(1)\n", 2, 4),
            ("def run(allowed, effects):\n    need(allowed)\n    effects.append(1)\n", 2, 3),
            ("def run(allowed, effects):\n    try:\n        need(allowed)\n    except ValueError:\n        return\n    effects.append(1)\n", 3, 6),
        ]
        for code, gate, effect in sources:
            with self.subTest(code=code):
                contents, route = self.structural_route(code, gate, effect)
                R._check_gate_effects(contents, [route], [])
                def need(allowed):
                    if not allowed:
                        raise ValueError('held')
                namespace = {"need": need}
                exec(code, namespace)
                effects = []
                try:
                    namespace['run'](False, effects)
                except ValueError:
                    pass
                self.assertEqual(effects, [])
                namespace['run'](True, effects)
                self.assertEqual(effects, [1])

    def test_sibling_effect_cannot_borrow_another_effects_gate(self):
        code = ("def run(allowed, effects):\n    if allowed:\n        need(allowed)\n"
                "        effects.append(1)\n    else:\n        effects.append(2)\n")
        contents, route = self.structural_route(code, 3, 4)
        route["effect_points"].append(self.gate_point(code, 6))
        with self.assertRaisesRegex(R.Refused, "effect has no dominating gate"):
            R._check_gate_effects(contents, [route], [])

    def test_shell_gate_order_is_function_and_branch_bound(self):
        guard = '  if [ "$DRY_RUN" -eq 1 ]; then\n    return 0\n  fi\n'
        good = 'run() {\n' + guard + '  effect\n}\n'
        bad = 'other() {\n' + guard + '}\nrun() {\n  effect\n}\n'
        sibling = 'run() {\n  if other; then\n' + guard + '  else\n    effect\n  fi\n}\n'
        elif_sibling = ('run() {\n  if first; then\n    :\n  elif second; then\n' + guard +
                        '  elif third; then\n    effect\n  fi\n}\n')
        for code, gate, effect, accepted in ((good, 2, 5, True), (bad, 2, 7, False),
                                            (sibling, 3, 7, False), (elif_sibling, 5, 9, False)):
            with self.subTest(code=code):
                contents, route = self.structural_route(code, gate, effect, shell=True)
                if accepted:
                    R._check_gate_effects(contents, [route], [])
                else:
                    with self.assertRaisesRegex(R.Refused, "gate does not dominate"):
                        R._check_gate_effects(contents, [route], [])

    def test_explicit_call_chains_validate_calls_refusal_and_order(self):
        source = ("def validate(allowed):\n    if not allowed:\n        raise ValueError('held')\n"
                  "def send(effects):\n    effects.append(1)\n"
                  "def run(allowed, effects):\n    validate(allowed)\n    send(effects)\n")
        def fixture(code):
            lines = code.splitlines()
            point = lambda text: self.gate_point(code, next(i for i, line in enumerate(lines, 1) if line.strip() == text))
            gate, effect = point("if not allowed:"), point("effects.append(1)")
            contents = {gate["path"]: code.encode()}
            def call(name):
                line = next(n.lineno for n in ast.walk(ast.parse(code)) if isinstance(n, ast.Call) and
                            ast.unparse(n.func) == name)
                return self.gate_point(code, line, callee=name)
            def target(name):
                return R.body(contents, {"path": gate["path"], "symbol": name})[0]
            route = {"id": "EXAMPLE-chain", "gates": [gate], "effect_points": [effect], "gate_chains": [
                {"gate": gate, "effect": effect, "calls": [
                    {"call": call("validate"), "target": target("validate"), "direction": "return"},
                    {"call": call("send"), "target": target("send"), "direction": "into"}]}]}
            return contents, route
        contents, route = fixture(source)
        R._check_gate_effects(contents, [route], [])
        other = "scripts/unrelated.py"
        contents[other] = b"def send(effects):\n    effects.append(2)\n"
        bad = copy.deepcopy(route)
        unrelated_effect = {"path": other, "line": 2, "text": "effects.append(2)"}
        bad["effect_points"] = [unrelated_effect]
        bad["gate_chains"][0]["effect"] = unrelated_effect
        bad["gate_chains"][0]["calls"][-1]["target"] = R.body(contents, {"path": other, "symbol": "send"})[0]
        with self.assertRaisesRegex(R.Refused, "chain call target mismatch"):
            R._check_gate_effects(contents, [bad], [])
        for change in ("target", "direction", "unbound-gate", "invented-call"):
            with self.subTest(metadata=change):
                bad = copy.deepcopy(route)
                edge = bad["gate_chains"][0]["calls"][0]
                if change == "target":
                    edge["target"] = bad["gate_chains"][0]["calls"][1]["target"]
                elif change == "direction":
                    edge["direction"] = "invented"
                elif change == "unbound-gate":
                    bad["gates"] = []
                else:
                    edge["call"] = bad["gate_chains"][0]["gate"]
                with self.assertRaises(R.Refused):
                    R._check_gate_effects(contents, [bad], [])
        for code in (source.replace("    validate(allowed)", "    if allowed:\n        validate(allowed)"),
                     source.replace("    validate(allowed)\n    send(effects)", "    send(effects)\n    validate(allowed)"),
                     source.replace("    if not allowed:", "    if allowed:\n        return\n    if not allowed:"),
                     source.replace("raise ValueError('held')", "return False"),
                     source.replace("def send", "async def send"),
                     source.replace("def send", "@decorator\ndef send")):
            with self.subTest(source=code):
                contents, route = fixture(code)
                with self.assertRaises(R.Refused):
                    R._check_gate_effects(contents, [route], [])

    def test_real_ruff_and_installer_routes_bind_their_actual_checks(self):
        value = json.loads((ROOT / R.INVENTORY).read_bytes())
        routes = {route["id"]: route for route in R._routes(value)}
        for name in ("X6.2", "I2.1"):
            route = routes[name]
            contents = {point["path"]: (ROOT / point["path"]).read_bytes() for point in R.route_points(route)}
            with self.subTest(route=name):
                R._check_gate_effects(contents, [route], [])
                bad = copy.deepcopy(route)
                if name == "X6.2":
                    gate = next(g for g in bad["gates"] if "ruff_version" in g["text"])
                    self.assertEqual(gate["text"], "if initial.ruff_version() != RUFF:")
                    # A real, current refusal in the same file is still unrelated
                    # to either guarded effect (it runs after the Ruff child).
                    lines = contents[gate["path"]].decode().splitlines()
                    gate.update(line=next(i for i, line in enumerate(lines, 1) if line.strip() == "if not isinstance(records, list):"),
                                text="if not isinstance(records, list):")
                else:
                    owners = set()
                    for gate in bad["gates"]:
                        data = contents[gate["path"]]
                        blocks = R._shell_blocks(data)[0][gate["line"]]
                        start = next(start for kind, start, _branch in blocks if kind == "function")
                        owners.add(data.decode().splitlines()[start - 1].strip())
                    self.assertEqual(owners, {"uninstall_skill() {", "validate_skill() {"})
                    enabling = next(g for g in route["review_gates"] if "args.write_manifest" in g["text"])
                    bad["gates"].append(enabling)
                bad["manual_order_override"] = "EXAMPLE invented exemption must have no authority"
                with self.assertRaisesRegex(R.Refused, "gate does not dominate"):
                    R._check_gate_effects(contents, [bad], [])

    def test_annotation_version_refuses_before_subprocess_with_positive(self):
        from tools import check_extended_code_health as health
        with mock.patch.object(health.initial, "ruff_version", return_value="EXAMPLE-wrong"), \
             mock.patch.object(health.subprocess, "run") as child:
            with self.assertRaisesRegex(SystemExit, "pinned Ruff"):
                health.annotation_diagnostics(ROOT, ["scripts/EXAMPLE.py"])
            child.assert_not_called()
        completed = subprocess.CompletedProcess([], 0, "[]", "")
        with mock.patch.object(health.initial, "ruff_version", return_value=health.RUFF), \
             mock.patch.object(health.subprocess, "run", return_value=completed) as child:
            self.assertEqual(health.annotation_diagnostics(ROOT, ["scripts/EXAMPLE.py"]), {})
            child.assert_called_once()
            self.assertEqual(child.call_args.args[0][:2], ["ruff", "check"])

    def gate_example(self, code, gate, effects=(), *, compact=False, same_key=False):
        root, _output, _review = self.example()
        (root / gate["path"]).write_text(code)
        value = json.loads((root / R.INVENTORY).read_bytes())
        route = value["routes"][0]
        route["gates"] = [gate]
        route["effect_points"] = list(effects)
        route["trace_files"].append(gate["path"])
        files, contents = R.source(root)
        value["source_bindings"].update({p: identity for p, identity in files.items() if p.startswith("scripts/")})
        coverage = value["primitive_coverage"]
        for index, hit in enumerate(R.primitive_hits(contents)):
            key = f"EXAMPLE-unexecuted-guard-{index}"
            coverage["hits"].append([*hit, ["exclude", key]])
            coverage["exclusions"][key] = {"reason": "This exact syntax fixture is inspected, never imported.",
                                             "conclusion": "EXAMPLE classifier-only candidate; no runtime authority."}
        if compact:
            value = self.compact_example(value)
            value["point_files"].append(gate["path"])
            def entry(point):
                selected = [2, point["line"], point["text"]]
                if "col" in point:
                    selected += [point["col"], point["end_line"], point["end_col"]]
                return selected
            value["points"]["gate"] = entry(gate)
            value["points"]["effect"] = entry(effects[0])
            value["contracts"]["EXAMPLE"]["effect_points"] = ["gate" if same_key else "effect"]
        (root / R.INVENTORY).write_bytes(R.inventory_bytes(value))
        return root

    def assert_gate_accepts(self, root):
        failure, observed = None, None
        try:
            route = R._routes(json.loads((root / R.INVENTORY).read_bytes()))[0]
            if route["effect_points"]:
                observed = R.trace(root)
            else:
                # Form-only samples (including a standalone raise) do not claim
                # to guard an unrelated function in the functioning fixture.
                contents = R.source(root)[1]
                observed = {"routes": [R.gate_span(contents, route["gates"][0])]}
        except R.Refused as error:
            failure = error
        self.assertIsNone(failure, f"current valid guard refused: {failure}")
        self.assertTrue(observed["routes"], "functioning EXAMPLE route must remain present")

    def test_gate_points_refuse_effects_and_non_guards(self):
        positives = [
            ("if not allowed:\n    pass\n", 1),
            ("if (\n    allowed\n):\n    pass\n", 1),
            ("raise ValueError(\n    'EXAMPLE held'\n)\n", 1),
            ("need(allowed, 'EXAMPLE held')\n", 1),
            ("result = normalize_command_spec(value)\n", 1),
            ("result: dict = normalize_command_spec(value)\n", 1),
        ]
        for code, line in positives:
            with self.subTest(valid_python=code):
                self.assert_gate_accepts(self.gate_example(code, self.gate_point(code, line)))
        code = "if (\n    allowed\n):\n    pass\n"
        self.assert_gate_accepts(self.gate_example(code, self.gate_point(code, predicate=True)))
        code = "if allowed and ready:\n    pass\n"
        fragment = self.gate_point(code, predicate=True)
        fragment.update(text="allowed", end_col=fragment["col"] + len("allowed"))
        root = self.gate_example(code, fragment)
        with self.assertRaisesRegex(R.Refused, "unsupported gate form"):
            R.trace(root)
        negatives = [
            ("result = {\n    'status': 'failed',\n}\n", 2),
            ("def guard_name():\n    pass\n", 1),
            ("'EXAMPLE message'\n", 1),
            ("changed = True\n", 1),
            ("target.write_text('EXAMPLE')\n", 1),
            ("import subprocess\nsubprocess.run(['true'])\n", 2),
            ("capability.claim()\n", 1),
            ("git_dir, common_dir = self._resolve_dirs()\n", 1),
            ("with capability._lock:\n    pass\n", 1),
            ("result = factory(\n    campaign_live_route=True,\n)\n", 2),
            ("evil.require_clean(allowed)\n", 1),
            ("result = custom_validator(allowed)\n", 1),
            ("if True:\n    pass\n", 1),
            ("if (\n    allowed\n):\n    pass\n", 2),
            ("raise ValueError(\n    'EXAMPLE message'\n)\n", 2),
            ("need(\n    allowed,\n    'EXAMPLE held',\n)\n", 2),
            ("need(allowed); value = 1\n", 1),
            ("if allowed: value = 1\n", 1),
            ("raise ValueError('held'); value = 1\n", 1),
        ]
        for code, line in negatives:
            with self.subTest(invalid_python=code, line=line):
                root = self.gate_example(code, self.gate_point(code, line))
                with self.assertRaisesRegex(R.Refused, "unsupported gate form"):
                    R.trace(root)
        shell_lines = [
            'if [ "$DRY_RUN" -eq 1 ]; then',
            'if [[ "$DRY_RUN" -eq 1 ]]; then',
            'if [[ "$DRY_RUN" -eq 0 ]]; then',
            'if [[ "$WRITE_CONFIG" -eq 1 && "$DRY_RUN" -eq 0 ]]; then',
            'if [[ "$REPLACE" -eq 1 && "$DRY_RUN" -eq 0 ]]; then',
            'if ! python3 -B "$CHECKER" --source-dir "$SOURCE_DIR" --installed-dir "$INSTALL_STAGE_DIR" --write-manifest --check; then',
            'entries="$(projection_list --list-entries)" || die "source does not satisfy the installed projection ($PROJECTION); nothing was installed"',
        ]
        for text in shell_lines:
            with self.subTest(valid_shell=text):
                code = text + "\n"
                self.assert_gate_accepts(self.gate_example(code, self.gate_point(code, shell=True)))
        guard = shell_lines[1]
        code = guard + "\n"
        col = guard.index('"$DRY_RUN"')
        fragment = {"path": "scripts/gates.sh", "line": 1, "col": col, "end_line": 1,
                    "end_col": col + len('"$DRY_RUN"'), "text": '"$DRY_RUN"'}
        with self.assertRaisesRegex(R.Refused, "unsupported gate form"):
            R.trace(self.gate_example(code, fragment))
        unknown_source = self.gate_point(code, shell=True)
        unknown_source["path"] = "scripts/gates.txt"
        with self.assertRaisesRegex(R.Refused, "unsupported gate form"):
            R.trace(self.gate_example(code, unknown_source))
        for prefix in ("cat <<'EOF'\n", "printf '\n", 'echo \\\n', 'printf "\n', "printf $'escaped\\'\n", "cat <<'EOF'\nignored\n"):
            with self.subTest(shell_nonstatement=prefix):
                code = prefix + guard + "\n"
                root = self.gate_example(code, self.gate_point(code, len(prefix.splitlines()) + 1, shell=True))
                with self.assertRaisesRegex(R.Refused, "unsupported gate form"):
                    R.trace(root)
        for prefix, line in (("cat <<$delimiter\n", 2), ("cat <<EOF <<SECOND\nSECOND\n", 3)):
            with self.subTest(unsupported_shell_context=prefix):
                code = prefix + guard + "\nEOF\nSECOND\n"
                root = self.gate_example(code, self.gate_point(code, line, shell=True))
                with self.assertRaisesRegex(R.Refused, "unsupported shell context"):
                    R.trace(root)
        for text in ('DRY_RUN=0', 'quote_cmd "${cmd[@]}"', 'if arbitrary; then'):
            with self.subTest(invalid_shell=text):
                code = text + "\n"
                root = self.gate_example(code, self.gate_point(code, shell=True))
                with self.assertRaisesRegex(R.Refused, "unsupported gate form"):
                    R.trace(root)
        for prefix in ("cat <<'EOF'\nignored\nEOF\n", 'cat <<-EOF\nignored\n\tEOF\n', "printf '\nignored'\n", "printf $'escaped\\' quote'\n", "printf 'literal\\'\n", 'echo \\\ncontinued\n', "# ignored ' <<EOF\n", 'printf "escaped\\" quote"\n'):
            with self.subTest(shell_context_ended=prefix):
                code = prefix + guard + "\n"
                point = self.gate_point(code, len(prefix.splitlines()) + 1, shell=True)
                self.assert_gate_accepts(self.gate_example(code, point))

    def test_gate_effect_overlap_refuses_after_coherent_rebinding(self):
        code = "need(allowed)\n"
        point = self.gate_point(code, callee="need")
        for compact, same_key in ((False, False), (True, False), (True, True)):
            with self.subTest(equal_span_compact=compact, same_key=same_key):
                root = self.gate_example(code, point, [point], compact=compact, same_key=same_key)
                with self.assertRaisesRegex(R.Refused, "gate overlaps effect"):
                    R.trace(root)
        for code in ("import subprocess\nif subprocess.run(['true']):\n    pass\n",
                     "if capability.claim():\n    pass\n"):
            with self.subTest(real_effect_in_predicate=code):
                line = 2 if code.startswith("import") else 1
                root = self.gate_example(code, self.gate_point(code, line))
                with self.assertRaisesRegex(R.Refused, "gate overlaps effect"):
                    R.trace(root)
        code = "if allowed:\n    need(allowed)\n    effects.append('EXAMPLE')\n"
        self.assert_gate_accepts(self.gate_example(code, self.gate_point(code),
                                                 [self.gate_point(code, 3, callee="effects.append")]))
        code = "label = 'é'; need(allowed); effects.append('EXAMPLE')\n"
        gate = self.gate_point(code, callee="need")
        effect = self.gate_point(code, callee="effects.append")
        self.assert_gate_accepts(self.gate_example(code, gate, [effect]))
        byte_start = len(code[:code.index("need")].encode())
        self.assertEqual(R.gate_span({gate["path"]: code.encode()}, gate),
                         (gate["path"], byte_start, byte_start + len("need(allowed)")))
        code = "if allowed: effects.append('EXAMPLE')\n"
        gate = {"path": "scripts/gates.py", "line": 1, "col": 0, "end_line": 1,
                "end_col": len("if allowed:"), "text": "if allowed:"}
        self.assert_gate_accepts(self.gate_example(code, gate,
                                                 [self.gate_point(code, callee="effects.append")]))
        code = "if allowed():\n    effects.append('EXAMPLE')\n"
        self.assert_gate_accepts(self.gate_example(code, self.gate_point(code, predicate=True),
                                                 [self.gate_point(code, 2, callee="effects.append")]))
        code = "need(\n    allowed\n)\n"
        prefix = self.gate_point(code)
        self.assertEqual(R._effect_interval(code.encode(), prefix), (0, len(code.rstrip())))
        root = self.gate_example(code, self.gate_point(code, callee="need"), [prefix])
        with self.assertRaisesRegex(R.Refused, "gate overlaps effect"):
            R.trace(root)
        code = "need(wrapper(allowed))\n"
        inner = self.gate_point(code, callee="wrapper")
        start = code.index("wrapper")
        self.assertEqual(R._effect_interval(code.encode(), inner), (start, start + len("wrapper(allowed)")))

    def _installer_pair(self):
        skills = self.root / "install/skills"
        marker = self.root / "validator-argv.json"
        validator = self.root / "validator.py"
        validator.write_text("import json,sys\nfrom pathlib import Path\n" +
                             f"Path({str(marker)!r}).write_text(json.dumps(sys.argv))\n")
        command = [str(ROOT / "scripts/install.sh"), "--skills-dir", str(skills), "--yes"]
        env = dict(os.environ, SKILL_VALIDATOR=str(validator))
        dry = subprocess.run([*command, "--dry-run"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertFalse(marker.exists())
        self.assertFalse(skills.exists())
        installed = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(installed.returncode, 0, installed.stdout + installed.stderr)
        target = skills / "complex-work-orchestration"
        self.assertEqual(json.loads(marker.read_text()), [str(validator), str(target)])
        snapshot = {str(p.relative_to(target)): R.digest(p.read_bytes()) for p in target.rglob("*") if p.is_file()}
        dry = subprocess.run([*command, "--uninstall", "--dry-run"], env=env, capture_output=True, timeout=30)
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertEqual({str(p.relative_to(target)): R.digest(p.read_bytes()) for p in target.rglob("*") if p.is_file()}, snapshot)
        removed = subprocess.run([*command, "--uninstall"], env=env, capture_output=True, timeout=30)
        self.assertEqual(removed.returncode, 0, removed.stdout + removed.stderr)
        self.assertFalse(target.exists())
        backups = list((skills.parent / "skill-backups").iterdir())
        self.assertEqual(len(backups), 1)
        self.assertEqual({str(p.relative_to(backups[0])): R.digest(p.read_bytes()) for p in backups[0].rglob("*") if p.is_file()}, snapshot)


    def _driver_pair(self):
        from tools import check_extended_code_health as health
        for name in (health.SUBJECT, health.DRIVER):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        driver = self.root / health.DRIVER
        real = driver.with_suffix(".real.py")
        driver.rename(real)
        driver.symlink_to(real)
        with mock.patch.object(health.runpy, "run_path", wraps=health.runpy.run_path) as execute:
            failure = None
            try:
                health.measure(self.root)
            except BaseException as error:
                failure = error
            execute.assert_not_called()
            self.assertIsInstance(failure, SystemExit)
            self.assertIn("indirect approved", str(failure))
            driver.unlink()
            real.rename(driver)
            health.measure(self.root)
            self.assertEqual(execute.call_args_list[0], mock.call(str(driver), run_name="__w21_measurement__"))


    def _dns_pair(self):
        import dispatch_work as dispatch
        import socket
        records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.2.3.4", 443))]
        with mock.patch.object(dispatch.socket, "getaddrinfo", return_value=records) as dns:
            failure = None
            try:
                dispatch.validate_local_endpoint_base_url("https://example.invalid")
            except BaseException as error:
                failure = error
            dns.assert_not_called()
            self.assertIsInstance(failure, SystemExit)
            self.assertEqual(dispatch.validate_local_endpoint_base_url("https://10.2.3.4"), ["10.2.3.4"])
            dns.assert_not_called()
            self.assertEqual(dispatch.pinned_local_endpoint_address("https://example.invalid", allow_private_dns=True), "10.2.3.4")
            dns.assert_called_once_with("example.invalid", 0, type=socket.SOCK_STREAM)
        connection = dispatch.PinnedHTTPConnection("example.invalid", 443, pinned_address="10.2.3.4", timeout=2)
        with mock.patch.object(connection, "_create_connection", return_value=mock.Mock()) as connect:
            connection.connect()
            connect.assert_called_once_with(("10.2.3.4", 443), 2, None)


    def _expert_pair(self):
        import spawn_expert_reviews as experts
        text = "Add OIDC login to the OpenShift platform cluster networking and storage layer"
        route = experts.classify_work(text)
        reviews, unmet = experts.planned_expert_reviews("Expert review", route, 3)
        self.assertFalse(unmet)
        self.assertEqual(len(reviews), 4)
        missing = {**route, "ranked_experts": [e for e in route["ranked_experts"] if e["name"] != "security"]}
        for label, selected, dry, refused in (("admitted", route, False, False), ("missing", missing, False, True),
                                             ("dry-admitted", route, True, False), ("dry-missing", missing, True, True)):
            with self.subTest(experts=label), mock.patch.object(experts, "classify_work", return_value=selected), \
                 mock.patch.object(experts, "bind_project_beads"), \
                 mock.patch.object(experts, "create_bead", side_effect=lambda title, **kw: {"id": "EXAMPLE", "title": title}) as creates, \
                 mock.patch.object(sys, "argv", ["spawn_expert_reviews.py", text, *(["--dry-run"] if dry else [])]), \
                 mock.patch("sys.stdout", io.StringIO()):
                failure = None
                try:
                    experts.main()
                except SystemExit as error:
                    failure = error
                self.assertEqual(creates.call_count, 0 if refused or dry else 4)
                self.assertEqual([c.args[0] for c in creates.call_args_list], [] if refused or dry else [r["title"] for r in reviews])
                if refused:
                    self.assertIsInstance(failure, SystemExit)
                    self.assertIn("required experts unmet: security", str(failure))
                else:
                    self.assertIsNone(failure)


    def test_remaining_boundary_pairs_at_actual_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            self.root = Path(directory)
            for row in (self._installer_pair, self._driver_pair, self._dns_pair, self._expert_pair):
                with self.subTest(row=row.__name__):
                    row()

    def test_witness_columns_preserve_named_witnesses_and_exact_trace(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        value, _digest = R.inventory(root)
        pair = value["witnesses"]["pair"]
        pair.update(kind="zero-effect-refusal", support=[])
        value["witnesses"]["named"] = dict(pair, limits="EXAMPLE optional witness limit")
        value["contracts"]["EXAMPLE"]["witnesses"].append("named")
        path.write_bytes(R.inventory_bytes(value))
        expected = R.trace(root)

        columns = ["assertion", "body", "kind", "positive", "support", "test_id"]
        value.update(witness_columns=columns, shared_strings={"3": pair["test_id"]})
        raw = R.inventory_bytes(value)
        path.write_bytes(raw)
        stored = json.loads(raw)["witnesses"]
        self.assertEqual(stored["pair"], [pair[key] for key in columns[:-1]] + [{"$": 3}])
        self.assertEqual(stored["named"]["limits"], "EXAMPLE optional witness limit")
        loaded, _digest = R.inventory(root)
        self.assertEqual(loaded["witnesses"], value["witnesses"])
        self.assertEqual(R.inventory_bytes(loaded), raw)
        observed = R.trace(root)
        for field in ("routes", "sites", "primitive_hits", "primitive_coverage"):
            self.assertEqual(observed[field], expected[field])

    def test_witness_columns_refuse_malformed_declarations_and_rows(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        value, _digest = R.inventory(root)
        columns = ["assertion", "body", "kind", "positive", "support", "test_id"]
        value["witness_columns"] = columns
        pair = value["witnesses"]["pair"]
        pair.update(kind="zero-effect-refusal", support=[])
        row = [pair[key] for key in columns]
        for declared, malformed in ((columns[::-1], row), (columns, row[:-1]), (columns, row + ["EXAMPLE"]),
                                    (columns, [True, *row[1:]]), (columns, [*row[:4], "test", row[5]]),
                                    (columns, [*row[:4], [False], row[5]])):
            with self.subTest(columns=declared, row=malformed):
                value["witness_columns"] = declared
                value["witnesses"]["pair"] = malformed
                path.write_bytes(R._inventory_sections(value) + b"\n")
                with self.assertRaisesRegex(R.Refused, "witness column"):
                    R.inventory(root)
        value.pop("witness_columns")
        value["witnesses"]["pair"] = row
        path.write_bytes(R._inventory_sections(value) + b"\n")
        with self.assertRaisesRegex(R.Refused, "witness columns must be declared"):
            R.inventory(root)

    def test_source_binding_path_aliases_preserve_exact_trace_and_legacy_readback(self):
        root, _output, _review = self.example(compact=True)
        expected = R.trace(root)
        path = root / R.INVENTORY
        value, _digest = R.inventory(root)
        value.update(source_binding_columns=["sha256", "mode", "size"],
                     shared_strings={"3": "scripts/example.py"})
        legacy = R.inventory_bytes(value)
        path.write_bytes(legacy)
        self.assertEqual(R.inventory(root)[0]["source_bindings"], value["source_bindings"])
        value["source_binding_path_keys"] = "point-files-v1"
        raw = R.inventory_bytes(value)
        path.write_bytes(raw)
        stored = json.loads(raw)
        self.assertEqual(stored["point_files"][0], {"$": 3})
        self.assertEqual(set(stored["source_bindings"]), {"@0", "@1", "scripts/__init__.py", "tests/__init__.py"})
        loaded, _digest = R.inventory(root)
        self.assertEqual(loaded["source_bindings"], value["source_bindings"])
        self.assertEqual(R.inventory_bytes(loaded), raw)
        observed = R.trace(root)
        for field in ("routes", "sites", "primitive_hits", "primitive_coverage"):
            self.assertEqual(observed[field], expected[field])

    def test_source_binding_path_aliases_refuse_ambiguous_or_unbounded_keys(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        value, _digest = R.inventory(root)
        value.update(source_binding_columns=["sha256", "mode", "size"],
                     source_binding_path_keys="point-files-v1")
        raw = R.inventory_bytes(value)
        stored = json.loads(raw)
        changes = (
            lambda row: row.update(source_binding_path_keys=True),
            lambda row: row.pop("source_binding_columns"),
            lambda row: row.update(point_files=["scripts/example.py"] * 2),
            lambda row: row.update(point_files=["scripts/example.py", "../outside"]),
            lambda row: row["source_bindings"].update({"scripts/example.py": row["source_bindings"]["@0"]}),
            *(lambda row, key=key: row["source_bindings"].update({key: row["source_bindings"].pop("@0")})
              for key in ("@", "@-1", "@01", "@+0", "@2", "@12000", "@123456", "@０", "scripts//example.py")),
        )
        for change in changes:
            invalid = copy.deepcopy(stored)
            change(invalid)
            with self.subTest(invalid=invalid["source_bindings"]):
                path.write_bytes(R._inventory_sections(invalid) + b"\n")
                with self.assertRaisesRegex(R.Refused, "source binding"):
                    R.inventory(root)
        duplicate = next(line for line in raw.splitlines() if line.startswith(b'"@0":'))
        path.write_bytes(raw.replace(duplicate, duplicate + b"\n\n" + duplicate, 1))
        with self.assertRaisesRegex(R.Refused, "canonical inventory layout"):
            R.inventory(root)
        with patch.object(R, "MAX_FILE", len(R.encoded(stored))):
            with self.assertRaisesRegex(R.Refused, "decoded inventory string budget"):
                R._source_binding_paths(stored, compact=False)

    def test_inventory_record_spacing_round_trips_and_requires_canonical_bytes(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        legacy = path.read_bytes()
        self.assertIn(b",\n\n", legacy)
        value, _digest = R.inventory(root)
        trace = R.trace(root)
        value["record_spacing"] = "single-newline-v1"
        compact = R.inventory_bytes(value)
        self.assertNotIn(b",\n\n", compact)
        path.write_bytes(compact)
        loaded, _digest = R.inventory(root)
        self.assertEqual(loaded, value)
        self.assertEqual(R.inventory_bytes(loaded), compact)
        observed = R.trace(root)
        for field in ("routes", "sites", "primitive_hits", "primitive_coverage"):
            self.assertEqual(observed[field], trace[field])
        for wrong in (compact.replace(b",\n", b",\n\n", 1), legacy.replace(b",\n\n", b",\n", 1)):
            path.write_bytes(wrong)
            with self.assertRaisesRegex(R.Refused, "canonical inventory layout"):
                R.inventory(root)
        for spacing in (None, True, "", "blank-line-v1"):
            with self.subTest(spacing=spacing), self.assertRaisesRegex(R.Refused, "inventory record spacing"):
                R.inventory_bytes({**loaded, "record_spacing": spacing})

    def test_source_binding_digest_encoding_round_trips_with_literal_and_alias_paths(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        expected = R.trace(root)
        value, _digest = R.inventory(root)
        value["source_binding_columns"] = ["sha256", "mode", "size"]
        source = "scripts/example.py"
        identity = value["source_bindings"][source]
        legacy = R.inventory_bytes(value)
        self.assertEqual(json.loads(legacy)["source_bindings"][source][0], identity["sha256"])
        path.write_bytes(legacy)
        self.assertEqual(R.inventory(root)[0]["source_bindings"][source], identity)
        value["source_binding_digest_encoding"] = "sha256-base64url-v1"
        for key in (source, "@0"):
            if key == "@0":
                value["source_binding_path_keys"] = "point-files-v1"
            with self.subTest(key=key):
                raw = R.inventory_bytes(value)
                path.write_bytes(raw)
                stored = json.loads(raw)["source_bindings"][key]
                self.assertRegex(stored[0], r"^[A-Za-z0-9_-]{43}$")
                self.assertEqual(stored[1:], [identity["mode"], identity["size"]])
                loaded, _digest = R.inventory(root)
                self.assertEqual(loaded["source_bindings"], value["source_bindings"])
                self.assertEqual(R.inventory_bytes(loaded), raw)
                observed = R.trace(root)
                for field in ("routes", "sites", "primitive_hits", "primitive_coverage"):
                    self.assertEqual(observed[field], expected[field])

    def test_source_binding_digest_encoding_refuses_malformed_or_unbounded_expansion(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        value, _digest = R.inventory(root)
        value.update(source_binding_columns=["sha256", "mode", "size"],
                     source_binding_path_keys="point-files-v1", source_binding_digest_encoding="sha256-base64url-v1")
        stored = json.loads(R.inventory_bytes(value))
        valid = stored["source_bindings"]["@0"][0]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        noncanonical = valid[:-1] + alphabet[alphabet.index(valid[-1]) + 1]
        for malformed in (None, True, valid[:-1], valid + "=", "+" + valid[1:], "/" + valid[1:],
                          noncanonical, value["source_bindings"]["scripts/example.py"]["sha256"]):
            with self.subTest(digest=malformed):
                altered = copy.deepcopy(stored)
                altered["source_bindings"]["@0"][0] = malformed
                path.write_bytes(R._inventory_sections(altered) + b"\n")
                with self.assertRaisesRegex(R.Refused, "source binding digest|canonical inventory layout"):
                    R.inventory(root)
        for mode in (None, False, "other", "undeclared"):
            with self.subTest(mode=mode):
                altered = copy.deepcopy(stored)
                if mode == "undeclared":
                    altered.pop("source_binding_digest_encoding")
                else:
                    altered["source_binding_digest_encoding"] = mode
                path.write_bytes(R._inventory_sections(altered) + b"\n")
                with self.assertRaisesRegex(R.Refused, "source binding digest"):
                    R.inventory(root)
        without_aliases = {**stored, "source_bindings": R._source_binding_paths(stored, compact=False)}
        with patch.object(R, "MAX_FILE", len(R.encoded(without_aliases))):
            with self.assertRaisesRegex(R.Refused, "decoded inventory string budget exceeded by source binding digests"):
                R._source_binding_layout(stored, compact=False)

    def test_point_digest_encoding_preserves_legacy_point_and_trace_identities(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        value, _digest = R.inventory(root)
        expected = R.trace(root)
        self.assertEqual(json.loads(path.read_bytes())["points"], value["points"])
        value.update(point_digest_encoding="sha256-base64url-v1",
                     shared_strings={"18": value["points"]["test"][3]})
        raw = R.inventory_bytes(value)
        path.write_bytes(raw)
        stored = json.loads(raw)
        self.assertRegex(stored["points"]["entry"][3], r"^[A-Za-z0-9_-]{43}$")
        self.assertEqual(stored["points"]["test"][3], {"$": 18})
        for key in ("gate", "effect"):
            self.assertEqual(stored["points"][key], value["points"][key])
        loaded, _digest = R.inventory(root)
        self.assertEqual(loaded["points"], value["points"])
        self.assertEqual(R.inventory_bytes(loaded), raw)
        self.assertEqual(R._routes(stored), R._routes(value))
        observed = R.trace(root)
        for field in ("routes", "sites", "primitive_hits", "primitive_coverage"):
            self.assertEqual(observed[field], expected[field])

    def test_point_digest_encoding_refuses_corrupt_and_undeclared_rows(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        value, _digest = R.inventory(root)
        value["point_digest_encoding"] = "sha256-base64url-v1"
        stored = json.loads(R.inventory_bytes(value))
        valid = stored["points"]["entry"][3]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        noncanonical = valid[:-1] + alphabet[alphabet.index(valid[-1]) + 1]
        for malformed in (None, True, valid[:-1], valid + "=", noncanonical, value["points"]["entry"][3]):
            with self.subTest(digest=malformed):
                altered = copy.deepcopy(stored)
                altered["points"]["entry"][3] = malformed
                path.write_bytes(R._inventory_sections(altered) + b"\n")
                with self.assertRaisesRegex(R.Refused, "point digest|canonical inventory layout"):
                    R.inventory(root)
        path.write_bytes(R._inventory_sections({**stored, "point_digest_encoding": "other"}) + b"\n")
        with self.assertRaisesRegex(R.Refused, "point digest encoding"):
            R.inventory(root)
        undeclared = {key: item for key, item in stored.items() if key != "point_digest_encoding"}
        path.write_bytes(R._inventory_sections(undeclared) + b"\n")
        with self.assertRaisesRegex(R.Refused, "stale entrypoint body or location"):
            R.trace(root)
        expanded = R._string_layout(stored, compact=False)
        with patch.object(R, "MAX_FILE", len(R.encoded(expanded))):
            with self.assertRaisesRegex(R.Refused, "decoded inventory string budget exceeded by point digests"):
                R._point_digest_layout(expanded, compact=False)

    def test_primitive_digest_encoding_preserves_exact_hits_with_either_path_layout(self):
        code = "import subprocess\nsubprocess.run(['EXAMPLE-1'])\nsubprocess.run(['EXAMPLE-2'])\n"
        root, value, _hits = self.primitive_example(code, "exclude")
        path = root / R.INVENTORY
        expected = R.trace(root)
        self.assertEqual(R.inventory(root)[0]["primitive_coverage"], value["primitive_coverage"])
        for compact_paths in (False, True):
            with self.subTest(compact_paths=compact_paths):
                if compact_paths:
                    self.compact_primitive_paths(value)
                coverage = value["primitive_coverage"]
                coverage["hit_digest_encoding"] = "sha256-base64url-v1"
                value["shared_strings"] = {"7": coverage["hits"][1][6]}
                raw = R.inventory_bytes(value)
                path.write_bytes(raw)
                stored = json.loads(raw)["primitive_coverage"]
                self.assertRegex(stored["hits"][0][6], r"^[A-Za-z0-9_-]{43}$")
                self.assertEqual(stored["hits"][1][6], {"$": 7})
                self.assertEqual(R.inventory_bytes(R.inventory(root)[0]), raw)
                observed = R.trace(root)
                for field in ("routes", "primitive_hits", "primitive_coverage"):
                    self.assertEqual(observed[field], expected[field])

        invalid = json.loads(raw)
        digest = invalid["primitive_coverage"]["hits"][0][6]
        invalid["primitive_coverage"]["hits"][0][6] = digest + "="
        path.write_bytes(R._inventory_sections(invalid) + b"\n")
        with self.assertRaisesRegex(R.Refused, "primitive hit digest"):
            R.inventory(root)
        invalid["primitive_coverage"]["hits"][0][6] = digest
        invalid["primitive_coverage"].pop("hit_digest_encoding")
        path.write_bytes(R._inventory_sections(invalid) + b"\n")
        with self.assertRaisesRegex(R.Refused, "full SHA256 required"):
            R.trace(root)

    def test_sparse_manual_decision_columns_preserve_named_routes_and_refuse_bad_rows(self):
        root, _output, _review = self.example(compact=True)
        path = root / R.INVENTORY
        original = R.inventory(root)[0]
        original["route_columns"] = sorted({key for row in original["routes"] for key in row})
        original["manual_decisions"] = {
            "EXAMPLE-a": {"conclusion": "EXAMPLE exact decision", "source": ["entry"]},
            "EXAMPLE-b": {"reason": "EXAMPLE optional field", "review_evidence": "EXAMPLE pending",
                          "selected_resources": ["EXAMPLE read"]},
        }
        original["contracts"]["EXAMPLE"]["manual_decisions"] = ["EXAMPLE-a", "EXAMPLE-b"]
        legacy = R.inventory_bytes(original)
        path.write_bytes(legacy)
        self.assertEqual(R.inventory_bytes(R.inventory(root)[0]), legacy)
        before = R.trace(root)
        columns = ["conclusion", "evidence_contracts", "explicit_constructor_sites", "external_trust_limit",
                   "later_consumer_bytes", "reason", "review_evidence", "selected_resources", "source"]
        compact = R.inventory_bytes({**original, "manual_decision_columns": columns})
        path.write_bytes(compact)
        stored = json.loads(compact)
        self.assertTrue(all(type(row) is list for row in stored["manual_decisions"].values()))
        loaded = R.inventory(root)[0]
        self.assertEqual(loaded["manual_decisions"], original["manual_decisions"])
        self.assertEqual(R.inventory_bytes(loaded), compact)
        self.assertEqual(R.trace(root)["routes"], before["routes"])
        for changes, error in (
            ({"manual_decision_columns": columns[::-1]}, "manual decision columns refused"),
            ({"manual_decisions": {"EXAMPLE-a": [True, "EXAMPLE exact decision"]}}, "route column mask refused"),
            ({"manual_decisions": {"EXAMPLE-a": [3, "EXAMPLE wrong width"]}}, "route column row width refused"),
            ({"manual_decisions": {"EXAMPLE-a": {"unknown": "EXAMPLE unbound field"}}}, "route fields outside"),
        ):
            path.write_bytes(R._inventory_sections({**stored, **changes}) + b"\n")
            with self.subTest(changes=changes), self.assertRaisesRegex(R.Refused, error):
                R.inventory(root)


if __name__ == "__main__":
    unittest.main()
