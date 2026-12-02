"""Offline checks of operation-local executable schema validation."""

from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))

from cwo_core.supervision import registered_n1_qualification as qualification


class PoolExecutableSchemaCheckTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.binary = root / 'codex'
        self.binary.write_bytes(b'EXAMPLE approved executable')
        self.binary.chmod(0o700)
        self.digest = sha256(self.binary.read_bytes()).hexdigest()
        self.launcher = root / 'bwrap'
        self.launcher.write_bytes(b'EXAMPLE fixed namespace launcher')
        self.launcher.chmod(0o700)
        self.enterContext(patch.object(qualification.schema, 'fixed_launcher', return_value=self.launcher))
        self.probe = self.enterContext(patch.object(qualification, 'check_codex_capabilities'))

    def test_same_executable_reuses_one_probe_per_pool(self):
        for _ in range(2):
            check = qualification.PoolExecutableSchemaCheck()
            for _ in range(4):
                check.require_current(str(self.binary), self.digest)
        self.assertEqual(self.probe.call_count, 2)

    def test_signed_executable_drift_refuses_and_invalidates_the_success(self):
        check = qualification.PoolExecutableSchemaCheck()
        original = self.binary.read_bytes()
        check.require_current(str(self.binary), self.digest)
        self.binary.write_bytes(b'EXAMPLE changed executable!')
        with self.assertRaisesRegex(qualification.QualificationError, 'differs from the signed binary'):
            check.require_current(str(self.binary), self.digest)
        self.probe.assert_called_once()
        self.binary.write_bytes(original)
        check.require_current(str(self.binary), self.digest)
        self.assertEqual(self.probe.call_count, 2)

    def test_same_bytes_with_new_binary_or_launcher_identity_reprobe(self):
        check = qualification.PoolExecutableSchemaCheck()
        check.require_current(str(self.binary), self.digest)
        for path in (self.binary, self.launcher):
            replacement = path.with_suffix('.replacement')
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(0o700)
            replacement.replace(path)
            check.require_current(str(self.binary), self.digest)
        self.assertEqual(self.probe.call_count, 3)

    def test_failed_probe_never_becomes_reusable(self):
        check = qualification.PoolExecutableSchemaCheck()
        self.probe.side_effect = [qualification.CapabilityError('EXAMPLE failed schema'), None]
        with self.assertRaisesRegex(qualification.QualificationError, 'failed schema'):
            check.require_current(str(self.binary), self.digest)
        check.require_current(str(self.binary), self.digest)
        check.require_current(str(self.binary), self.digest)
        self.assertEqual(self.probe.call_count, 2)

    def test_launcher_drift_during_probe_requires_a_new_probe(self):
        check = qualification.PoolExecutableSchemaCheck()

        def change_launcher(_binary, *, launcher, n1_qualification):
            self.assertTrue(n1_qualification)
            self.launcher.write_bytes(b'EXAMPLE launcher has changed')
            launcher(self.binary.parent)

        self.probe.side_effect = change_launcher
        with self.assertRaisesRegex(qualification.QualificationError, 'launcher changed during schema generation'):
            check.require_current(str(self.binary), self.digest)
        self.probe.side_effect = None
        check.require_current(str(self.binary), self.digest)
        self.assertEqual(self.probe.call_count, 2)
