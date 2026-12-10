"""Exercise ordinary withdrawal publication with local filesystem failures."""

from collections.abc import Callable
from contextlib import AbstractContextManager
import errno
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from cwo_core.native_pool_withdrawal_receipt import _EPISODE_FILE, open_withdrawal_receipts, publish_withdrawal  # noqa: E402
from cwo_core.private_artifact import PrivateArtifactError, PrivateDirectory  # noqa: E402


_CHILD = "worker-one"
_PEER = "worker-two"
_ELIGIBLE = frozenset({_CHILD})
_APPROVAL = "a" * 64


class WithdrawalEpisodePublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.episode = self.root / _EPISODE_FILE

    def open_receipts(self) -> AbstractContextManager[Callable[[frozenset[str]], str | None] | None]:
        return open_withdrawal_receipts(self.root, pool_id="pool", approval_sha256=_APPROVAL, transaction_id="txn",
                                        pool_epoch="epoch", contract_sha256="b" * 64, child_ids=(_CHILD, _PEER))

    def test_retries_pre_link_failure_with_unchanged_eligibility(self) -> None:
        with self.open_receipts() as poll:
            assert poll is not None
            with patch.object(os, "fsync", side_effect=OSError(errno.EIO, "synthetic file sync failure")) as sync:
                self.assertIsNone(poll(_ELIGIBLE))
                sync.assert_called_once()
            self.assertFalse(self.episode.exists())

            self.assertIsNone(poll(_ELIGIBLE))
            publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
            self.assertEqual(poll(_ELIGIBLE), _CHILD)
            self.assertIsNone(poll(_ELIGIBLE))
        self.assertFalse(self.episode.exists())

    def test_accepts_identical_episode_retained_after_link_failure(self) -> None:
        real_fsync = os.fsync

        def fail_directory_sync(descriptor: int) -> None:
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError(errno.EIO, "synthetic directory sync failure")
            real_fsync(descriptor)

        with self.open_receipts() as poll:
            assert poll is not None
            with patch.object(os, "fsync", side_effect=fail_directory_sync) as sync:
                self.assertIsNone(poll(_ELIGIBLE))
                self.assertEqual(sync.call_count, 2)
            inode = self.episode.stat().st_ino
            publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
            with patch.object(PrivateDirectory, "write", autospec=True) as write:
                self.assertEqual(poll(_ELIGIBLE), _CHILD)
                self.assertIsNone(poll(_ELIGIBLE))
                write.assert_not_called()
            self.assertEqual(self.episode.stat().st_ino, inode)
        self.assertFalse(self.episode.exists())

    def test_persistent_pre_link_failure_stops_retrying_unchanged_eligibility(self) -> None:
        with self.open_receipts() as poll:
            assert poll is not None
            with patch.object(os, "fsync", side_effect=OSError(errno.EIO, "synthetic file sync failure")) as sync:
                for _ in range(5):
                    self.assertIsNone(poll(_ELIGIBLE))
                self.assertEqual(sync.call_count, 2)
            self.assertFalse(self.episode.exists())

            self.assertIsNone(poll(frozenset()))
            self.assertIsNone(poll(_ELIGIBLE))
            self.assertTrue(self.episode.exists())

    def _assert_retries_episode_retirement(self, operation: str) -> None:
        expanded = _ELIGIBLE | {_PEER}
        with self.open_receipts() as poll:
            assert poll is not None
            self.assertIsNone(poll(_ELIGIBLE))
            old_snapshot = self.episode.read_bytes()
            publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
            real_operation = getattr(os, operation)
            failed = False

            def fail_old_episode(name, *args, **kwargs):
                nonlocal failed
                dir_fd = kwargs.get("dir_fd")
                if (not failed and name == _EPISODE_FILE and dir_fd is not None
                        and os.path.samestat(os.fstat(dir_fd), self.root.stat())):
                    failed = True
                    raise OSError(errno.EIO, "synthetic episode retirement failure")
                return real_operation(name, *args, **kwargs)

            with patch.object(os, operation, side_effect=fail_old_episode):
                self.assertEqual(poll(expanded), _CHILD)
            self.assertTrue(failed)
            self.assertEqual(self.episode.read_bytes(), old_snapshot)

            self.assertIsNone(poll(expanded))
            publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_PEER)
            self.assertEqual(poll(expanded), _PEER)
        self.assertFalse(self.episode.exists())

    def test_retries_episode_retirement_after_read_io_error(self) -> None:
        self._assert_retries_episode_retirement("open")

    def test_retries_episode_retirement_after_unlink_io_error(self) -> None:
        self._assert_retries_episode_retirement("unlink")

    def test_persistent_episode_retirement_failure_is_bounded_and_cleanup_retries(self) -> None:
        with self.open_receipts() as poll:
            assert poll is not None
            self.assertIsNone(poll(_ELIGIBLE))
            old_snapshot = self.episode.read_bytes()
            with patch.object(os, "unlink", side_effect=OSError(errno.EIO, "synthetic retirement failure")) as unlink:
                for _ in range(5):
                    self.assertIsNone(poll(frozenset()))
                self.assertEqual(unlink.call_count, 2)
            self.assertEqual(self.episode.read_bytes(), old_snapshot)
        self.assertFalse(self.episode.exists())

    def test_retirement_retry_and_cleanup_preserve_episode_substitutions(self) -> None:
        for substitute in ("unrelated", "symlink"):
            with self.subTest(substitute=substitute), self.open_receipts() as poll:
                assert poll is not None
                self.assertIsNone(poll(_ELIGIBLE))
                old_snapshot = self.episode.read_bytes()
                with patch.object(os, "unlink", side_effect=OSError(errno.EIO, "synthetic retirement failure")):
                    self.assertIsNone(poll(frozenset()))
                self.episode.unlink()
                with PrivateDirectory.open(self.root) as directory:
                    if substitute == "symlink":
                        target = directory.write("substitute-target", old_snapshot)
                        self.episode.symlink_to(target)
                    else:
                        directory.write(_EPISODE_FILE, b"unrelated episode\n")
                self.assertIsNone(poll(frozenset()))
            if substitute == "symlink":
                self.assertTrue(self.episode.is_symlink())
                self.assertEqual(target.read_bytes(), old_snapshot)
            else:
                self.assertEqual(self.episode.read_bytes(), b"unrelated episode\n")
            self.episode.unlink()

    def test_different_episode_is_preserved_and_does_not_suppress_retry(self) -> None:
        with PrivateDirectory.open(self.root) as directory:
            directory.write(_EPISODE_FILE, b"other episode\n")
        with self.open_receipts() as poll:
            assert poll is not None
            self.assertIsNone(poll(_ELIGIBLE))
            self.assertEqual(self.episode.read_bytes(), b"other episode\n")
            self.episode.unlink()

            self.assertIsNone(poll(_ELIGIBLE))
            publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
            self.assertEqual(poll(_ELIGIBLE), _CHILD)

    def test_receipt_recovers_post_link_sync_failure_after_consumption(self) -> None:
        sync_directory = False

        with self.open_receipts() as poll:
            assert poll is not None
            self.assertIsNone(poll(_ELIGIBLE))
            real_fsync = os.fsync

            def fail_first_directory_sync(descriptor: int) -> None:
                nonlocal sync_directory
                if stat.S_ISDIR(os.fstat(descriptor).st_mode) and not sync_directory:
                    sync_directory = True
                    self.assertEqual(poll(_ELIGIBLE), _CHILD)
                    raise OSError(errno.EIO, "synthetic receipt sync failure")
                real_fsync(descriptor)

            with patch.object(os, "fsync", side_effect=fail_first_directory_sync) as sync:
                path = publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
                self.assertEqual(sync.call_count, 3)
            self.assertEqual(path.parent, self.root)
            self.assertTrue(path.is_file())
            self.assertIsNone(poll(_ELIGIBLE))
            with self.assertRaisesRegex(PrivateArtifactError, "refusing to overwrite"):
                publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)

    def test_published_receipt_gets_one_retry_after_a_read_io_error(self) -> None:
        for failed_reads in (1, 2):
            with self.subTest(failed_reads=failed_reads), self.open_receipts() as poll:
                assert poll is not None
                self.assertIsNone(poll(_ELIGIBLE))
                receipt = publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
                real_open = os.open
                attempts = 0

                def fail_receipt_open(name, flags, *args, **kwargs):
                    nonlocal attempts
                    if name == receipt.name and os.path.samestat(os.fstat(kwargs["dir_fd"]), self.root.stat()):
                        attempts += 1
                        if attempts <= failed_reads:
                            raise OSError(errno.EIO, "synthetic receipt read failure")
                    return real_open(name, flags, *args, **kwargs)

                with patch.object(os, "open", side_effect=fail_receipt_open):
                    self.assertIsNone(poll(_ELIGIBLE))
                    self.assertEqual(poll(_ELIGIBLE), _CHILD if failed_reads == 1 else None)
                    self.assertIsNone(poll(_ELIGIBLE))
                self.assertEqual(attempts, 2)

    def test_published_receipt_gets_one_retry_after_a_close_io_error(self) -> None:
        for failing in ("once", "persistently"):
            with self.subTest(failing=failing), self.open_receipts() as poll:
                assert poll is not None
                self.assertIsNone(poll(_ELIGIBLE))
                receipt = publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
                receipt_stat = receipt.stat()
                real_close = os.close
                attempts = 0

                def close_receipt(descriptor: int) -> None:
                    nonlocal attempts
                    is_receipt = os.path.samestat(os.fstat(descriptor), receipt_stat)
                    real_close(descriptor)
                    if is_receipt:
                        attempts += 1
                        if attempts == 1 or failing == "persistently":
                            raise OSError(errno.EIO, "synthetic receipt close failure")

                with patch.object(os, "close", side_effect=close_receipt):
                    self.assertIsNone(poll(_ELIGIBLE))
                    self.assertEqual(poll(_ELIGIBLE), _CHILD if failing == "once" else None)
                    self.assertIsNone(poll(_ELIGIBLE))
                    self.assertEqual(attempts, 2)

    def test_refused_receipt_slot_stays_refused_after_replacement(self) -> None:
        with self.open_receipts() as poll:
            assert poll is not None
            self.assertIsNone(poll(_ELIGIBLE))
            stale = publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD).read_bytes()

        for invalid in ("malformed", "stale", "symlink"):
            with self.subTest(invalid=invalid), self.open_receipts() as poll, PrivateDirectory.open(self.root) as directory:
                assert poll is not None
                self.assertIsNone(poll(_ELIGIBLE))
                receipt = publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
                expected = receipt.read_bytes()
                receipt.unlink()
                if invalid == "symlink":
                    receipt.symlink_to(directory.write("receipt-target", expected))
                else:
                    directory.write(receipt.name, stale if invalid == "stale" else b"invalid\n")
                self.assertIsNone(poll(_ELIGIBLE))
                receipt.unlink()
                directory.write(receipt.name, expected)
                self.assertIsNone(poll(_ELIGIBLE))

    def test_receipt_reports_retained_path_when_directory_sync_still_fails(self) -> None:
        real_fsync = os.fsync

        def fail_directory_sync(descriptor: int) -> None:
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError(errno.EIO, "synthetic persistent receipt sync failure")
            real_fsync(descriptor)

        with self.open_receipts() as poll:
            assert poll is not None
            self.assertIsNone(poll(_ELIGIBLE))
            with patch.object(os, "fsync", side_effect=fail_directory_sync) as sync:
                with self.assertRaisesRegex(PrivateArtifactError, "was published and is retained") as raised:
                    publish_withdrawal(self.root, pool_id="pool", approval_sha256=_APPROVAL, child_id=_CHILD)
                self.assertEqual(sync.call_count, 3)
            self.assertTrue(raised.exception.retained_artifact.is_file())
            self.assertEqual(poll(_ELIGIBLE), _CHILD)
            self.assertIsNone(poll(_ELIGIBLE))
