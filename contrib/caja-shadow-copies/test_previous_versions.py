import unittest
import os
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

from sambaadm_previous_versions import (SMBPath, discover_versions, interpret_discovery,
                                       list_versions, parse_versions, resolve_target,
                                       configure_logging, LOG)


class PreviousVersionsTests(unittest.TestCase):
    def test_names_in_smbclient_output_include_failed_path_lookups(self):
        result = parse_versions(
            "create_time: current\n"
            "@GMT-2026.11.16-07.30.00\ncreate_time: old\n"
            "@GMT-2026.11.16-06.30.00\n"
            "@GMT-2026.11.16-05.30.00\ncreate_time: older\n"
            "@GMT-2026.13.16-03.00.00\ncreate_time: invalid\n"
        )
        self.assertEqual(result, ["@GMT-2026.11.16-07.30.00", "@GMT-2026.11.16-05.30.00"])

    def test_common_protocol_discovers_versions_without_backend_configuration(self):
        # Windows VSS and Samba shadow_copy2 return the same @GMT namespace.
        for backend in ("Windows VSS", "Samba ZFS", "Samba LVM"):
            with self.subTest(backend=backend):
                result = interpret_discovery(
                    "create_time: current\n@GMT-2026.11.16-07.30.00\ncreate_time: old\n", "")
                self.assertEqual(result.versions, ("@GMT-2026.11.16-07.30.00",))

    def test_unsupported_snapshots_are_detected_in_either_stream(self):
        for status in ("NOT_SUPPORTED", "NOT_IMPLEMENTED", "INVALID_DEVICE_REQUEST", "INVALID_LEVEL"):
            for stream in ("stdout", "stderr"):
                with self.subTest(status=status, stream=stream):
                    output = dict(stdout="create_time: current\n", stderr="")
                    output[stream] += f"NT_STATUS_{status} getting shadow copy data for \\file\n"
                    with self.assertRaisesRegex(RuntimeError, "не предоставляет"):
                        interpret_discovery(**output)

    def test_denied_enumeration_is_not_an_empty_list(self):
        with self.assertRaisesRegex(RuntimeError, "Нет прав"):
            interpret_discovery("create_time: current\n",
                                "NT_STATUS_ACCESS_DENIED getting shadow copy data for file")

    def test_empty_output_does_not_claim_snapshot_support(self):
        with self.assertRaisesRegex(RuntimeError, "Снимки могут отсутствовать"):
            interpret_discovery("create_time: current\n", "")

    def test_optional_metadata_and_missing_historical_paths_do_not_hide_versions(self):
        result = interpret_discovery(
            "NT_STATUS_NOT_SUPPORTED getting alt name for file\n"
            "create_time: current\n@GMT-2026.11.16-07.30.00\ncreate_time: old\n"
            "@GMT-2026.11.16-06.30.00\n",
            "NT_STATUS_NOT_SUPPORTED getting streams for file\n"
            "pathinfo(@GMT-2026.11.16-06.30.00\\file) failed: NT_STATUS_OBJECT_NAME_NOT_FOUND")
        self.assertEqual(result.versions, ("@GMT-2026.11.16-07.30.00",))

    def test_selection_encodes_smb_path_and_uses_kerberos(self):
        target = SMBPath.parse("smb://fs.test/Public/Files/report%20draft.txt")
        command = target.list_command("/usr/bin/smbclient")
        self.assertIn("--use-kerberos=required", command)
        self.assertEqual(command[-1], 'allinfo "Files\\report draft.txt"')
        self.assertEqual(target.uri("@GMT-2026.11.16-07.30.00"),
                         "smb://fs.test/Public/@GMT-2026.11.16-07.30.00/Files/report%20draft.txt")

    def test_share_root_is_queried_as_an_absolute_smb_path(self):
        target = SMBPath.parse("smb://fs.test/Public/")
        self.assertEqual(target.list_command("smbclient")[-1], 'allinfo "/"')

    def test_selection_rejects_smbclient_command_separators(self):
        for path in ("file%3B%21touch", "x%22%3Bls", "directory%2Fx", "%2e%2e", "foo%0Abar"):
            with self.subTest(path=path):
                self.assertIsNone(SMBPath.parse("smb://fs.test/Public/" + path))

    def test_already_in_snapshot_has_no_previous_versions_menu(self):
        self.assertIsNone(SMBPath.parse("smb://fs.test/Public/@GMT-2026.11.16-07.30.00/Files"))

    def test_authentication_failure_is_not_an_empty_snapshot_list(self):
        target = SMBPath.parse("smb://fs.test/Public/report.txt")
        with patch("shutil.which", return_value="/usr/bin/smbclient"), patch("subprocess.Popen") as popen:
            process = popen.return_value.__enter__.return_value
            process.returncode = 1
            process.communicate.return_value = ("", "NT_STATUS_LOGON_FAILURE")
            with self.assertRaisesRegex(RuntimeError, "Kerberos"):
                list_versions(target)

    def test_gpo_mount_root_and_nested_cyrillic_directory(self):
        mounts = "42 1 0:50 / /run/media/gpo_test/drives/M rw - cifs //file.test/fserver_user rw\n"
        root = resolve_target("file:///run/media/gpo_test/drives/M", mounts)
        child = resolve_target("file:///run/media/gpo_test/drives/M/FCI/Отдел%20кадров", mounts)
        self.assertEqual(root, SMBPath("file.test", "fserver_user", ()))
        self.assertEqual(child.parts, ("FCI", "Отдел кадров"))
        self.assertIsNone(resolve_target("file:///run/media/gpo_test/drives/MM", mounts))

    def test_bind_mount_subdirectory_and_escaped_mountpoint(self):
        mounts = r"42 1 0:50 /FCI/Team\040Files /media/Team\040Files rw - smb3 //file.test/Public rw"
        target = resolve_target("file:///media/Team%20Files/report.txt", mounts)
        self.assertEqual(target, SMBPath("file.test", "Public", ("FCI", "Team Files", "report.txt")))

    def test_prefixpath_mount(self):
        mounts = "42 1 0:50 / /media/M rw - cifs //file.test/Public rw,prefixpath=FCI/Team\n"
        self.assertEqual(resolve_target("file:///media/M/file.txt", mounts).parts,
                         ("FCI", "Team", "file.txt"))

    def test_subdirectory_source(self):
        mounts = "42 1 0:50 / /media/M rw - cifs //file.test/Public/FCI rw\n"
        self.assertEqual(resolve_target("file:///media/M/file.txt", mounts).parts, ("FCI", "file.txt"))

    def test_deepest_mount_hides_outer_cifs_mount(self):
        mounts = ("42 1 0:50 / /media/M rw - cifs //file.test/Public rw\n"
                  "43 42 0:51 / /media/M/private rw - ext4 /dev/sdb rw\n")
        self.assertIsNone(resolve_target("file:///media/M/private/file.txt", mounts))

    def test_mounted_paths_keep_smb_command_validation(self):
        mounts = "42 1 0:50 / /media/M rw - cifs //file.test/Public rw\n"
        for name in ("file%3Bquit", "file%22", "@GMT-2026.11.16-07.30.00"):
            self.assertIsNone(resolve_target("file:///media/M/" + name, mounts))
        self.assertIsNone(resolve_target("file://remote/media/M/file", mounts))
        self.assertIsNone(resolve_target("file:///media/M/%00", mounts))

    def test_mountinfo_is_read_for_each_lookup_and_missing_proc_is_safe(self):
        from unittest.mock import mock_open
        mounts = "42 1 0:50 / /media/M rw - cifs //file.test/Public rw\n"
        with patch("builtins.open", mock_open(read_data=mounts)):
            self.assertEqual(resolve_target("file:///media/M").share, "Public")
        with patch("builtins.open", side_effect=FileNotFoundError):
            self.assertIsNone(resolve_target("file:///media/M"))

    def test_request_output_and_status_are_logged(self):
        target = SMBPath.parse("smb://file.test/Public")
        with patch("shutil.which", return_value="smbclient"), patch("subprocess.Popen") as popen:
            process = popen.return_value.__enter__.return_value
            process.returncode = 1
            process.communicate.return_value = ("server detail", "NT_STATUS_LOGON_FAILURE")
            with self.assertLogs("caja-smb-previous-versions", level="INFO") as logs:
                with self.assertRaises(RuntimeError):
                    discover_versions(target)
            self.assertIn("NT_STATUS_LOGON_FAILURE", "\n".join(logs.output))
            self.assertIn("server detail", "\n".join(logs.output))

    def run_stalled_request(self, cancelled, timeout):
        target = SMBPath.parse("smb://file.test/Public")
        children = []
        real_popen = subprocess.Popen
        def spawn(*args, **kwargs):
            child = real_popen([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
            children.append(child)
            return child
        with patch("shutil.which", return_value="smbclient"), \
                patch("subprocess.Popen", side_effect=spawn), \
                patch("sambaadm_previous_versions.REQUEST_TIMEOUT", timeout):
            with self.assertRaises(RuntimeError):
                discover_versions(target, cancelled)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())

    def test_stalled_process_is_killed_on_timeout(self):
        self.run_stalled_request(threading.Event(), 0.05)

    def test_running_process_is_killed_on_dialog_cancellation(self):
        cancelled = threading.Event()
        timer = threading.Timer(0.1, cancelled.set)
        timer.start()
        try:
            self.run_stalled_request(cancelled, 30)
        finally:
            timer.cancel()

    def test_cancelled_queued_request_does_not_start_process(self):
        cancelled = threading.Event()
        cancelled.set()
        with patch("shutil.which", return_value="smbclient"), patch("subprocess.Popen") as popen:
            with self.assertRaisesRegex(RuntimeError, "отменён"):
                discover_versions(SMBPath.parse("smb://file.test/Public"), cancelled)
            popen.assert_not_called()

    def test_log_is_private_rotated_and_uses_xdg_cache(self):
        old_handlers, old_level = LOG.handlers[:], LOG.level
        LOG.handlers = []
        with tempfile.TemporaryDirectory() as cache, patch.dict(os.environ, {"XDG_CACHE_HOME": cache}):
            try:
                configure_logging()
                handler = LOG.handlers[-1]
                path = os.path.join(cache, "caja-smb-previous-versions", "previous-versions.log")
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
                handler.maxBytes = 100
                LOG.error("sample SMB error " * 10)
                LOG.error("another SMB error " * 10)
                self.assertTrue(os.path.exists(path + ".1"))
                with open(path, encoding="utf-8") as stream:
                    self.assertIn("another SMB error", stream.read())
                configure_logging()
                self.assertEqual(len(LOG.handlers), 1)
            finally:
                for handler in LOG.handlers:
                    if handler not in old_handlers:
                        handler.close()
                LOG.handlers = old_handlers
                LOG.setLevel(old_level)

    def test_unwritable_log_directory_does_not_break_extension(self):
        with patch("os.makedirs", side_effect=PermissionError):
            configure_logging()


if __name__ == "__main__":
    unittest.main()
