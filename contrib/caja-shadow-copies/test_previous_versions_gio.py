"""Exercise real Gio subprocesses and GLib callbacks, without Python workers."""
import os
import tempfile
import unittest
from unittest.mock import patch, Mock

import sambaadm_previous_versions as plugin


@unittest.skipUnless(hasattr(plugin, "AsyncDiscovery"), "Requires Gio and Caja introspection")
class AsyncDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.client = os.path.join(self.directory.name, "smbclient")
        self.target = plugin.SMBPath.parse("smb://fs.test/Public/Отдел/report.txt")
        self.results = []
        self.requests = []

    def tearDown(self):
        for request in self.requests:
            request.cancel()
        self.directory.cleanup()

    def script(self, body):
        with open(self.client, "w") as stream:
            stream.write("#!/bin/sh\n" + body + "\n")
        os.chmod(self.client, 0o700)

    def request(self):
        request = plugin.AsyncDiscovery(self.target, lambda value, error: self.results.append((value, error)))
        self.requests.append(request)
        return request

    def pump(self, predicate):
        loop = plugin.GLib.MainLoop()
        def check():
            if predicate():
                loop.quit()
                return False
            return True
        check_id = plugin.GLib.timeout_add(10, check)
        expired = []
        def watchdog():
            expired.append(True)
            loop.quit()
            return False
        deadline = plugin.GLib.timeout_add(3000, watchdog)
        loop.run()
        if expired:
            plugin.GLib.source_remove(check_id)
            self.fail("GLib subprocess callback did not complete")
        plugin.GLib.source_remove(deadline)

    def test_success_does_not_need_python_thread_execution(self):
        self.script("printf 'create_time: current\\n@GMT-2026.11.27-11.50.20\\ncreate_time: old\\n'")
        with patch("shutil.which", return_value=self.client), \
                patch("threading.Thread.start", side_effect=AssertionError("Python workers unavailable")):
            self.request()
            self.pump(lambda: bool(self.results))
        value, error = self.results[0]
        self.assertIsNone(error)
        self.assertEqual(value.versions, ("@GMT-2026.11.27-11.50.20",))

    def test_error_output_and_returncode_are_logged(self):
        self.script("echo NT_STATUS_LOGON_FAILURE >&2; exit 1")
        with patch("shutil.which", return_value=self.client), \
                self.assertLogs(plugin.LOG, level="INFO") as logs:
            self.request()
            self.pump(lambda: bool(self.results))
        self.assertIsInstance(self.results[0][1], RuntimeError)
        self.assertIn("NT_STATUS_LOGON_FAILURE", "\n".join(logs.output))
        self.assertIn("rc=1", "\n".join(logs.output))

    def test_missing_client_reaches_dialog_callback(self):
        with patch("shutil.which", return_value=None):
            self.request()
            self.pump(lambda: bool(self.results))
        self.assertIn("Установите smbclient", str(self.results[0][1]))

    def test_spawn_failure_reaches_dialog_callback(self):
        with patch("shutil.which", return_value="/nonexistent/smbclient"):
            self.request()
            self.pump(lambda: bool(self.results))
        self.assertIsNotNone(self.results[0][1])

    def test_timeout_kills_process_and_returns_error(self):
        self.script("exec /usr/bin/python3 -c 'import time; time.sleep(60)'")
        with patch("shutil.which", return_value=self.client), \
                patch.object(plugin, "REQUEST_TIMEOUT", 0.05):
            request = self.request()
            self.pump(lambda: bool(self.results))
        self.assertTrue(request.process.get_if_signaled())
        self.assertIn("не ответил", str(self.results[0][1]))
        self.assertIsNone(request.timer)

    def test_close_running_request_suppresses_callback_and_reaps_process(self):
        self.script("exec /usr/bin/python3 -c 'import time; time.sleep(60)'")
        with patch("shutil.which", return_value=self.client):
            request = self.request()
            self.pump(lambda: request.process is not None)
            request.cancel()
            self.pump(lambda: request.finished)
        self.assertTrue(request.process.get_if_signaled())
        self.assertEqual(self.results, [])
        self.assertIsNone(request.timer)

    def test_close_before_start_does_not_spawn_process(self):
        request = self.request()
        request.cancel()
        self.assertIsNone(request.start_source)
        self.assertIsNone(request.process)

    def test_multiple_dialogs_complete_without_worker_queue(self):
        self.script("printf 'create_time: current\\n@GMT-2026.11.27-11.50.20\\ncreate_time: old\\n'")
        with patch("shutil.which", return_value=self.client):
            for _ in range(5):
                self.request()
            self.pump(lambda: len(self.results) == 5)
        self.assertTrue(all(error is None for _, error in self.results))

    @unittest.skipUnless(os.environ.get("DISPLAY"), "Requires Xvfb or a desktop")
    def test_real_dialog_displays_discovered_snapshot(self):
        plugin.Gtk.init([])
        self.script("printf 'create_time: current\\n@GMT-2026.11.27-11.50.20\\ncreate_time: old\\n'")
        provider = plugin.PreviousVersions()
        with patch("shutil.which", return_value=self.client), \
                patch("threading.Thread.start", side_effect=AssertionError("Python workers unavailable")):
            provider._show_versions(None, None, self.target, True)
            dialog = next(window for window in plugin.Gtk.Window.list_toplevels()
                          if isinstance(window, plugin.Gtk.Dialog))
            try:
                def choices():
                    return [widget for widget in dialog.get_content_area().get_children()
                            if isinstance(widget, plugin.Gtk.ComboBoxText)]
                self.pump(lambda: bool(choices()))
                self.assertEqual(choices()[0].get_active_id(), "@GMT-2026.11.27-11.50.20")
                labels = [widget.get_text() for widget in dialog.get_content_area().get_children()
                          if isinstance(widget, plugin.Gtk.Label)]
                self.assertTrue(any("Доступных снимков: 1" in label for label in labels))
            finally:
                dialog.destroy()

    @unittest.skipUnless(os.environ.get("DISPLAY"), "Requires Xvfb or a desktop")
    def test_real_dialog_displays_process_failure(self):
        plugin.Gtk.init([])
        self.script("echo NT_STATUS_LOGON_FAILURE >&2; exit 1")
        with patch("shutil.which", return_value=self.client):
            plugin.PreviousVersions()._show_versions(None, None, self.target, True)
            dialog = next(window for window in plugin.Gtk.Window.list_toplevels()
                          if isinstance(window, plugin.Gtk.Dialog))
            try:
                label = next(widget for widget in dialog.get_content_area().get_children()
                             if isinstance(widget, plugin.Gtk.Label))
                self.pump(lambda: "Kerberos" in label.get_text())
            finally:
                dialog.destroy()


@unittest.skipUnless(hasattr(plugin, "with_mounted_file") and os.environ.get("DISPLAY"),
                     "Requires Gio, Gtk and a display")
class RestoreTests(unittest.TestCase):
    pump = AsyncDiscoveryTests.pump

    def setUp(self):
        plugin.Gtk.init([])
        self.directory = tempfile.TemporaryDirectory()
        self.snapshot = "@GMT-2026.11.27-11.50.20"
        self.target = plugin.SMBPath.parse("smb://fs.test/Public/report.txt")
        self.old_path = os.path.join(self.directory.name, "snapshot.txt")
        self.live_path = os.path.join(self.directory.name, "report.txt")
        self.copy_path = os.path.join(self.directory.name, "report (2026-11-27_11-50-20Z).txt")
        for path, data in ((self.old_path, b"historical content"), (self.live_path, b"current content")):
            with open(path, "wb") as stream:
                stream.write(data)
        self.source = plugin.Gio.File.new_for_path(self.old_path)
        self.live = plugin.Gio.File.new_for_path(self.live_path)
        self.provider = plugin.PreviousVersions()
        self.messages = []
        self.message_patch = patch.object(plugin.PreviousVersions, "_message",
                                          side_effect=lambda parent, message, error=False:
                                          self.messages.append((message, error)))
        self.message_patch.start()
        self.file_patch = patch.object(plugin.Gio.File, "new_for_uri", side_effect=self.lookup)
        self.file_patch.start()
        self.cancel = plugin.Gio.Cancellable()

    def lookup(self, uri):
        if uri == self.target.uri(self.snapshot):
            return self.source
        self.assertIn(uri, (self.live.get_uri(), self.target.uri()))
        return self.live

    def tearDown(self):
        self.cancel.cancel()
        self.file_patch.stop()
        self.message_patch.stop()
        self.directory.cleanup()

    def test_copy_historical_bytes_next_to_gpo_local_path(self):
        button = Mock()
        self.provider._copy(None, self.target, self.snapshot, button, self.cancel, self.live.get_uri())
        self.pump(lambda: bool(self.messages))
        self.assertFalse(self.messages[0][1])
        with open(self.copy_path, "rb") as stream:
            self.assertEqual(stream.read(), b"historical content")
        with open(self.live_path, "rb") as stream:
            self.assertEqual(stream.read(), b"current content")
        button.set_sensitive.assert_called_with(True)

    def test_copy_never_overwrites_existing_destination(self):
        with open(self.copy_path, "wb") as stream:
            stream.write(b"existing restored copy")
        self.provider._copy(None, self.target, self.snapshot, Mock(), self.cancel, self.live.get_uri())
        self.pump(lambda: bool(self.messages))
        self.assertTrue(self.messages[0][1])
        with open(self.copy_path, "rb") as stream:
            self.assertEqual(stream.read(), b"existing restored copy")

    def test_open_file_uses_mime_application_instead_of_smb_scheme_handler(self):
        app = Mock()
        with patch.object(plugin.Gio.AppInfo, "get_default_for_type", return_value=app) as lookup, \
                patch.object(plugin.Gio.AppInfo, "launch_default_for_uri") as scheme:
            self.provider._open(None, self.target, self.snapshot, False, self.cancel)
            self.pump(lambda: app.launch.called)
            app.launch.assert_called_once_with([self.source], None)
            self.assertEqual(lookup.call_args[0][0], "text/plain")
            scheme.assert_not_called()

    def test_missing_mime_application_reports_error(self):
        with patch.object(plugin.Gio.AppInfo, "get_default_for_type", return_value=None), \
                patch.object(plugin.Gio.AppInfo, "launch_default_for_uri") as scheme:
            self.provider._open(None, self.target, self.snapshot, False, self.cancel)
            self.pump(lambda: bool(self.messages))
            self.assertTrue(self.messages[0][1])
            scheme.assert_not_called()

    def test_mount_handles_already_mounted_and_errors(self):
        for code in (plugin.Gio.IOErrorEnum.ALREADY_MOUNTED, plugin.Gio.IOErrorEnum.PERMISSION_DENIED):
            with self.subTest(code=code):
                file = Mock()
                file.is_native.return_value = False
                file.get_uri.return_value = self.target.uri(self.snapshot)
                file.mount_enclosing_volume_finish.side_effect = plugin.GLib.Error.new_literal(
                    plugin.Gio.io_error_quark(), "mount error", code)
                results = []
                plugin.with_mounted_file(file, None, self.cancel, results.append)
                args = file.mount_enclosing_volume.call_args[0]
                self.assertIsInstance(args[1], plugin.Gtk.MountOperation)
                self.assertEqual(results, [])
                args[3](file, None)
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0] is None, code == plugin.Gio.IOErrorEnum.ALREADY_MOUNTED)

    def test_cancelled_mount_does_not_start_copy_or_launch(self):
        self.cancel.cancel()
        callback = Mock()
        plugin.with_mounted_file(self.source, None, self.cancel, callback)
        callback.assert_not_called()


if __name__ == "__main__":
    unittest.main()
