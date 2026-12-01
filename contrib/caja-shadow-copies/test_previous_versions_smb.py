"""Opt-in restoration test against a disposable Samba shadow_copy2 share."""
import os
import unittest
from unittest.mock import Mock, patch

import sambaadm_previous_versions as plugin
import test_previous_versions_gio as giotests


@unittest.skipUnless(os.environ.get("CAJA_RESTORE_TEST_URI"), "Requires disposable SMB fixture")
class SMBRestoreTests(unittest.TestCase):
    pump = giotests.AsyncDiscoveryTests.pump

    @classmethod
    def setUpClass(cls):
        plugin.Gtk.init([])
        cls.target = plugin.SMBPath.parse(os.environ["CAJA_RESTORE_TEST_URI"])
        cls.snapshot = "@GMT-2026.11.27-11.50.20"
        source = plugin.Gio.File.new_for_uri(cls.target.uri(cls.snapshot))
        try:
            source.query_info("standard::type", plugin.Gio.FileQueryInfoFlags.NONE, None)
        except plugin.GLib.Error as error:
            if not error.matches(plugin.Gio.io_error_quark(), plugin.Gio.IOErrorEnum.NOT_MOUNTED):
                raise
        else:
            raise AssertionError("SMB source must initially be unmounted to reproduce GPO case")

    def setUp(self):
        self.messages = []
        self.cancel = plugin.Gio.Cancellable()
        self.provider = plugin.PreviousVersions()
        self.live = os.environ["CAJA_RESTORE_TEST_LIVE"]
        self.restored = os.path.join(os.path.dirname(self.live), "report (2026-11-27_11-50-20Z).txt")
        if os.path.exists(self.restored):
            os.unlink(self.restored)
        self.message_patch = patch.object(plugin.PreviousVersions, "_message",
                                          side_effect=lambda parent, message, error=False:
                                          self.messages.append((message, error)))
        self.message_patch.start()
        def anonymous(_parent):
            operation = plugin.Gio.MountOperation.new()
            operation.set_anonymous(True)
            def asked(op, *_args):
                op.set_anonymous(True)
                op.reply(plugin.Gio.MountOperationResult.HANDLED)
            operation.connect("ask-password", asked)
            return operation
        self.mount_patch = patch.object(plugin.Gtk.MountOperation, "new", side_effect=anonymous)
        self.mount_patch.start()

    def tearDown(self):
        self.cancel.cancel()
        self.mount_patch.stop()
        self.message_patch.stop()

    def verify_copy(self, live_uri):
        button = Mock()
        self.provider._copy(None, self.target, self.snapshot, button, self.cancel, live_uri)
        self.pump(lambda: bool(self.messages))
        self.assertFalse(self.messages[0][1], self.messages)
        with open(self.restored, "rb") as stream:
            self.assertEqual(stream.read(), b"historical SMB content\n")
        with open(self.live, "rb") as stream:
            self.assertEqual(stream.read(), b"current SMB content\n")
        self.messages.clear()
        self.provider._copy(None, self.target, self.snapshot, button, self.cancel, live_uri)
        self.pump(lambda: bool(self.messages))
        self.assertTrue(self.messages[0][1], "Existing restored copy must not be overwritten")

    def test_01_copy_from_unmounted_snapshot_to_gpo_local_path(self):
        self.verify_copy(plugin.Gio.File.new_for_path(self.live).get_uri())

    def test_copy_from_snapshot_to_smb_destination(self):
        self.verify_copy(self.target.uri())

    def test_open_remote_file_uses_its_mime_application(self):
        app = Mock()
        with patch.object(plugin.Gio.AppInfo, "get_default_for_type", return_value=app) as lookup, \
                patch.object(plugin.Gio.AppInfo, "launch_default_for_uri") as scheme:
            self.provider._open(None, self.target, self.snapshot, False, self.cancel)
            self.pump(lambda: app.launch.called or bool(self.messages))
            self.assertEqual(self.messages, [])
            app.launch.assert_called_once()
            self.assertEqual(lookup.call_args[0][0], "text/plain")
            scheme.assert_not_called()
