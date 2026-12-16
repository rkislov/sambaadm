"""Opt-in ACL tests against a disposable authenticated shadow_copy2 share."""
import os
import subprocess
import unittest
from unittest.mock import Mock, patch

import sambaadm_previous_versions as plugin
import test_previous_versions_gio as giotests


@unittest.skipUnless(os.environ.get("CAJA_WINDOWS_ACL_TEST"), "Requires disposable Windows ACL fixture")
class WindowsACLRestoreTests(unittest.TestCase):
    pump = giotests.AsyncDiscoveryTests.pump
    snapshot = "@GMT-2026.11.27-11.50.20"

    def setUp(self):
        plugin.Gtk.init([])
        self.root = "/srv/caja-windows-acl"
        self.messages = []
        self.cancel = plugin.Gio.Cancellable()
        self.provider = plugin.PreviousVersions()
        self.button = Mock()
        self.message_patch = patch.object(plugin.PreviousVersions, "_message",
                                          side_effect=lambda parent, message, error=False:
                                          self.messages.append((message, error)))
        self.message_patch.start()
        def authenticated(_parent):
            operation = plugin.Gio.MountOperation.new()
            def asked(op, *_args):
                op.set_anonymous(False)
                op.set_username("aclclient")
                op.set_domain("WORKGROUP")
                op.set_password(os.environ["CAJA_ACL_TEST_PASSWORD"])
                op.reply(plugin.Gio.MountOperationResult.HANDLED)
            operation.connect("ask-password", asked)
            return operation
        self.mount_patch = patch.object(plugin.Gtk.MountOperation, "new", side_effect=authenticated)
        self.mount_patch.start()

    def tearDown(self):
        self.cancel.cancel()
        self.mount_patch.stop()
        self.message_patch.stop()

    def target(self, relative):
        return plugin.SMBPath.parse("smb://localhost/acl-test/" + relative)

    def copy(self, relative):
        target = self.target(relative)
        self.provider._copy(None, target, self.snapshot, self.button, self.cancel, target.uri())
        self.pump(lambda: bool(self.messages))
        self.button.set_sensitive.assert_called_with(True)

    def client_command(self, user, command):
        return subprocess.run(["smbclient", "//localhost/acl-test", "--no-pass",
                               "--authentication-file=" + os.environ["CAJA_ACL_AUTH_" + user.upper()],
                               "-c", command], text=True, capture_output=True, check=False)

    def test_allowed_restore_inherits_destination_acl_and_preserves_snapshot_acl(self):
        source = self.root + "/.snapshots/acl-2026.11.27_11.50.20/allowed.txt"
        before = os.getxattr(source, "user.NTACL")
        self.copy("allowed.txt")
        self.assertFalse(self.messages[0][1], self.messages)
        self.assertEqual(os.getxattr(source, "user.NTACL"), before)
        restored = "allowed (2026-11-27_11-50-20Z).txt"
        with open(self.root + "/" + restored, "rb") as stream:
            self.assertEqual(stream.read(), b"historical ACL content\n")
        # A second user can read the copy through the live parent's inheritance,
        # even though this user has no access to the snapshot's original file.
        read = self.client_command("aclpeer", f'get "{restored}" /dev/null')
        self.assertEqual(read.returncode, 0, read.stdout + read.stderr)
        old = self.client_command("aclpeer", f'get "{self.snapshot}/allowed.txt" /dev/null')
        self.assertNotEqual(old.returncode, 0)
        self.assertTrue(any(status in old.stdout + old.stderr for status in
                            ("NT_STATUS_ACCESS_DENIED", "NT_STATUS_OBJECT_NAME_NOT_FOUND")))

    def test_missing_ntacl_follows_server_acl_profile(self):
        source = self.root + "/.snapshots/acl-2026.11.27_11.50.20/missing-acl.txt"
        self.assertNotIn("user.NTACL", os.listxattr(source))
        with open("/tmp/caja-acl-missing-descriptor.txt", encoding="utf-8") as stream:
            descriptor = stream.read()
        self.copy("missing-acl.txt")
        if os.environ.get("CAJA_ACL_IGNORE_SYSTEM", "no") == "yes":
            self.assertIn("ACL:S-1-5-18:", descriptor)
            self.assertNotIn("ACL:S-1-1-0:", descriptor)
            self.assertTrue(self.messages[0][1], self.messages)
            self.assertIn("permission denied", self.messages[0][0].lower())
        else:
            # With POSIX mapping enabled, this Samba version falls back to
            # filesystem mode/ACL permissions when NTACL is absent.
            self.assertFalse(self.messages[0][1], self.messages)

    def test_explicit_snapshot_acl_denial_is_respected(self):
        self.copy("denied.txt")
        self.assertTrue(self.messages[0][1], self.messages)
        self.assertIn("permission denied", self.messages[0][0].lower())

    def test_destination_without_write_access_is_rejected(self):
        self.copy("readonly/report.txt")
        self.assertTrue(self.messages[0][1], self.messages)
        self.assertIn("permission denied", self.messages[0][0].lower())
        self.assertFalse(os.path.exists(self.root + "/readonly/report (2026-11-27_11-50-20Z).txt"))

    def test_enumeration_uses_acl_of_snapshot_object(self):
        result = self.client_command("aclclient", 'allinfo "allowed.txt"')
        discovery = plugin.interpret_discovery(result.stdout, result.stderr, result.returncode)
        self.assertEqual(discovery.versions, (self.snapshot,))
