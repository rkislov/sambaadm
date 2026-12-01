"""Container-only python-caja probe; install into a disposable user's extensions.

Set CAJA_PROBE_PLUGIN_DIR to the directory containing the plugin and
CAJA_PROBE_RESULT to an output JSON path. Put a fixture smbclient in PATH.
Run Caja under Xvfb and a private D-Bus session. This process exits after
recording whether the real extension dialog received the fixture snapshot.
"""
import json
import os
import sys

import gi

gi.require_version("Caja", "2.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Caja, GLib, GObject, Gtk


class EmbeddedPreviousVersionsProbe(GObject.GObject, Caja.MenuProvider):
    def __init__(self):
        super().__init__()
        if "CAJA_PROBE_RESULT" in os.environ:
            GLib.timeout_add(100, self.start)

    def get_file_items(self, window, files):
        return []

    def get_background_items(self, window, folder):
        return []

    def start(self):
        sys.path.insert(0, os.environ["CAJA_PROBE_PLUGIN_DIR"])
        import sambaadm_previous_versions as plugin
        self.provider = plugin.PreviousVersions()
        self.provider._show_versions(None, None, plugin.SMBPath.parse("smb://fs.test/Public"), True)
        self.attempts = 0
        GLib.timeout_add(100, self.inspect)
        return False

    def inspect(self):
        self.attempts += 1
        labels, snapshots = [], []
        for window in Gtk.Window.list_toplevels():
            if not isinstance(window, Gtk.Dialog):
                continue
            for widget in window.get_content_area().get_children():
                if isinstance(widget, Gtk.Label):
                    labels.append(widget.get_text())
                elif isinstance(widget, Gtk.ComboBoxText):
                    snapshots.append(widget.get_active_id())
        if snapshots or self.attempts >= 50:
            with open(os.environ["CAJA_PROBE_RESULT"], "w", encoding="utf-8") as stream:
                json.dump({"snapshots": snapshots, "labels": labels}, stream, ensure_ascii=False)
            os._exit(0 if snapshots else 1)
        return True
