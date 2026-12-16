"""Caja extension for SMB Previous Versions."""
import os
import logging
from logging.handlers import RotatingFileHandler
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote, unquote, urlsplit


TOKEN = re.compile(r"@GMT-\d{4}\.\d{2}\.\d{2}-\d{2}\.\d{2}\.\d{2}")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")
VERSION = "0.1.5"
REQUEST_TIMEOUT = 30
LOG = logging.getLogger("caja-smb-previous-versions")
LOG.addHandler(logging.NullHandler())


def configure_logging():
    """Logging must never prevent Caja from loading the extension."""
    if any(isinstance(handler, RotatingFileHandler) for handler in LOG.handlers):
        return
    try:
        directory = os.path.join(os.environ.get("XDG_CACHE_HOME") or
                                 os.path.expanduser("~/.cache"), "caja-smb-previous-versions")
        os.makedirs(directory, mode=0o700, exist_ok=True)
        path = os.path.join(directory, "previous-versions.log")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
        handler = RotatingFileHandler(path, maxBytes=1024 * 1024, backupCount=3,
                                      encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(threadName)s %(message)s"))
        LOG.addHandler(handler)
        LOG.setLevel(logging.DEBUG if os.environ.get("CAJA_PREVIOUS_VERSIONS_DEBUG") == "1"
                     else logging.INFO)
        LOG.info("Extension loaded; version=%s; pid=%s", VERSION, os.getpid())
    except OSError:
        pass


def mount_unescape(value):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)


def resolve_target(uri, mountinfo=None):
    """Resolve local CIFS/GPO mounts without stat calls on a network filesystem."""
    target = SMBPath.parse(uri)
    if target is not None:
        return target
    try:
        url = urlsplit(uri)
        if (url.scheme != "file" or url.netloc not in ("", "localhost")
                or url.query or url.fragment):
            return None
        path = unquote(url.path, errors="strict")
        if not path.startswith("/") or "\x00" in path:
            return None
        path = os.path.normpath(path)
        if mountinfo is None:
            with open("/proc/self/mountinfo", encoding="utf-8") as stream:
                mountinfo = stream.read()
        mounts = []
        for line in mountinfo.splitlines():
            before, separator, after = line.partition(" - ")
            fields, filesystem = before.split(), after.split()
            if not separator or len(fields) < 6 or len(filesystem) < 3:
                continue
            root, mountpoint = mount_unescape(fields[3]), mount_unescape(fields[4])
            if path == mountpoint or path.startswith(mountpoint.rstrip("/") + "/"):
                mounts.append((len(mountpoint), root, mountpoint, filesystem))
        if not mounts:
            return None
        # The deepest mount wins, including a non-SMB mount hiding a CIFS directory.
        _, root, mountpoint, filesystem = max(mounts, key=lambda entry: entry[0])
        if filesystem[0] not in ("cifs", "smb3"):
            return None
        source = mount_unescape(filesystem[1])
        if not source.startswith("//"):
            return None
        components = source[2:].split("/")
        if len(components) < 2:
            return None
        host, share, *prefix = components
        # mountinfo's root carries the subdirectory for CIFS prefixpath and bind mounts.
        if root != "/":
            prefix = root.strip("/").split("/")
        else:
            for option in filesystem[2].split(","):
                if option.startswith("prefixpath="):
                    prefix = mount_unescape(option.partition("=")[2]).strip("/").split("/")
        relative = os.path.relpath(path, mountpoint)
        parts = prefix + ([] if relative == "." else relative.split("/"))
        target = SMBPath.parse("smb://" + host + "/" +
                               "/".join(quote(part, safe="") for part in [share, *parts]))
        if target:
            LOG.debug("Resolved local path %r using mount %r to %s", path, mountpoint, target.uri())
        return target
    except (OSError, ValueError, UnicodeError):
        LOG.exception("Unable to resolve local SMB mount")
        return None


@dataclass(frozen=True)
class SMBPath:
    host: str
    share: str
    parts: tuple

    @classmethod
    def parse(cls, uri):
        if any(ord(c) < 32 or ord(c) == 127 for c in uri):
            return None
        try:
            url = urlsplit(uri)
            if (url.scheme != "smb" or not HOST.fullmatch(url.netloc)
                    or url.query or url.fragment):
                return None
            share, *parts = [unquote(p, errors="strict") for p in url.path[1:].rstrip("/").split("/")]
        except (UnicodeError, ValueError):
            return None
        for part in (share, *parts):
            # smbclient -c splits on semicolons even inside quoted arguments.
            if (not part or part in (".", "..") or TOKEN.fullmatch(part)
                    or any(c in part for c in '/\\;"')
                    or any(ord(c) < 32 or ord(c) == 127 for c in part)):
                return None
        if "%" in share:
            return None
        return cls(url.netloc, share, tuple(parts))

    def uri(self, snapshot=None, parts=None):
        path = (self.share,)
        if snapshot is not None:
            path += (snapshot,)
        path += self.parts if parts is None else parts
        return "smb://" + self.host + "/" + "/".join(quote(part, safe="@") for part in path)

    def list_command(self, executable):
        relative = "\\".join(self.parts) or "/"
        return [executable, f"//{self.host}/{self.share}", "--use-kerberos=required",
                "--no-pass", "--client-protection=sign", "--timeout=8", "-c",
                f'allinfo "{relative}"']


def snapshot_time(token):
    return datetime.strptime(token, "@GMT-%Y.%m.%d-%H.%M.%S").replace(tzinfo=timezone.utc)


def parse_versions(output):
    versions = set()
    token = None
    for line in output.splitlines():
        if TOKEN.fullmatch(line):
            token = line
        elif token and line.startswith("create_time:"):
            # Samba prints the token before checking whether the selected path
            # existed in that snapshot. Keep only successful path lookups.
            try:
                snapshot_time(token)
            except ValueError:
                pass
            else:
                versions.add(token)
            token = None
    return sorted(versions, reverse=True)


@dataclass(frozen=True)
class VersionDiscovery:
    versions: tuple
    # SMB exposes timestamps, not the server's snapshot implementation.
    protocol: str = "SMB Previous Versions (Windows VSS / Samba ZFS / LVM)"


def interpret_discovery(stdout, stderr, returncode=0):
    # allinfo may exit successfully even when the FSCTL failed. Inspect both
    # streams, but do not mistake optional stream/alternate-name failures or
    # missing historical files for a failed snapshot enumeration.
    output = stdout + "\n" + stderr
    failures = re.findall(r"(NT_STATUS_\w+) getting shadow copy data", output)
    if failures:
        status = failures[0]
        if status in {"NT_STATUS_NOT_SUPPORTED", "NT_STATUS_NOT_IMPLEMENTED",
                      "NT_STATUS_INVALID_DEVICE_REQUEST", "NT_STATUS_INVALID_LEVEL"}:
            raise RuntimeError(
                "Ресурс не предоставляет предыдущие версии по SMB. "
                "На Windows включите теневые копии общего тома; на Samba "
                "настройте публикацию снимков ZFS/LVM через shadow_copy2."
            )
        if status == "NT_STATUS_ACCESS_DENIED":
            raise RuntimeError("Нет прав на перечисление предыдущих версий этого ресурса.")
        raise RuntimeError(f"Не удалось запросить предыдущие версии по SMB ({status}).")
    if returncode:
        raise RuntimeError(
            "SMB не вернул список снимков. Проверьте билет Kerberos "
            "и подключение к серверу."
        )
    versions = parse_versions(stdout)
    if not any(line.startswith("create_time:") for line in stdout.splitlines()):
        raise RuntimeError("Не удалось прочитать объект через SMB. Проверьте доступ и билет Kerberos.")
    if not versions:
        # smbclient silently skips the FSCTL if opening the current object
        # fails. An empty allinfo result cannot prove snapshot support.
        raise RuntimeError(
            "Доступных предыдущих версий не найдено. Снимки могут отсутствовать, "
            "не содержать этот объект или быть недоступны. Проверьте права "
            "и публикацию теневых копий на сервере."
        )
    return VersionDiscovery(tuple(versions))


def discover_versions(target, cancelled=None):
    cancelled = cancelled or threading.Event()
    started = time.monotonic()
    client = shutil.which("smbclient")
    if not client:
        LOG.error("smbclient is not installed")
        raise RuntimeError("Установите smbclient для запроса предыдущих версий.")
    if cancelled.is_set():
        raise RuntimeError("Запрос отменён.")
    LOG.info("SMB request started: %s", target.uri())
    try:
        with subprocess.Popen(target.list_command(client), text=True, errors="replace",
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL,
                              env={**os.environ, "LC_ALL": "C"}) as process:
            try:
                while True:
                    if cancelled.is_set():
                        raise RuntimeError("Запрос отменён.")
                    if time.monotonic() - started >= REQUEST_TIMEOUT:
                        raise RuntimeError("Сервер не ответил за 30 секунд. Проверьте журнал плагина.")
                    try:
                        stdout, stderr = process.communicate(timeout=0.2)
                        break
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if process.poll() is None:
                    process.kill()
                    stdout, stderr = process.communicate()
                    LOG.warning("Stopped SMB request: stdout=%r stderr=%r", stdout, stderr)
            LOG.info("SMB request finished: %s; rc=%s; elapsed=%.2fs; stdout=%r; stderr=%r",
                     target.uri(), process.returncode, time.monotonic() - started, stdout, stderr)
            discovery = interpret_discovery(stdout, stderr, process.returncode)
            LOG.info("Found %s previous versions", len(discovery.versions))
            return discovery
    except Exception:
        LOG.exception("SMB request failed: %s; elapsed=%.2fs", target.uri(), time.monotonic() - started)
        raise


def list_versions(target):
    """Compatibility wrapper for callers that only need snapshot tokens."""
    return list(discover_versions(target).versions)


try:
    import gi
except ImportError:
    gi = None

if gi is not None:
    gi.require_version("Caja", "2.0")
    gi.require_version("Gtk", "3.0")
    from gi.repository import Caja, Gio, GLib, GObject, Gtk

    configure_logging()

    def with_mounted_file(file, parent, cancellation, callback):
        """A kernel CIFS mount does not establish a GVfs SMB connection."""
        if cancellation.is_cancelled():
            return
        if file.is_native():
            callback(None)
            return
        operation = Gtk.MountOperation.new(parent)
        LOG.info("Connecting GVfs volume: %s", file.get_uri())

        def mounted(source, result, *_args):
            error = None
            try:
                source.mount_enclosing_volume_finish(result)
            except GLib.Error as failure:
                if not failure.matches(Gio.io_error_quark(), Gio.IOErrorEnum.ALREADY_MOUNTED):
                    LOG.exception("Unable to connect GVfs volume: %s", source.get_uri())
                    error = failure
            if not cancellation.is_cancelled():
                if error is None:
                    LOG.info("GVfs volume ready: %s", source.get_uri())
                callback(error)

        file.mount_enclosing_volume(Gio.MountMountFlags.NONE, operation, cancellation, mounted)

    class AsyncDiscovery:
        """Run SMB via GLib's native event loop, without Python worker threads."""
        def __init__(self, target, callback):
            self.target = target
            self.callback = callback
            self.process = None
            self.timer = None
            self.cancelled = False
            self.finished = False
            self.timeout_error = None
            self.started = time.monotonic()
            self.start_source = GLib.idle_add(self._start)
            LOG.info("SMB request scheduled: %s", target.uri())

        def _start(self):
            self.start_source = None
            if self.cancelled:
                return False
            try:
                LOG.info("SMB request starting: %s", self.target.uri())
                client = shutil.which("smbclient")
                if not client:
                    raise RuntimeError("Установите smbclient для запроса предыдущих версий.")
                launcher = Gio.SubprocessLauncher.new(
                    Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE)
                launcher.setenv("LC_ALL", "C", True)
                self.process = launcher.spawnv(self.target.list_command(client))
                LOG.info("SMB process started: pid=%s; %s", self.process.get_identifier(), self.target.uri())
                self.process.communicate_async(None, None, self._communicated)
                self.timer = GLib.timeout_add(int(REQUEST_TIMEOUT * 1000), self._timeout)
            except Exception as error:
                LOG.exception("Unable to start SMB process: %s", self.target.uri())
                if self.process:
                    self.process.force_exit()
                self._finish(None, error)
            return False

        def _stop_timer(self):
            if self.timer is not None:
                GLib.source_remove(self.timer)
                self.timer = None

        def _timeout(self):
            self.timer = None
            self.timeout_error = RuntimeError("Сервер не ответил за 30 секунд. Проверьте журнал плагина.")
            LOG.warning("SMB process deadline reached: %s", self.target.uri())
            self.process.force_exit()
            return False

        def cancel(self):
            self.cancelled = True
            self._stop_timer()
            if self.start_source is not None:
                GLib.source_remove(self.start_source)
                self.start_source = None
            if self.process is not None and not self.finished:
                LOG.info("Cancelling SMB process: %s", self.target.uri())
                self.process.force_exit()

        def _communicated(self, process, result):
            discovery = error = None
            try:
                _, out, err = process.communicate_finish(result)
                stdout = out.get_data().decode("utf-8", errors="replace") if out else ""
                stderr = err.get_data().decode("utf-8", errors="replace") if err else ""
                returncode = process.get_exit_status() if process.get_if_exited() else -process.get_term_sig()
                LOG.info("SMB request finished: %s; rc=%s; elapsed=%.2fs; stdout=%r; stderr=%r",
                         self.target.uri(), returncode, time.monotonic() - self.started, stdout, stderr)
                if not self.cancelled:
                    if self.timeout_error:
                        raise self.timeout_error
                    discovery = interpret_discovery(stdout, stderr, returncode)
                    LOG.info("Found %s previous versions", len(discovery.versions))
            except Exception as failure:
                error = failure
                LOG.exception("SMB request failed: %s", self.target.uri())
            self._finish(discovery, error)

        def _finish(self, discovery, error):
            if self.finished:
                return
            self.finished = True
            self._stop_timer()
            if not self.cancelled:
                self.callback(discovery, error)

    class PreviousVersions(GObject.GObject, Caja.MenuProvider):
        def get_file_items(self, window, files):
            if len(files) == 1:
                return self._items(window, files[0], False)
            return []

        def get_background_items(self, window, folder):
            return self._items(window, folder, True)

        def _items(self, window, file, background):
            target = resolve_target(file.get_uri())
            if target is None:
                return []
            kind = "Folder" if background else "Selection"
            item = Caja.MenuItem(name=f"SambaADM::PreviousVersions{kind}",
                                 label="Предыдущие версии…",
                                 tip="Открыть снимок сетевого ресурса SMB")
            item.connect("activate", self._show_versions, window, target, file.is_directory(), file.get_uri())
            return [item]

        @staticmethod
        def _message(parent, message, error=False):
            dialog = Gtk.MessageDialog(transient_for=parent, modal=True,
                                       message_type=Gtk.MessageType.ERROR if error else Gtk.MessageType.INFO,
                                       buttons=Gtk.ButtonsType.CLOSE, text=message)
            dialog.connect("response", lambda widget, response: widget.destroy())
            dialog.show()

        def _show_versions(self, item, window, target, directory, live_uri=None):
            dialog = Gtk.Dialog(title="Предыдущие версии", transient_for=window, modal=False,
                                destroy_with_parent=True)
            dialog.set_default_size(450, 140)
            dialog.add_button("Закрыть", Gtk.ResponseType.CLOSE)
            dialog.connect("response", lambda widget, response: widget.destroy())
            cancellation = Gio.Cancellable()
            dialog.connect("destroy", lambda _widget: cancellation.cancel())
            area = dialog.get_content_area()
            area.set_border_width(14)
            area.set_spacing(10)
            status = Gtk.Label(label="Запрашиваю снимки по SMB…", xalign=0, wrap=True)
            area.pack_start(status, False, False, 0)
            dialog.show_all()

            def loaded(discovery, error):
                if cancellation.is_cancelled():
                    return
                if error is not None:
                    status.set_text(f"{error}\nЖурнал: ~/.cache/caja-smb-previous-versions/previous-versions.log")
                    return
                versions = discovery.versions
                if not versions:
                    status.set_text("Для этого объекта предыдущих версий не найдено.")
                    return
                status.set_text(f"Источник: {discovery.protocol}.\n"
                                f"Доступных снимков: {len(versions)}. Время указано по настройкам АРМ.")
                choices = Gtk.ComboBoxText()
                for version in versions:
                    choices.append(version, snapshot_time(version).astimezone().strftime("%d.%m.%Y %H:%M:%S %Z"))
                choices.set_active(0)
                area.pack_start(choices, False, False, 0)
                buttons = Gtk.Box(spacing=8)
                area.pack_start(buttons, False, False, 0)
                open_button = Gtk.Button(label="Открыть")
                open_button.connect("clicked", lambda _button: self._open(
                    dialog, target, choices.get_active_id(), directory, cancellation))
                buttons.pack_start(open_button, False, False, 0)
                if not directory and target.parts:
                    copy_button = Gtk.Button(label="Скопировать рядом")
                    copy_button.connect("clicked", lambda button: self._copy(
                        dialog, target, choices.get_active_id(), button, cancellation, live_uri))
                    buttons.pack_start(copy_button, False, False, 0)
                area.show_all()

            request = AsyncDiscovery(target, loaded)
            dialog.connect("destroy", lambda _widget: request.cancel())

        def _open(self, dialog, target, snapshot, directory=True, cancellation=None):
            cancellation = cancellation or Gio.Cancellable()
            source = Gio.File.new_for_uri(target.uri(snapshot))

            def failed(error):
                LOG.error("Unable to open previous version: %s: %s", source.get_uri(), error)
                if not cancellation.is_cancelled():
                    self._message(dialog, str(error), error=True)

            def info_ready(file, result, *_args):
                try:
                    info = file.query_info_finish(result)
                    # URI scheme handlers route smb:// to Caja, including files.
                    # Select the application by the file's MIME type instead.
                    app = Gio.AppInfo.get_default_for_type(info.get_content_type(), False)
                    if app is None:
                        raise RuntimeError("Для этого типа файла не назначено приложение. "
                                           "Скопируйте версию рядом и откройте полученный файл.")
                    app.launch([source], None)
                    LOG.info("Opened previous version: %s; app=%s", source.get_uri(), app.get_id())
                except (GLib.Error, RuntimeError) as error:
                    failed(error)

            def connected(error):
                if error:
                    failed(error)
                    return
                if directory:
                    try:
                        Gio.AppInfo.launch_default_for_uri(source.get_uri(), None)
                    except GLib.Error as error:
                        failed(error)
                else:
                    source.query_info_async("standard::content-type", Gio.FileQueryInfoFlags.NONE,
                                            GLib.PRIORITY_DEFAULT, cancellation, info_ready)

            with_mounted_file(source, dialog, cancellation, connected)

        def _copy(self, dialog, target, snapshot, button, cancellation, live_uri=None):
            original = target.parts[-1]
            stem, suffix = os.path.splitext(original)
            stamp = snapshot_time(snapshot).strftime("%Y-%m-%d_%H-%M-%SZ")
            name = f"{stem} ({stamp}){suffix}"
            source = Gio.File.new_for_uri(target.uri(snapshot))
            live = Gio.File.new_for_uri(live_uri or target.uri())
            destination = live.get_parent().get_child(name)
            button.set_sensitive(False)

            def done(file, result, *_user_data):
                try:
                    file.copy_finish(result)
                except GLib.Error as error:
                    LOG.exception("Unable to copy previous version: %s", target.uri(snapshot))
                    if not cancellation.is_cancelled():
                        self._message(dialog, error.message, error=True)
                else:
                    LOG.info("Copied previous version: %s -> %s", source.get_uri(), destination.get_uri())
                    if not cancellation.is_cancelled():
                        self._message(dialog, f"Создана копия «{name}».")
                finally:
                    if not cancellation.is_cancelled():
                        button.set_sensitive(True)

            def connected(error):
                if error is not None:
                    button.set_sensitive(True)
                    self._message(dialog, str(error), error=True)
                    return
                LOG.info("Copying previous version: %s -> %s", source.get_uri(), destination.get_uri())
                try:
                    # The restored file is a new object in the live directory.
                    # Keep its inherited permissions instead of the snapshot's mode.
                    flags = Gio.FileCopyFlags.TARGET_DEFAULT_PERMS
                    # GLib 2.84 exposes closure callbacks with one fewer argument.
                    if "ready_callback_closure" in (Gio.File.copy_async.__doc__ or ""):
                        source.copy_async(destination, flags, GLib.PRIORITY_DEFAULT,
                                          cancellation, None, done)
                    else:
                        source.copy_async(destination, flags, GLib.PRIORITY_DEFAULT,
                                          cancellation, None, None, done)
                except (GLib.Error, TypeError) as failure:
                    LOG.exception("Unable to start previous version copy")
                    button.set_sensitive(True)
                    self._message(dialog, str(failure), error=True)

            with_mounted_file(source, dialog, cancellation, connected)
