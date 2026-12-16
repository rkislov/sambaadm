Name: caja-smb-previous-versions
Version: 0.1.5
Release: alt1
Summary: Previous versions of SMB files and directories in Caja
License: Apache-2.0
Group: File tools
URL: https://github.com/rkislov/sambaadm
BuildArch: noarch
Source0: sambaadm_previous_versions.py
Source1: README.md
Source2: LICENSE

Requires: mate-file-manager
Requires: python3-module-caja
Requires: python3-module-pygobject3
Requires: gvfs-backend-smb
Requires: samba-client
AutoReqProv: no

%description
Adds a Previous Versions action to Caja for SMB files and directories. Lists
shadow copies using the current Kerberos session and opens or copies older
versions through GVfs. An existing file is never overwritten by the extension.

%prep

%build

%install
install -Dpm644 %SOURCE0 %buildroot%_datadir/caja-python/extensions/sambaadm_previous_versions.py
install -Dpm644 %SOURCE1 %buildroot%_docdir/%name/README.md
install -Dpm644 %SOURCE2 %buildroot%_docdir/%name/LICENSE

%files
%dir %_datadir/caja-python/extensions
%_datadir/caja-python/extensions/sambaadm_previous_versions.py
%_docdir/%name

%changelog
* Mon Dec 14 2026 SambaADM contributors <https://github.com/rkislov/sambaadm> 0.1.5-alt1
- Preserve destination default permissions when restoring a snapshot file.
- Test Windows ACL fallback and inheritance with ordinary SMB users on ALT p10.

* Mon Nov 30 2026 SambaADM contributors <https://github.com/rkislov/sambaadm> 0.1.4-alt1
- Connect the GVfs SMB volume before opening or copying a snapshot.
- Restore next to the original CIFS path and open files by MIME type.
- Support asynchronous copy callbacks in older and newer GLib versions.

* Mon Nov 30 2026 SambaADM contributors <https://github.com/rkislov/sambaadm> 0.1.3-alt1
- Use native Gio asynchronous subprocesses in Caja instead of Python workers.
- Log process startup, PID, output, cancellation and timeout on the main loop.

* Mon Nov 30 2026 SambaADM contributors <https://github.com/rkislov/sambaadm> 0.1.2-alt1
- Recognize local CIFS/SMB3 paths mounted by group policy.
- Log SMB output and exceptions with rotation in the user cache directory.
- Cancel running queries on dialog close and bound the dialog wait time.

* Thu Nov 19 2026 SambaADM contributors <https://github.com/rkislov/sambaadm> 0.1.1-alt1
- Detect SMB snapshot query failures for Windows VSS and Samba ZFS/LVM shares.
- Document automatic protocol selection and server prerequisites.

* Mon Nov 16 2026 SambaADM contributors <https://github.com/rkislov/sambaadm> 0.1.0-alt1
- Package the SMB Previous Versions extension for Caja.
