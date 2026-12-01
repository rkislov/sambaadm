#!/bin/bash
# Run only in a fresh disposable container with Caja, Gio, GVfs SMB and Samba.
set -euo pipefail
if [[ ${CAJA_DISPOSABLE_CONTAINER:-} != 1 || ! -f /.dockerenv ]]; then
    echo 'Requires CAJA_DISPOSABLE_CONTAINER=1 in a disposable Docker container' >&2
    exit 2
fi
test ! -e /srv/caja-shadow-test
mkdir -p /srv/caja-shadow-test/.snapshots/@GMT-2026.11.27-11.50.20 /tmp/caja-runtime
chmod 700 /tmp/caja-runtime
printf 'current SMB content\n' > /srv/caja-shadow-test/report.txt
printf 'historical SMB content\n' > /srv/caja-shadow-test/.snapshots/@GMT-2026.11.27-11.50.20/report.txt
chmod -R a+rX /srv/caja-shadow-test
chmod 777 /srv/caja-shadow-test
cat >/tmp/smb-test.conf <<'EOF'
[global]
    server role = standalone server
    security = user
    map to guest = Bad User
    interfaces = lo
    bind interfaces only = yes
    smb ports = 445
    log file = /tmp/smb-test.log
[shadow-test]
    path = /srv/caja-shadow-test
    guest ok = yes
    read only = no
    force user = root
    vfs objects = shadow_copy2
    shadow:mountpoint = /srv/caja-shadow-test
    shadow:basedir = /srv/caja-shadow-test
    shadow:snapdir = /srv/caja-shadow-test/.snapshots
    shadow:format = @GMT-%Y.%m.%d-%H.%M.%S
    shadow:localtime = no
EOF
# Also isolate libsmbclient's configuration from the image's domain settings.
cp /tmp/smb-test.conf /etc/samba/smb.conf
smbd -s /tmp/smb-test.conf -D
for attempt in {1..30}; do
    if smbclient //localhost/shadow-test -N -c 'get "@GMT-2026.11.27-11.50.20/report.txt" /tmp/check-snapshot.txt'; then
        break
    fi
    sleep 0.1
done
test "$(cat /tmp/check-snapshot.txt)" = 'historical SMB content'
Xvfb :99 -screen 0 1024x768x24 >/tmp/xvfb.log 2>&1 &
export DISPLAY=:99
export XDG_RUNTIME_DIR=/tmp/caja-runtime
export XDG_CACHE_HOME=/tmp/caja-cache
export PYTHONDONTWRITEBYTECODE=1
export CAJA_RESTORE_TEST_URI=smb://localhost/shadow-test/report.txt
export CAJA_RESTORE_TEST_LIVE=/srv/caja-shadow-test/report.txt
cd /src/contrib/caja-shadow-copies
dbus-run-session -- python3 -m unittest discover -v
