#!/bin/bash
# Authenticated ACL fixture. Never run on a real file server.
set -euo pipefail
if [[ ${CAJA_DISPOSABLE_CONTAINER:-} != 1 || ! -f /.dockerenv ]]; then
    echo 'Requires CAJA_DISPOSABLE_CONTAINER=1 in a fresh Docker container' >&2
    exit 2
fi
test ! -e /srv/caja-windows-acl
case ${CAJA_ACL_IGNORE_SYSTEM:-no} in yes|no) ;; *) exit 2 ;; esac
groupadd aclteam
useradd -m -g aclteam aclclient
useradd -m -g aclteam aclpeer
snapshot=/srv/caja-windows-acl/.snapshots/acl-2026.11.27_11.50.20
mkdir -p "$snapshot/readonly" /srv/caja-windows-acl/readonly /tmp/caja-runtime /tmp/caja-acl-auth
chmod 700 /tmp/caja-runtime /tmp/caja-acl-auth
chown aclclient:aclteam /tmp/caja-runtime /tmp/caja-acl-auth
for name in allowed.txt missing-acl.txt denied.txt readonly/report.txt; do
    printf 'current ACL content\n' > "/srv/caja-windows-acl/$name"
    printf 'historical ACL content\n' > "$snapshot/$name"
done
# In ignore-system-ACL mode the underlying filesystem must allow I/O;
# Samba enforces the explicit Windows descriptors below.
chmod -R a+rwX /srv/caja-windows-acl
chgrp -R aclteam /srv/caja-windows-acl
cat >/etc/samba/smb.conf <<EOF
[global]
    workgroup = WORKGROUP
    server role = standalone server
    security = user
    map to guest = never
    interfaces = lo
    bind interfaces only = yes
    smb ports = 445
    log file = /tmp/caja-windows-acl-smbd.log
[acl-test]
    path = /srv/caja-windows-acl
    read only = no
    valid users = root aclclient aclpeer
    vfs objects = shadow_copy2 acl_xattr
    acl_xattr:default acl style = windows
    acl_xattr:ignore system acls = ${CAJA_ACL_IGNORE_SYSTEM:-no}
    # Test namespace only: Docker may not allow writing security.NTACL.
    acl_xattr:security_acl_name = user.NTACL
    shadow:mountpoint = /srv/caja-windows-acl
    shadow:basedir = /srv/caja-windows-acl
    shadow:snapdir = /srv/caja-windows-acl/.snapshots
    shadow:format = acl-%Y.%m.%d_%H.%M.%S
    shadow:localtime = no
[acl-seed]
    path = /srv/caja-windows-acl
    read only = no
    valid users = root
    vfs objects = acl_xattr
    acl_xattr:default acl style = windows
    acl_xattr:ignore system acls = ${CAJA_ACL_IGNORE_SYSTEM:-no}
    acl_xattr:security_acl_name = user.NTACL
EOF
export CAJA_ACL_TEST_PASSWORD='Disposable-Caja-ACL1!'
for account in root aclclient aclpeer; do
    printf '%s\n%s\n' "$CAJA_ACL_TEST_PASSWORD" "$CAJA_ACL_TEST_PASSWORD" | smbpasswd -s -a "$account" >/dev/null
    printf 'username = %s\npassword = %s\ndomain = WORKGROUP\n' "$account" "$CAJA_ACL_TEST_PASSWORD" > "/tmp/caja-acl-auth/$account"
    chmod 600 "/tmp/caja-acl-auth/$account"
done
chown aclclient:aclteam /tmp/caja-acl-auth/aclclient /tmp/caja-acl-auth/aclpeer
smbd -D
for attempt in {1..30}; do
    if smbclient //localhost/acl-seed -A /tmp/caja-acl-auth/root -c 'ls' >/dev/null 2>&1; then break; fi
    sleep 0.1
done
parent_acl='ACL:root:ALLOWED/0x3/FULL,ACL:aclclient:ALLOWED/0x3/FULL,ACL:aclpeer:ALLOWED/0x3/READ'
readonly_acl='ACL:root:ALLOWED/0x3/FULL,ACL:aclclient:ALLOWED/0x3/READ'
source_acl='ACL:root:ALLOWED/0x0/FULL,ACL:aclclient:ALLOWED/0x0/READ'
smbcacls //localhost/acl-seed / -A /tmp/caja-acl-auth/root -S "$parent_acl"
for directory in .snapshots .snapshots/acl-2026.11.27_11.50.20 .snapshots/acl-2026.11.27_11.50.20/readonly readonly; do
    smbcacls //localhost/acl-seed "$directory" -A /tmp/caja-acl-auth/root -S "$readonly_acl"
done
for name in allowed.txt readonly/report.txt; do
    smbcacls //localhost/acl-seed ".snapshots/acl-2026.11.27_11.50.20/$name" -A /tmp/caja-acl-auth/root -S "$source_acl"
done
smbcacls //localhost/acl-seed .snapshots/acl-2026.11.27_11.50.20/denied.txt \
    -A /tmp/caja-acl-auth/root -S 'ACL:root:ALLOWED/0x0/FULL'
for name in allowed.txt missing-acl.txt denied.txt readonly/report.txt; do
    smbcacls //localhost/acl-seed "$name" -A /tmp/caja-acl-auth/root -S "$source_acl"
done
smbcacls //localhost/acl-seed .snapshots/acl-2026.11.27_11.50.20/missing-acl.txt \
    -A /tmp/caja-acl-auth/root --numeric > /tmp/caja-acl-missing-descriptor.txt
chmod 644 /tmp/caja-acl-missing-descriptor.txt
Xvfb :99 -screen 0 1024x768x24 >/tmp/caja-acl-xvfb.log 2>&1 &
rpm -q samba gvfs-backend-smb python3-module-caja
runuser -u aclclient -- env DISPLAY=:99 XDG_RUNTIME_DIR=/tmp/caja-runtime \
    XDG_CACHE_HOME=/tmp/caja-runtime/cache PYTHONDONTWRITEBYTECODE=1 LANG=C.UTF-8 \
    CAJA_WINDOWS_ACL_TEST=1 CAJA_ACL_TEST_PASSWORD="$CAJA_ACL_TEST_PASSWORD" \
    CAJA_ACL_AUTH_ACLCLIENT=/tmp/caja-acl-auth/aclclient \
    CAJA_ACL_AUTH_ACLPEER=/tmp/caja-acl-auth/aclpeer \
    PYTHONPATH=/src/contrib/caja-shadow-copies \
    dbus-run-session -- python3 -m unittest -v test_previous_versions_windows_acl
