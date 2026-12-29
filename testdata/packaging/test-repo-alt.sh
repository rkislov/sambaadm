#!/bin/bash
# Isolated test under Docker. Never use an operator's GnuPG keyring.
set -euo pipefail
test -f /.dockerenv
export GNUPGHOME
GNUPGHOME=$(mktemp -d)
export SAMBAADM_TEST_ARCH SAMBAADM_TEST_SIGN SAMBAADM_TEST_RPMS
SAMBAADM_TEST_ARCH=$(uname -m)
SAMBAADM_TEST_RPMS=$(mktemp -d)
bash packaging/alt/build-rpm.sh 0.67.0 "$1" "$SAMBAADM_TEST_RPMS"
gpg --batch --gen-key <<'EOF'
Key-Type: RSA
Key-Length: 2048
Name-Real: Disposable ALT builder
Name-Email: builder@example.test
Expire-Date: 1d
%no-protection
%commit
EOF
SAMBAADM_TEST_SIGN=$(gpg --batch --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10;exit}')
"$2" -test.run '^TestALTRepository$' -test.v
