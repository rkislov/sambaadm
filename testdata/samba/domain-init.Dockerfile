# Disposable CI fixture only. Production packages are installed by the wizard.
ARG BASE=sambaadm-rpm-builder:p10-amd64
FROM ${BASE}
ARG PANEL_RPM
COPY ${PANEL_RPM} /tmp/panel.rpm
COPY packaging/alt/install-build-deps.sh /tmp/install-build-deps.sh
# Use the repository already selected and verified by the disposable builder.
# The base ALT image also contains default FTP mirrors, unreachable on CI.
RUN test -s /etc/apt/sources.list.d/sambaadm-builder.list && mkdir -p /etc/apt/sambaadm-ci-disabled && find /etc/apt/sources.list.d -maxdepth 1 -type f -name '*.list' ! -name sambaadm-builder.list -exec mv -t /etc/apt/sambaadm-ci-disabled {} + && printf '# Isolated CI repository\n' > /etc/apt/sources.list
# Builder mirrors may become stale between image creation and the domain test.
# Re-select a mirror using fresh signed indexes and the existing fallback.
RUN branch=$(sed -n 's/^rpm \[\(p1[01]\)\].*/\1/p' /etc/apt/sources.list.d/sambaadm-builder.list | head -n 1) && \
    test -n "$branch" && ALT_APT_BRANCH="$branch" SAMBAADM_RPM_CONTAINER_BUILD=1 bash /tmp/install-build-deps.sh \
    systemd iproute2 samba-dc samba-common-tools python3-module-samba bind-utils openssl && \
    rpm -Uvh /tmp/panel.rpm && rm /tmp/panel.rpm /tmp/install-build-deps.sh
