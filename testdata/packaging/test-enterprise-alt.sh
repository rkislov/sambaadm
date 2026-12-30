#!/bin/bash
set -eu
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
arch=$(go env GOARCH)
case "$arch" in arm64|amd64) ;; *) echo "Unsupported architecture $arch" >&2; exit 2 ;; esac
export GOOS=linux GOARCH=$arch CGO_ENABLED=0
go build -ldflags='-s -w' -o "$out/" ./cmd/sambaadm ./cmd/sambaadm-helper ./cmd/sambaadm-repo
for p in agent config opsdb service web updates; do go test -c -o "$out/$p.test" "./internal/$p"; done
go test -c -o "$out/monitoring.test" ./deploy/monitoring
for branch in p10 p11; do
echo "Testing $branch"
 docker run --network=none --rm -e SAMBAADM_REPORT_LOAD="${SAMBAADM_REPORT_LOAD:-0}" -e SAMBAADM_FLEET_ALT_CONTAINER=1 --tmpfs /tmp:rw,noexec,nosuid,size=384m --mount type=bind,source="$out",destination=/tests,readonly "alt:$branch" /bin/sh -ec 'cat /etc/os-release
 /tests/sambaadm --help >/dev/null
 /tests/sambaadm-helper version
 /tests/monitoring.test -test.v
 /tests/agent.test -test.run TestWorkstation -test.v
 /tests/config.test -test.run "Test(EnterpriseWebConfig|FactorEnrollmentValidation|WebArchiveAndTimeValidation)" -test.v
 /tests/service.test -test.run "Test(FullBackup|Workstation|Fleet|Assessment|UserSecurityDashboard)" -test.v
 /tests/opsdb.test -test.run "^TestStoreIsolationAndArchive(Damage)?$/^store$" -test.v
 /tests/web.test -test.run "Test(Roadmap|MonitoringIntegrations|ControlMetrics|Enterprise|CertificateRollout|ControlAccess|ControlRecords|ControlSchedule|ControlImport|LockoutReport|Offhours|FactorReplay|ArchiveReadback|ExternalCSR|RuleProjection|ApprovalBoundaries)" -test.v
 /tests/updates.test -test.run "Test(SignedManifest|ReleaseDownload|OfflinePackages)" -test.v'
done
