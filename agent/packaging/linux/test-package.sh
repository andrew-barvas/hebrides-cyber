#!/usr/bin/env bash
# Installs, upgrades and removes a package on THIS machine and checks what it
# leaves behind. Run as root in a throwaway container or CI runner, never on a
# machine you care about:
#
#   test-package.sh <version> <package> <older-package>
#
# Where systemd is running it also checks the timer is really started and that
# the report is skipped, not failed, before enrolment.
set -euo pipefail
version="${1:?usage: test-package.sh <version> <package> <older-package>}"
new="$(realpath "${2:?package}")"
old="$(realpath "${3:?older package}")"

case "$new" in
  *.deb)
    kind=deb
    install_pkg() { apt-get install -y "$1"; }
    remove_pkg() { apt-get remove -y hebrides-agent; }
    ;;
  *.rpm)
    kind=rpm
    install_pkg() { dnf install -y --disablerepo='*' "$1"; }
    remove_pkg() { dnf remove -y --disablerepo='*' hebrides-agent; }
    ;;
  *) echo "not a .deb or .rpm: $new" >&2; exit 2 ;;
esac
systemd=no; [ -d /run/systemd/system ] && systemd=yes
echo "== $kind on $(. /etc/os-release; echo "$PRETTY_NAME"), systemd running: $systemd"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
mode() { stat -c '%a %U:%G' "$1"; }
unit_link=/etc/systemd/system/timers.target.wants/hebrides-agent.timer
enabled() { [ -L "$unit_link" ]; }
# An rpm can't turn the timer on in a container image without systemctl.
check_enabled() {
  if [ "$kind" = rpm ] && ! command -v systemctl >/dev/null; then
    ok "no systemctl in this image, so the timer can't be turned on here"
  else
    enabled || fail "timer not enabled $1"
  fi
}
config=/etc/hebrides-agent/agent.json
# Right shape, never issued. `enrol` saves it without contacting the server.
token="hcd_$(printf 'x%.0s' $(seq 43))"

check_installed() {
  [ "$(mode /usr/bin/hebrides-agent)" = "755 root:root" ] || fail "binary mode $(mode /usr/bin/hebrides-agent)"
  [ "$(mode /etc/hebrides-agent)" = "700 root:root" ] || fail "/etc/hebrides-agent mode $(mode /etc/hebrides-agent)"
  for u in service timer; do
    [ "$(mode /usr/lib/systemd/system/hebrides-agent.$u)" = "644 root:root" ] || fail "hebrides-agent.$u missing or wrong mode"
  done
  # The report runs with /etc read-only apart from this folder: without it the
  # renewed token can never be saved.
  grep -qx 'ReadWritePaths=/etc/hebrides-agent' /usr/lib/systemd/system/hebrides-agent.service || fail "the service can't save a renewed token"
  # Ubuntu's container images tell dpkg to leave out documentation.
  if ! grep -qs '^path-exclude=/usr/share/doc' /etc/dpkg/dpkg.cfg.d/*; then
    [ -s /usr/share/doc/hebrides-agent/THIRD-PARTY-LICENSES ] || fail "third-party licences missing"
  fi
}
check_version() {
  local got; got="$(hebrides-agent version)"
  case "$got" in "hebrides-agent $version linux/"*) ok "$got" ;; *) fail "version is '$got', expected $version" ;; esac
}
check_removed() {
  for f in /usr/bin/hebrides-agent /usr/lib/systemd/system/hebrides-agent.service /usr/lib/systemd/system/hebrides-agent.timer; do
    [ ! -e "$f" ] || fail "$f left behind"
  done
  if [ "$systemd" = yes ] && systemctl is-active --quiet hebrides-agent.timer; then fail "timer still running"; fi
}

echo "== first install"
install_pkg "$new"
check_installed
check_version
check_enabled "on first install"
[ ! -e "$config" ] || fail "package shipped a config file"
# Captured first: `grep -q` closing the pipe early would fail the writer.
inventory="$(hebrides-agent inventory)"
grep -q '"family": "linux"' <<<"$inventory" || fail "inventory doesn't report a Linux system"
grep -q '"software_checked": true' <<<"$inventory" || fail "inventory couldn't read the installed packages"
ok "installed, timer enabled, inventory works"
if [ "$systemd" = yes ]; then
  systemctl is-active --quiet hebrides-agent.timer || fail "timer not started"
  systemctl start hebrides-agent.service || fail "unenrolled report failed instead of being skipped"
  [ "$(systemctl show -p ConditionResult --value hebrides-agent.service)" = no ] || fail "report ran before enrolment"
  systemd-analyze verify /usr/lib/systemd/system/hebrides-agent.service /usr/lib/systemd/system/hebrides-agent.timer
  ok "timer running, report skipped until enrolled"
fi

echo "== remove, never enrolled"
remove_pkg
check_removed
[ ! -e /etc/hebrides-agent ] || fail "/etc/hebrides-agent left behind with nothing in it"
ok "nothing left"

echo "== upgrade keeps the token and a timer the administrator turned off"
install_pkg "$old"
check_enabled "on reinstall"
hebrides-agent enrol --token "$token"
[ "$(mode "$config")" = "600 root:root" ] || fail "agent.json mode $(mode "$config")"
# Debian's container images have no systemctl; this is what `disable` does.
if command -v systemctl >/dev/null; then systemctl disable hebrides-agent.timer; else rm -f "$unit_link"; fi
[ "$systemd" = no ] || systemctl stop hebrides-agent.timer
install_pkg "$new"
check_installed
check_version
grep -q "$token" "$config" || fail "upgrade lost the token"
! enabled || fail "upgrade re-enabled the timer"
if [ "$systemd" = yes ] && systemctl is-active --quiet hebrides-agent.timer; then fail "upgrade started a disabled timer"; fi
ok "upgraded"

echo "== remove, enrolled"
remove_pkg
check_removed
[ -e "$config" ] || fail "removing the package deleted the token"
if [ "$kind" = deb ]; then
  apt-get purge -y hebrides-agent
  [ ! -e /etc/hebrides-agent ] || fail "purge left the token behind"
  ok "removed, then purged with the token"
else
  # rpm has no purge; INSTALL.md tells the customer to delete the folder.
  rm -rf /etc/hebrides-agent
  ok "removed, token kept"
fi
echo "== all good"
