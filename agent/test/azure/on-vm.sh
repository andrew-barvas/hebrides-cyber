#!/usr/bin/env bash
# The checks vm-test.sh runs on the VM, as root. Follows agent/INSTALL.md, so a
# failure here is what a customer would hit. Never prints the device token.
#
#   on-vm.sh install <version> | report | overnight | purge
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo=andrew-barvas/hebrides-cyber
config=/etc/hebrides-agent/agent.json
unit=hebrides-agent.service
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
token_hash() { jq -er .token "$config" | sha256sum; }
last_result() { systemctl show -p Result --value "$unit"; }

install_release() {
  local version="$1" file work
  file="hebrides-agent_${version}_$(dpkg --print-architecture).deb"
  work="$(mktemp -d)"
  # A new VM is often still installing its own updates.
  cloud-init status --wait >/dev/null || true
  apt-get -o DPkg::Lock::Timeout=300 -qq update
  # Java gives the agent's Java check something to find.
  apt-get -o DPkg::Lock::Timeout=300 -qq install -y jq openjdk-17-jre-headless >/dev/null
  bash "$here/ci-tools.sh" cosign >/dev/null # the pinned version, into ~/.local/bin
  export PATH="$HOME/.local/bin:$PATH"

  cd "$work"
  for f in "$file" SHA256SUMS SHA256SUMS.sigstore.json; do
    curl -fsSLO "https://github.com/$repo/releases/download/agent-v$version/$f"
  done
  cosign verify-blob --bundle SHA256SUMS.sigstore.json \
    --certificate-identity "https://github.com/$repo/.github/workflows/agent-release.yml@refs/tags/agent-v$version" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
  sha256sum --check --ignore-missing SHA256SUMS
  ok "the download is genuine"

  chmod 755 "$work" # apt reads the file as its own user
  apt-get -o DPkg::Lock::Timeout=300 -qq install -y "./$file" >/dev/null
  [[ "$(hebrides-agent version)" == "hebrides-agent $version "* ]] || fail "version is $(hebrides-agent version)"
  systemctl is-enabled --quiet hebrides-agent.timer || fail "timer not enabled"
  systemctl is-active --quiet hebrides-agent.timer || fail "timer not started"
  ok "installed $(hebrides-agent version), daily timer on"
  check_inventory
}

# Compares what would be sent with what Ubuntu itself says.
check_inventory() {
  local inv installed reported pending due
  inv="$(mktemp)"
  hebrides-agent inventory >"$inv"
  jq -e '.software_checked and .pending_updates_checked' "$inv" >/dev/null || fail "couldn't read packages or updates: $(jq -c .errors "$inv")"
  installed="$(dpkg-query -W -f '${db:Status-Status}\n' | grep -cx installed)"
  reported="$(jq '[.software[] | select(.source == "dpkg")] | length' "$inv")"
  [ "$installed" = "$reported" ] || fail "Ubuntu has $installed packages, the agent reports $reported"
  due="$(apt-get -s dist-upgrade | grep -c '^Inst ' || true)"
  pending="$(jq '.pending_updates | length' "$inv")"
  echo "    apt would install $due packages; the agent reports $pending pending updates"
  [ "$pending" -le "$due" ] || fail "more pending updates than apt knows of"
  [ "$due" = 0 ] || [ "$pending" -gt 0 ] || fail "apt has updates and the agent reports none"
  jq -e '.facts.java.checked and (.facts.java.runtimes | length > 0)' "$inv" >/dev/null || fail "Java is installed but not reported: $(jq -c .facts.java "$inv")"
  jq -e '(.errors // []) | length == 0' "$inv" >/dev/null || fail "collector errors: $(jq -c .errors "$inv")"
  ok "$reported packages, $pending pending updates and Java $(jq -r '.facts.java.runtimes[0].version' "$inv") reported"
}

# Through systemd both times: that is how the daily run works, sandbox included.
report_once() {
  systemctl start "$unit" || { journalctl -u "$unit" -n 5 --no-pager -o cat; fail "report failed ($(last_result))"; }
  [ "$(systemctl show -p ConditionResult --value "$unit")" = yes ] || fail "report skipped: the device isn't enrolled"
  journalctl -u "$unit" -n 20 --no-pager -o cat | grep '^Sent: ' | tail -1 | sed 's/^/    /'
}

check_report() {
  local first second third
  [ -s "$config" ] || fail "not enrolled yet: run 'vm-test.sh ssh', then 'sudo hebrides-agent enrol --token ...'"
  [ "$(stat -c '%a %U:%G' "$config")" = "600 root:root" ] || fail "the token file is $(stat -c '%a %U:%G' "$config")"
  first="$(token_hash)"; report_once
  second="$(token_hash)"; [ "$first" != "$second" ] || fail "the first report didn't renew the token"
  report_once
  third="$(token_hash)"; [ "$second" != "$third" ] || fail "the second report didn't renew the token"
  ok "two reports accepted, and the token renewed after each"
  systemctl list-timers hebrides-agent.timer --no-pager | sed -n 2p
}

# A run counts only if the timer started it, so not one `report` started.
check_overnight() {
  local ran last
  ran="$(systemctl show -p LastTriggerUSec --value hebrides-agent.timer)"
  [ -n "$ran" ] && [ "$ran" != n/a ] || fail "the timer hasn't fired yet: $(systemctl show -p NextElapseUSecRealtime --value hebrides-agent.timer)"
  last="$(journalctl -u "$unit" --since "@$(($(date -d "$ran" +%s) - 10))" --no-pager -o cat | grep '^Sent: ' | head -1 || true)"
  [ -n "$last" ] || fail "the timer fired at $ran but no report was accepted"
  ok "the timer reported by itself at $ran"
  echo "    $last"
}

purge() {
  apt-get -o DPkg::Lock::Timeout=300 -qq purge -y hebrides-agent >/dev/null
  systemctl daemon-reload
  for f in /usr/bin/hebrides-agent /etc/hebrides-agent /usr/lib/systemd/system/hebrides-agent.service /usr/lib/systemd/system/hebrides-agent.timer /etc/systemd/system/timers.target.wants/hebrides-agent.timer; do
    [ ! -e "$f" ] && [ ! -L "$f" ] || fail "$f left behind"
  done
  ! systemctl is-active --quiet hebrides-agent.timer || fail "the timer is still running"
  ok "uninstalled, nothing left behind"
}

case "${1:-}" in
  install) install_release "${2:?version}" ;;
  report) check_report ;;
  overnight) check_overnight ;;
  purge) purge ;;
  *) echo "usage: on-vm.sh install <version> | report | overnight | purge" >&2; exit 2 ;;
esac
