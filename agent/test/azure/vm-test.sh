#!/usr/bin/env bash
# Tests a published device agent release on a real Ubuntu VM in Azure, against
# the live site. README.md has the walkthrough.
#
#   vm-test.sh up                 create the VM (about 1.3p an hour until `down`)
#   vm-test.sh install <version>  verify the release, install it, check it
#   vm-test.sh ssh                open a shell, to run `hebrides-agent enrol`
#   vm-test.sh report             after enrolling: report twice, check renewal
#   vm-test.sh overnight          the next day: check the timer reported by itself
#   vm-test.sh purge              uninstall and check nothing is left
#   vm-test.sh down               delete the VM and everything made with it
#
# Set AGENT_TEST_SUBSCRIPTION to the Azure subscription that should pay.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash rewrites /subscriptions/... otherwise
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
group="${AGENT_TEST_GROUP:-hebrides-agent-test}"
location="${AGENT_TEST_LOCATION:-uksouth}"
size="${AGENT_TEST_SIZE:-Standard_B1s}"
state="$HOME/.hebrides-agent-test"
key="$state/id_ed25519"

die() { echo "error: $*" >&2; exit 1; }
azure() {
  [ -n "${AGENT_TEST_SUBSCRIPTION:-}" ] || die "set AGENT_TEST_SUBSCRIPTION first"
  az "$@" --subscription "$AGENT_TEST_SUBSCRIPTION" | tr -d '\r'
}
# Windows' az needs a Windows path; everywhere else the path is fine as it is.
native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
# Runs $1 on the VM, or opens a shell when there is no $1.
remote() {
  [ -s "$state/address" ] || die "no VM yet: run 'vm-test.sh up'"
  ssh -i "$key" -o UserKnownHostsFile="$state/known_hosts" -o StrictHostKeyChecking=accept-new \
    -o ConnectTimeout=15 -o ServerAliveInterval=15 "azureuser@$(cat "$state/address")" "$@"
}
# Sends the checks each time, so changing one never needs a new VM.
checks() {
  tar -cf - -C "$here" on-vm.sh -C "$here/../../packaging" ci-tools.sh |
    remote "rm -rf agent-checks && mkdir agent-checks && tar -C agent-checks -xf - && sed -i 's/\r\$//' agent-checks/*.sh"
  remote "sudo bash agent-checks/on-vm.sh $*"
}

case "${1:-}" in
  up)
    [ "$(azure group exists -n "$group")" = false ] || die "the resource group $group already exists: run 'vm-test.sh down' first"
    mkdir -p "$state" && chmod 700 "$state"
    rm -f "$state/known_hosts" "$state/address"
    [ -f "$key" ] || ssh-keygen -q -t ed25519 -N "" -C agent-test -f "$key"
    allowed_ip="${AGENT_TEST_ALLOWED_IP:-$(curl -fsS -m 15 https://api.ipify.org)}"
    [[ "$allowed_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "couldn't find your IPv4 address: set AGENT_TEST_ALLOWED_IP"
    azure group create -n "$group" -l "$location" --tags purpose=agent-test --query properties.provisioningState -o tsv
    address="$(azure deployment group create -g "$group" -n agent-test -f "$(native "$here/main.bicep")" \
      -p vmSize="$size" allowedIp="$allowed_ip" sshPublicKey="$(cat "$key.pub")" \
      --query properties.outputs.address.value -o tsv)"
    [ -n "$address" ] || die "the deployment gave no address"
    echo "$address" > "$state/address"
    for _ in $(seq 12); do remote true 2>/dev/null && break; sleep 5; done
    remote true || die "the VM is up but SSH isn't answering"
    echo "VM ready. It costs money until you run: vm-test.sh down"
    ;;
  install)
    [[ "${2:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || die "usage: vm-test.sh install <version>, such as 1.0.0-rc.1"
    checks install "$2"
    ;;
  report | overnight | purge) checks "$1" ;;
  ssh) remote ;;
  down)
    # The tag is the proof this script made the group.
    [ "$(azure group show -n "$group" --query tags.purpose -o tsv)" = agent-test ] || die "$group isn't tagged purpose=agent-test, so it wasn't made by this script"
    azure group delete -n "$group" --yes
    rm -rf "$state"
    echo "Deleted. Revoke the test device in the dashboard too, if you haven't."
    ;;
  *) sed -n '2,14s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; exit 2 ;;
esac
