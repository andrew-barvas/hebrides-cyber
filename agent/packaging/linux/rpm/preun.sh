#!/bin/sh
# $1 is the number of versions left afterwards: 0 means removal, not upgrade.
if [ "$1" -eq 0 ] && command -v systemctl >/dev/null; then
  if [ -d /run/systemd/system ]; then
    systemctl stop hebrides-agent.timer || :
  fi
  systemctl --no-reload disable hebrides-agent.timer >/dev/null 2>&1 || :
fi
exit 0
