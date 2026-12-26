#!/bin/sh
# `apt remove` keeps the device token, as it keeps any configuration.
# `apt purge` deletes it.
set -e

if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl --system daemon-reload >/dev/null || true
fi

if [ "$1" = purge ]; then
  if command -v deb-systemd-helper >/dev/null; then
    deb-systemd-helper purge hebrides-agent.timer >/dev/null || true
  fi
  rm -rf /etc/hebrides-agent
fi
