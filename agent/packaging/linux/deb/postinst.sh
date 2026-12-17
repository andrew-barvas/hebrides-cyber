#!/bin/sh
# Debian postinst. deb-systemd-helper (part of the base system) remembers
# whether an administrator turned the timer off, so an upgrade or a reinstall
# never turns it back on.
set -e

case "$1" in
  configure|abort-upgrade|abort-deconfigure|abort-remove)
    # dpkg leaves the mode of a directory that already existed alone.
    chmod 0700 /etc/hebrides-agent
    if deb-systemd-helper --quiet was-enabled hebrides-agent.timer; then
      deb-systemd-helper enable hebrides-agent.timer >/dev/null || true
    else
      deb-systemd-helper update-state hebrides-agent.timer >/dev/null || true
    fi
    if [ -d /run/systemd/system ]; then
      systemctl --system daemon-reload >/dev/null || true
      # Skips a disabled timer, and honours policy-rc.d.
      deb-systemd-invoke restart hebrides-agent.timer >/dev/null || true
    fi
    ;;
esac
