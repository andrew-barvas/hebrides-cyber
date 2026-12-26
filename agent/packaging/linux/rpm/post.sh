#!/bin/sh
# $1 is the number of installed versions: 1 on a first install, 2 or more on an
# upgrade. Enabled on the first install only, so an upgrade never turns a timer
# back on that an administrator turned off.
command -v systemctl >/dev/null || exit 0

if [ "$1" -eq 1 ]; then
  systemctl enable hebrides-agent.timer >/dev/null 2>&1 || :
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || :
  if [ "$1" -eq 1 ]; then
    systemctl start hebrides-agent.timer || :
  else
    systemctl try-restart hebrides-agent.timer || :
  fi
fi
exit 0
