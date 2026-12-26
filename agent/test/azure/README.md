# Testing an agent release on a real machine

`agent-release.yml` already installs, upgrades and removes the packages in
containers on every pull request. This is for what containers can't show: a
published release, downloaded the way a customer does it, reporting to the live
site from a real Ubuntu server, and still reporting by itself the next day.

Run it before each `agent-vX.Y.Z`, on that version's `-rc.N` pre-release.

You need Bash (Git Bash is fine), the Azure CLI signed in, and an account on the
site that can add devices (Pro or above).

```bash
cd agent/test/azure
export AGENT_TEST_SUBSCRIPTION="<the subscription that should pay>"

./vm-test.sh up
./vm-test.sh install 1.0.0-rc.1
```

Add a device in the dashboard (Cyber Essentials → Devices) and copy its token.
Then `./vm-test.sh ssh` opens a shell on the VM. In it, run
`sudo hebrides-agent enrol --token hcd_…`, then `exit`. The token is yours to
paste: the scripts never ask for it or print it.

```bash
./vm-test.sh report      # two reports, and the token renews after each
./vm-test.sh overnight   # the next day: the timer reported without help
./vm-test.sh purge       # uninstall, nothing left behind
./vm-test.sh down        # delete the VM and everything made with it
```

Look at the device in the dashboard after `report`, compare it with the counts
the script prints, and revoke it when you finish.

Read each `Sent:` line too: the scripts check that the site accepted the report,
not that its verdict is right. The verdict can change between reports, because
the site matches vulnerabilities in an hourly job, and Ubuntu installs security
updates by itself each morning.

| | |
|---|---|
| Cost | About 1.3p an hour in UK South (B1s, public address and disk, December 2026), before VAT, until `down` |
| Access | SSH by key, only from the address you ran `up` from. If that changes, run `down` and `up`, or set `AGENT_TEST_ALLOWED_IP` first |
| Timer | Daily at midnight UTC plus up to 4 hours, so check `overnight` after 04:00 UTC |
| Other settings | `AGENT_TEST_LOCATION`, `AGENT_TEST_SIZE`, `AGENT_TEST_GROUP` |

It uses Bicep rather than `hebridescyber-app/azure/terraform` because that
state describes the live site. This has no state: everything is in one resource
group, tagged `purpose=agent-test`, and `down` deletes only a group with that tag.
