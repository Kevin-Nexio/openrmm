# Monitor a Linux backup with OpenRMM

Let a local systemd timer start the nightly backup even when the agent cannot
reach OpenRMM. A script check reads the time and exit code of the last completed
run. It needs no repository credentials. The device needs Bash and systemd 235
or later.

## Run the backup on the device

Start with a working `/usr/local/sbin/backup-client`, or put your own command
with its full path in `ExecStart=` below. It must wait for the backup to finish
and return zero only on success. systemd does not run it in a shell, so keep
pipelines and commands with several steps in a script. Keep its credentials on
the device, in a file that only root can read.

Install the script below as `/usr/local/sbin/record-backup`. Both scripts must
belong to `root:root` and have mode `0700`.

```sh
#!/bin/sh
# Runs after every attempt. systemd reports how the backup ended.
umask 077
file=/var/lib/backup-status/last-run
case ${SERVICE_RESULT:-}/${EXIT_CODE:-}/${EXIT_STATUS:-} in
    success/exited/*) rc=0 ;;
    exit-code/exited/[1-9]*) rc=$EXIT_STATUS ;;
    *) rc=1 ;;
esac
printf '%s %s\n' "$(date +%s)" "$rc" > "$file.tmp" &&
    mv -f "$file.tmp" "$file" && exit 0
# Never leave an older success behind when this result cannot be saved.
rm -f "$file" "$file.tmp"
exit 1
```

Save these two files under `/etc/systemd/system/`. The service creates the
private status directory. Renaming the file lets a check see either complete
result while a backup finishes.

```ini
# device-backup.service
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
StateDirectory=backup-status
StateDirectoryMode=0700
ExecStart=/usr/local/sbin/backup-client
ExecStopPost=/usr/local/sbin/record-backup
TimeoutStartSec=3h
```

```ini
# device-backup.timer
[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

Run `systemctl daemon-reload` and `systemctl enable --now device-backup.timer`.
The [timer](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html)
uses the device's time zone and catches up after a missed run. Many time zones
skip an hour before 04:00 when daylight saving time starts, and systemd skips a
run set for that hour. The `[Unit]` lines make a late run wait until the system
reports that the network is up. Raise `TimeoutStartSec` if a run can take longer,
such as the first full backup.

Run `systemctl start device-backup.service` once before you create the check.
Until a first run finishes, the check fails with "No valid backup result".

## Alert on a failed or missing run

Create a Bash **script check** for the device, for example every 15 minutes.
This example assumes the agent can read the private status file. Adjust the
age thresholds to the schedule and the longest expected run.

```bash
file=/var/lib/backup-status/last-run
if [[ ! -r $file ]] || ! read -r finished rc extra < "$file" ||
   [[ ! $finished =~ ^[1-9][0-9]{9}$ || ! $rc =~ ^(0|[1-9][0-9]{0,2})$ || -n $extra ]]; then
    echo "No valid backup result"
    exit 2
fi
now=$(date +%s) || exit 2
age=$((now - finished))
echo "Last backup finished $age seconds ago with exit code $rc"
if (( rc != 0 || age < 0 || age >= 36 * 3600 )); then exit 2; fi
if (( age >= 30 * 3600 )); then exit 1; fi
exit 0
```

A failed run is visible on the next check, even after a recent success. That
includes a run stopped by the time limit. If the timer stops, the device loses
power during a backup, or `record-backup` cannot run, the previous result ages
into a warning and then a failure.

## Start an extra backup

For **Run now**, create a regular task on one test device, leave its schedule
disabled and use `systemctl start device-backup.service`. The
[oneshot service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)
keeps the task waiting for the result. Adding `--no-block` would report only
whether systemd accepted the request. Canceling the job ends the wait, not the
backup. Give the task a timeout longer than the service's, for example 12,600
seconds here. Agents before 0.14.0 stop waiting after ten minutes. See
[task execution](10-monitoring-policies.md#scheduled-tasks).

On the test device, verify that a failing client fails the task and the
next check, then run a successful backup and restore a sample file. A passing
check alone cannot tell you whether a restore will work.
