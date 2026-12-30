#!/usr/bin/env python3
"""Verify Coronatio's pre-placed staff grant and running groups."""

import argparse
import grp
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

STAFF = "caduceus-staff"
WEB = "www-data"
UNIT = "coronatio.service"
DROPIN = "/etc/systemd/system/coronatio.service.d/10-caduceus-staff.conf"


def fixture(name, default):
    return os.environ.get(name, default) if os.geteuid() != 0 else default


def systemctl(*args):
    return subprocess.run(
        [fixture("CADUCEUS_SYSTEMCTL", "/usr/bin/systemctl"), *args],
        capture_output=True, text=True, timeout=20, check=True,
    ).stdout


def require_staff_grant():
    try:
        gid = grp.getgrnam(STAFF).gr_gid
    except KeyError:
        raise RuntimeError(f"{STAFF} group missing; requires birth or attended placement") from None
    try:
        user = pwd.getpwnam("coronatio")
    except KeyError:
        return gid
    if gid not in os.getgrouplist(user.pw_name, user.pw_gid):
        raise RuntimeError(f"coronatio membership in {STAFF} missing; requires birth or attended placement")
    return gid


def dropin_seated():
    path = Path(fixture("CORONATIO_DROPIN_PATH", DROPIN))
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(mode):
        raise RuntimeError(f"coronatio-staff-invalid-dropin: {path}")
    return True


def ensure_group(apply):
    if dropin_seated():
        require_staff_grant()
    return True


def service():
    values = dict(line.split("=", 1) for line in systemctl(
        "show", "--property=LoadState,ActiveState,MainPID", UNIT,
    ).splitlines() if "=" in line)
    if values.get("LoadState") == "not-found":
        return "inactive", 0
    return values["ActiveState"], int(values["MainPID"])


def groups(pid):
    if pid <= 0:
        raise RuntimeError("coronatio-active-main-pid-missing")
    status = Path(fixture("CADUCEUS_PROC_ROOT", "/proc")) / str(pid) / "status"
    for line in status.read_text().splitlines():
        if line.startswith("Groups:"):
            return {int(gid) for gid in line.split()[1:]}
    raise RuntimeError("coronatio-proc-groups-missing")


def ensure_running(apply):
    if not dropin_seated():
        return True
    gid = require_staff_grant()
    state, pid = service()
    if state in {"inactive", "failed"}:
        return True
    if state != "active":
        raise RuntimeError("coronatio-in-transition")
    required = {gid, grp.getgrnam(WEB).gr_gid}
    current = required <= groups(pid)
    if service() != (state, pid):
        raise RuntimeError("coronatio-in-transition")
    if current or not apply:
        return current
    # Explicit reload for a preplaced file not counted as a ladder change.
    systemctl("daemon-reload")
    if service() != (state, pid):
        raise RuntimeError("coronatio-in-transition")
    systemctl("restart", UNIT)
    state, pid = service()
    if state != "active" or not required <= groups(pid) or service() != (state, pid):
        raise RuntimeError("coronatio-running-staff-or-www-data-group-missing")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["ensure-group", "ensure-running"])
    parser.add_argument("mode", choices=["check", "apply"])
    args = parser.parse_args()
    apply = args.mode == "apply"
    try:
        current = (ensure_group if args.action == "ensure-group" else ensure_running)(apply)
        if not apply or not current:
            print("current" if current else "different")
        return 0 if current else 1
    except (OSError, RuntimeError, KeyError, ValueError, subprocess.SubprocessError) as error:
        print(f"coronatio-staff-group-failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
