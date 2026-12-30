#!/usr/bin/env python3
"""Reconcile existing Hyalos metadata and gate the staff socket cutover."""

import argparse
from contextlib import ExitStack
import grp
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import time

STAFF = "caduceus-staff"
CADUCEUS = "caduceus.service"
CORONATIO = "coronatio.service"
STATE_DIR = "/var/lib/caduceus"
DROPIN = "/etc/systemd/system/caduceus.service.d/10-staff-custody.conf"
SOCKET = "/run/caduceus/staff.sock"
FILES = ("hyalos.sqlite3", "hyalos.sqlite3-wal", "hyalos.sqlite3-shm")
STOPPED = {"inactive", "failed"}


def fixture(name, default):
    # The privileged ladder always uses the production paths and real tools.
    return os.environ.get(name, default) if os.geteuid() != 0 else default


def systemctl(*args):
    return subprocess.run(
        [fixture("CADUCEUS_SYSTEMCTL", "/usr/bin/systemctl"), *args],
        capture_output=True, text=True, timeout=20, check=True,
    ).stdout


def service(unit):
    values = dict(line.split("=", 1) for line in systemctl(
        "show", "--property=LoadState,ActiveState,MainPID", unit,
    ).splitlines() if "=" in line)
    if values.get("LoadState") == "not-found":
        return "inactive", 0
    return values["ActiveState"], int(values["MainPID"])


def credentials(pid):
    if pid <= 0:
        raise RuntimeError("active-service-main-pid-missing")
    status = Path(fixture("CADUCEUS_PROC_ROOT", "/proc")) / str(pid) / "status"
    fields = dict(line.split(":", 1) for line in status.read_text().splitlines() if ":" in line)
    return {int(gid) for gid in fields["Groups"].split()}, fields.get("Umask", "").strip()


def dropin_seated():
    path = Path(fixture("CADUCEUS_DROPIN_PATH", DROPIN))
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(mode):
        raise RuntimeError(f"staff-custody-invalid-dropin: {path}")
    return True


def coronatio_ready(gid):
    state, pid = service(CORONATIO)
    if state in STOPPED:
        return
    if state != "active":
        raise RuntimeError("coronatio-in-transition")
    groups, _ = credentials(pid)
    if gid not in groups:
        raise RuntimeError("coronatio-missing-caduceus-staff-group")
    if grp.getgrnam("www-data").gr_gid not in groups:
        raise RuntimeError("coronatio-missing-www-data-group")
    if service(CORONATIO) != (state, pid):
        raise RuntimeError("coronatio-in-transition")


def group_id():
    try:
        return grp.getgrnam(STAFF).gr_gid
    except KeyError:
        return None


def missing_memberships(gid):
    for name in ("caduceus", "owner", "coronatio", "noesis"):
        try:
            user = pwd.getpwnam(name)
        except KeyError:
            continue
        if gid not in os.getgrouplist(name, user.pw_gid):
            yield name


def caduceus_uid():
    try:
        return pwd.getpwnam("caduceus").pw_uid
    except KeyError:
        return None


def require_staff_grants(gid, uid):
    if gid is None:
        raise RuntimeError(f"{STAFF} group missing; requires birth or attended placement")
    if uid is None:
        raise RuntimeError("caduceus account missing; requires birth or attended placement")
    missing = list(missing_memberships(gid))
    if missing:
        raise RuntimeError(f"{STAFF} membership missing for {', '.join(missing)}; "
                           "requires birth or attended placement")


def syscall_target(stack, path, *, directory=False, dir_fd=None):
    try:
        before = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(before.st_mode):
        raise RuntimeError(f"staff-custody-symlink-refused: {path}")
    want_type = stat.S_ISDIR if directory else stat.S_ISREG
    if not want_type(before.st_mode):
        raise RuntimeError(f"staff-custody-wrong-type: {path}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if directory:
        flags |= os.O_DIRECTORY
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None  # SQLite may unlink WAL/SHM during a checkpoint or close.
    stack.callback(os.close, fd)
    after = os.fstat(fd)
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        raise RuntimeError(f"staff-custody-target-replaced: {path}")
    if not want_type(after.st_mode) or (not directory and after.st_nlink > 1):
        raise RuntimeError(f"staff-custody-wrong-type-or-hardlink: {path}")
    return fd


def metadata(gid, uid, apply):
    with ExitStack() as stack:
        folder = syscall_target(stack, fixture("CADUCEUS_STATE_DIR", STATE_DIR), directory=True)
        if folder is None:
            return True
        targets = [(folder, 0o750)]
        for name in FILES:
            fd = syscall_target(stack, name, dir_fd=folder)
            if fd is not None:
                targets.append((fd, 0o640))
        current = True
        for fd, mode in targets:
            observed = os.fstat(fd)
            wrong_owner = uid is not None and (observed.st_uid, observed.st_gid) != (uid, gid)
            wrong_mode = stat.S_IMODE(observed.st_mode) != mode
            if apply:
                if wrong_owner:
                    os.fchown(fd, uid, gid)
                if wrong_mode:
                    os.fchmod(fd, mode)
            current &= not (wrong_owner or wrong_mode)
        return current


def custody(apply):
    gid, uid = group_id(), caduceus_uid()
    if dropin_seated():
        require_staff_grants(gid, uid)
        coronatio_ready(gid)
    if gid is None or uid is None:
        metadata(None, None, False)  # Still refuse unsafe targets without a custody identity.
        return True
    if apply:
        metadata(gid, uid, True)
    return metadata(gid, uid, False)


def socket_current(gid, uid, *, require_socket=False):
    path = Path(fixture("CADUCEUS_STAFF_SOCKET", SOCKET))
    try:
        observed = path.lstat()
    except FileNotFoundError:
        return not require_socket
    if not stat.S_ISSOCK(observed.st_mode):
        raise RuntimeError(f"staff-custody-not-a-socket: {path}")
    return (observed.st_gid == gid and observed.st_uid == uid
            and stat.S_IMODE(observed.st_mode) == 0o660)


def running_current(gid, uid, *, require_socket=False):
    state, pid = service(CADUCEUS)
    if state in STOPPED:
        return not require_socket
    if state != "active":
        if require_socket:
            return False
        raise RuntimeError("caduceus-in-transition")
    groups, umask = credentials(pid)
    return (gid in groups and umask == "0027" and
            socket_current(gid, uid, require_socket=require_socket) and
            service(CADUCEUS) == (state, pid))


def ensure_running(apply):
    if not dropin_seated():
        return True
    gid, uid = group_id(), caduceus_uid()
    require_staff_grants(gid, uid)
    coronatio_ready(gid)
    if running_current(gid, uid):
        return True
    if not apply:
        return False
    # A preplaced drop-in may not have marked the module changed for its reload.
    coronatio_ready(gid)
    systemctl("daemon-reload")
    coronatio_ready(gid)
    if service(CADUCEUS)[0] != "active":
        raise RuntimeError("caduceus-no-longer-active")
    systemctl("restart", CADUCEUS)
    deadline = time.monotonic() + 5
    while not running_current(gid, uid, require_socket=True):
        if time.monotonic() >= deadline:
            raise RuntimeError("caduceus-staff-runtime-not-current")
        time.sleep(0.1)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "apply", "ensure-caduceus-running"])
    parser.add_argument("mode", choices=["check", "apply"], nargs="?")
    args = parser.parse_args()
    runtime = args.action == "ensure-caduceus-running"
    if runtime != (args.mode is not None):
        parser.error("ensure-caduceus-running requires check or apply")
    apply = (args.mode if runtime else args.action) == "apply"
    try:
        current = ensure_running(apply) if runtime else custody(apply)
        if not apply or not current:
            print("current" if current else "different")
        return 0 if current else 1
    except (OSError, RuntimeError, KeyError, ValueError, subprocess.SubprocessError) as error:
        print(f"staff-custody-failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
