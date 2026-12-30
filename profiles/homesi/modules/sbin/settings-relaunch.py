#!/usr/bin/env python3
"""Relaunch owner settings windows older than the installed GUI files."""
import argparse
import fcntl
import json
import os
import pwd
import select
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

CLI = "/usr/local/sbin/agathodaimon/cli.py"
FRONT = "/usr/local/bin/agathodaimon"
RUNUSER = "/usr/sbin/runuser"
SWAYMSG = "/usr/bin/swaymsg"
GUI = Path(os.environ.get("HARMONIA_SETTINGS_GUI_DIR", "/usr/local/sbin/agathodaimon/gui"))
PROC = Path("/proc")
STAFF_SOCKET = "/run/caduceus/staff.sock"
SETTINGS_URL = ("http://localhost/api/v1/settings/gtk-settings-shell/"
                "open-the-full-settings-shell-window-with-no-plug-selected")


def command(pid):
    return os.fsdecode((PROC / str(pid) / "cmdline").read_bytes()).rstrip("\0").split("\0")


def settings(argv):
    return (len(argv) == 4 and Path(argv[0]).name == "python3" and
            argv[1] in (CLI, FRONT) and argv[2:] == ["gui", "settings"]) or argv == [FRONT, "gui", "settings"]


def process_stat(pid):
    fields = (PROC / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    return fields[0], int(fields[19])


def candidates(uid):
    found = []
    for entry in PROC.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != uid:
                continue
            pid = int(entry.name)
            if not settings(command(pid)):
                continue
            state, start = process_stat(pid)
            if state not in {"Z", "X"}:
                found.append((pid, start))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return found


def newest_gui():
    newest = None
    def failed(error):
        raise error
    for directory, _dirs, files in os.walk(GUI, onerror=failed):
        for name in files:
            mtime = (Path(directory) / name).stat().st_mtime_ns
            newest = mtime if newest is None else max(newest, mtime)
    if newest is None:
        raise RuntimeError("settings-gui-seat-unavailable")
    return newest


def stale_processes(uid):
    processes = candidates(uid)
    if not processes:
        return []
    newest = newest_gui()
    ticks = os.sysconf("SC_CLK_TCK")
    boot_ns = time.time_ns() - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    return [(pid, start) for pid, start in processes
            if boot_ns + (start + 1) * 1_000_000_000 // ticks < newest]


def environment(pid):
    raw = os.fsdecode((PROC / str(pid) / "environ").read_bytes())
    return dict(item.split("=", 1) for item in raw.split("\0") if "=" in item)


def socket_for(pid, uid):
    env = environment(pid)
    runtime = Path(f"/run/user/{uid}")
    def valid(value):
        if not value:
            return None
        path = Path(value)
        try:
            if path.parent != runtime or path.is_symlink():
                return None
            info = path.stat()
            if info.st_uid == uid and stat.S_ISSOCK(info.st_mode):
                return str(path)
        except FileNotFoundError:
            pass
        return None
    direct = valid(env.get("SWAYSOCK"))
    if direct:
        return direct
    matches = set()
    display = env.get("WAYLAND_DISPLAY")
    if display:
        for entry in PROC.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                if entry.stat().st_uid != uid or Path(command(int(entry.name))[0]).name != "sway":
                    continue
                other = environment(int(entry.name))
                if other.get("WAYLAND_DISPLAY") == display:
                    candidate = valid(other.get("SWAYSOCK"))
                    if candidate:
                        matches.add(candidate)
            except (FileNotFoundError, ProcessLookupError):
                continue
    if len(matches) != 1:
        raise RuntimeError("settings-session-unavailable")
    return matches.pop()


def sway(sock, *args, timeout=10):
    result = subprocess.run([RUNUSER, "-u", "owner", "--", SWAYMSG, "-s", sock, *args],
                            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout)
    return json.loads(result.stdout)


def open_settings():
    staff_socket = os.environ.get("CADUCEUS_STAFF_SOCKET", STAFF_SOCKET)
    result = subprocess.run(
        ["/usr/bin/curl", "-q", "--noproxy", "*", "-fsS", "--max-time", "10",
         "--unix-socket", staff_socket, "-X", "POST", "-H", "Content-Type: application/json",
         "--data-raw", "{}", "--write-out", "\n%{http_code}", SETTINGS_URL],
        check=True, stdout=subprocess.PIPE, timeout=11,
    )
    body, _, status = result.stdout.rpartition(b"\n")
    if not status.startswith(b"2"):
        raise RuntimeError("settings-relaunch-http-status-invalid")
    reply = json.loads(body)
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise RuntimeError("settings-relaunch-rejected")


def window_pids(sock, timeout=10):
    tree = sway(sock, "-t", "get_tree", timeout=timeout)
    if not isinstance(tree, dict):
        raise RuntimeError("settings-window-tree-invalid")
    found = set()
    pending = [tree]
    while pending:
        node = pending.pop()
        if type(node.get("pid")) is int:
            found.add(node["pid"])
        for key in ("nodes", "floating_nodes"):
            children = node.get(key, [])
            if not isinstance(children, list):
                raise RuntimeError("settings-window-tree-invalid")
            pending.extend(child for child in children if isinstance(child, dict))
    return found


def wait_for_window(sock, previous, uid):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        observed = window_pids(sock, timeout=max(0.01, min(remaining, 2))) - previous
        if observed.intersection(pid for pid, _start in candidates(uid)):
            return
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    raise RuntimeError("settings-relaunch-window-unobserved")


def stop(fd):
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    for sig, seconds in ((signal.SIGTERM, 5), (signal.SIGKILL, 1)):
        try:
            signal.pidfd_send_signal(fd, sig)
        except ProcessLookupError:
            return
        if poller.poll(seconds * 1000):
            return
    raise RuntimeError("settings-process-stop-failed")


def relaunch(uid):
    # The directory itself is the shared lock; no state file is created.
    seat = os.open(GUI, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fcntl.flock(seat, fcntl.LOCK_EX)
        for pid, start in stale_processes(uid):
            fd = os.pidfd_open(pid)
            try:
                state, current_start = process_stat(pid)
                if (state in {"Z", "X"} or start != current_start or
                        (PROC / str(pid)).stat().st_uid != uid or not settings(command(pid))):
                    raise RuntimeError("settings-process-changed")
                sock = socket_for(pid, uid)
                # Snapshot the real compositor tree before stopping the old window.
                previous = window_pids(sock)
                stop(fd)
                open_settings()
                wait_for_window(sock, previous, uid)
            finally:
                os.close(fd)
        if stale_processes(uid):
            raise RuntimeError("settings-relaunch-still-stale")
    finally:
        os.close(seat)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "apply"))
    action = parser.parse_args().action
    try:
        try:
            uid = pwd.getpwnam("owner").pw_uid
        except KeyError:
            print("current")
            return 0
        if action == "apply" and stale_processes(uid):
            relaunch(uid)
        stale = bool(stale_processes(uid))
        if action == "apply" and stale:
            raise RuntimeError("settings-relaunch-still-stale")
        print("stale" if stale else "current")
        return 0
    except (OSError, ValueError, IndexError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"settings-relaunch-failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
