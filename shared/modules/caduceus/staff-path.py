#!/usr/bin/env python3
"""Keep the born Caduceus venv staff import path current."""
import argparse
import os
import stat
import sys
from pathlib import Path

EXPECTED = b"/usr/local/sbin\n"


def target():
    venv = Path(os.environ.get("CADUCEUS_STAFF_VENV", "/var/lib/caduceus/venv"))
    roots = sorted(path for path in venv.glob("lib/python*/site-packages") if path.is_dir())
    if len(roots) != 1:
        raise RuntimeError("caduceus-staff-site-packages-not-unique-or-absent")
    return roots[0] / "caduceus-staff.pth"


def open_regular(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError("staff-path-not-regular")
        return fd
    except BaseException:
        os.close(fd)
        raise


def current(path):
    with os.fdopen(open_regular(path, os.O_RDONLY), "rb") as stream:
        return stream.read() == EXPECTED


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "apply"])
    action = parser.parse_args().action
    try:
        path = target()
        settled = current(path)
        if action == "check":
            print("current" if settled else "different")
            return 0 if settled else 1
        if not settled:
            with os.fdopen(open_regular(path, os.O_WRONLY), "wb") as stream:
                os.ftruncate(stream.fileno(), 0)
                stream.write(EXPECTED)
        if not current(path):
            raise RuntimeError("staff-path-not-current")
        return 0
    except (OSError, RuntimeError) as error:
        print(f"staff-path-failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
