#!/usr/bin/env python3
"""Keep the born Caduceus venv staff import path current."""
import argparse
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED = b"/usr/local/sbin\n"


def target():
    venv = Path(os.environ.get("CADUCEUS_STAFF_VENV", "/var/lib/caduceus/venv")).resolve(strict=True)
    python = venv / "bin/python"
    if not (venv / "pyvenv.cfg").is_file() or not python.is_file():
        raise RuntimeError("caduceus-staff-venv-or-python-absent")
    # Do not let site execute the .pth file that we are about to inspect.
    # With -S, Python before 3.14 needs the venv prefix supplied explicitly.
    result = subprocess.run(
        [str(python), "-I", "-S", "-c",
         'import sys, sysconfig; print(sysconfig.get_path("purelib", "venv", '
         '{"base": sys.argv[1], "platbase": sys.argv[1]}))', str(venv)],
        check=True, capture_output=True, text=True, timeout=5,
    )
    purelib = Path(result.stdout.rstrip("\n"))
    if not purelib.is_absolute():
        raise RuntimeError("caduceus-staff-purelib-not-absolute")
    purelib = purelib.resolve(strict=True)
    if purelib == venv or not purelib.is_relative_to(venv) or not purelib.is_dir():
        raise RuntimeError("caduceus-staff-purelib-not-in-venv")
    return purelib / "caduceus-staff.pth"


def open_regular(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError("staff-path-not-regular")
        return fd
    except BaseException:
        os.close(fd)
        raise


def current(path):
    try:
        fd = open_regular(path, os.O_RDONLY)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, "rb") as stream:
        return stream.read(len(EXPECTED) + 1) == EXPECTED


def replace_path(path):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(EXPECTED)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
            try:
                if not stat.S_ISREG(path.lstat().st_mode):
                    raise RuntimeError("staff-path-not-regular")
            except FileNotFoundError:
                pass
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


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
            replace_path(path)
        if not current(path):
            raise RuntimeError("staff-path-not-current")
        return 0
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"staff-path-failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
