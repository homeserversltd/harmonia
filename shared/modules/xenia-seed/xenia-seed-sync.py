#!/usr/bin/env python3
"""Refresh the starter files already placed on this appliance."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

DEST = "/usr/share/homeserver/xenia-seed"
CONFIG = Path("/etc/appliance/config.json")
PUBLIC = "https://api.github.com/repos/homeserversltd/xenia-hello-world-example/releases/latest"
MIRROR = "https://git.home.arpa/api/v1/repos/HOMESERVERSLTD/cartridge-test/releases/latest"
ARCHIVE = "xenia-seed.tar.gz"
MIB = 1024 * 1024


def born(dest):
    try:
        identity = dest.lstat()
        if stat.S_ISDIR(identity.st_mode) and stat.S_ISREG((dest / "manifest.json").lstat().st_mode):
            return identity.st_dev, identity.st_ino
    except FileNotFoundError:
        pass
    raise ValueError(f"starter directory or regular manifest missing: {dest}; nothing changed")


def directory(path):
    return not path.is_symlink() and path.is_dir()


def object_json(data):
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def source_sha(value):
    if isinstance(value, str) and len(value) == 40 and all(c in "0123456789abcdefABCDEF" for c in value):
        return value.lower()
    return None


def manifest_sha(root):
    return source_sha(object_json((root / "manifest.json").read_bytes()).get("source_sha"))


def authority(url):
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise ValueError("credentials are not allowed in release URLs")
    return parts.scheme, parts.netloc.lower()


class ReleaseRedirect(HTTPRedirectHandler):
    def __init__(self, allowed):
        self.allowed = allowed

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if authority(newurl) not in self.allowed:
            raise ValueError("release redirect left its allowed origin")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class ReleaseSource:
    def __init__(self, url, allowed):
        self.url = url
        self.allowed = allowed
        self.opener = build_opener(ReleaseRedirect(allowed))

    def open(self, url):
        if not isinstance(url, str) or authority(url) not in self.allowed:
            raise ValueError("release asset URL left its allowed origin")
        request = Request(url, headers={"User-Agent": "homeserver-tab-seed/1"})
        return self.opener.open(request, timeout=20)

    def read(self, url, limit):
        with self.open(url) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("release response exceeds its size limit")
        return data

    def latest(self):
        return object_json(self.read(self.url, 2 * MIB))


def mirror_declared():
    try:
        config = object_json(CONFIG.read_bytes())
    except (OSError, ValueError):
        return False
    # A household Forgejo setting is not a release-mirror declaration.
    return any(config.get(key) in ("git.home.arpa", "https://git.home.arpa", "https://git.home.arpa/")
               for key in ("release_mirror", "lab_host"))


def release():
    override = os.environ.get("XENIA_SEED_RELEASE_URL")
    if override:
        origin = authority(override)
        if origin[0] != "https" and not (origin[0] == "http" and urlsplit(override).hostname == "127.0.0.1"):
            raise ValueError("release override must use HTTPS or scratch IPv4 loopback HTTP")
        source = ReleaseSource(override, {origin})
        return source, source.latest()
    source = ReleaseSource(PUBLIC, {authority(PUBLIC), ("https", "github.com"),
                                    ("https", "release-assets.githubusercontent.com"),
                                    ("https", "objects.githubusercontent.com")})
    try:
        return source, source.latest()
    except OSError as error:
        if (isinstance(error, HTTPError) and error.code != 404) or not mirror_declared():
            raise
    source = ReleaseSource(MIRROR, {authority(MIRROR)})
    return source, source.latest()


def asset(metadata, name):
    assets = metadata.get("assets")
    matches = [row.get("browser_download_url") for row in assets
               if isinstance(row, dict) and row.get("name") == name] if isinstance(assets, list) else []
    if len(matches) != 1 or not matches[0]:
        raise ValueError(f"latest release does not identify exactly one {name} asset")
    return matches[0]


def download(source, metadata, archive):
    checksum_url = asset(metadata, ARCHIVE + ".sha256")
    archive_url = asset(metadata, ARCHIVE)
    words = source.read(checksum_url, 4096).decode("ascii").split()
    if (len(words) not in (1, 2) or len(words[0]) != 64
            or any(c not in "0123456789abcdefABCDEF" for c in words[0])
            or (len(words) == 2 and words[1].lstrip("*") != ARCHIVE)):
        raise ValueError("invalid starter archive checksum file")
    digest = hashlib.sha256()
    total = 0
    with source.open(archive_url) as stream, archive.open("xb") as out:
        while chunk := stream.read(MIB):
            total += len(chunk)
            if total > 512 * MIB:
                raise ValueError("starter archive exceeds its download limit")
            digest.update(chunk)
            out.write(chunk)
    if digest.hexdigest() != words[0].lower():
        raise ValueError("starter archive SHA-256 mismatch; nothing changed")


def extract(archive_path, staged):
    with tarfile.open(archive_path, "r:gz") as archive:
        total = 0
        for count, member in enumerate(archive, 1):
            name = PurePosixPath(member.name)
            total += member.size
            if member.size < 0 or total > 2048 * MIB or count > 100_000:
                raise ValueError("starter archive exceeds its extraction limit")
            # The producer emits only regular files and directories; no links are needed.
            if (name.is_absolute() or ".." in name.parts
                    or not (member.isdir() or member.isreg()) or member.issparse()):
                raise ValueError("unsafe path or file type in starter archive")
            if hasattr(tarfile, "data_filter"):
                archive.extract(member, staged, set_attrs=False, filter="data")
            else:
                archive.extract(member, staged, set_attrs=False)


def normalize(root):
    for parent, _, files in os.walk(root):
        for path, mode in [(Path(parent), 0o755), *((Path(parent, file), 0o644) for file in files)]:
            if os.geteuid() == 0:
                os.chown(path, 0, 0, follow_symlinks=False)
            path.chmod(mode)


def exchange(staged, dest):
    # Two independent renames leave a gap in which readers see no seed.
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError:
        raise OSError("atomic directory exchange is unavailable") from None
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    at_fdcwd, rename_exchange = -100, 2
    if rename(at_fdcwd, os.fsencode(staged), at_fdcwd, os.fsencode(dest), rename_exchange) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))


def apply(dest, identity, source, metadata, sha, current):
    with tempfile.TemporaryDirectory(prefix=f".{dest.name}-", dir=dest.parent) as tmp:
        scratch = Path(tmp)
        archive = scratch / ARCHIVE
        download(source, metadata, archive)
        staged = scratch / "seed"
        staged.mkdir()
        extract(archive, staged)
        born(staged)
        if manifest_sha(staged) != sha or not all(directory(staged / name) for name in ("template", "vendor")):
            raise ValueError("starter archive is incomplete or does not match the release commit")
        if current:
            return
        normalize(staged)
        if born(dest) != identity:
            raise ValueError("starter directory changed while preparing the update")
        exchange(staged, dest)
        # The temporary directory now contains the old tree and cleans it on exit.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "apply"))
    args = parser.parse_args()
    dest = Path(os.environ.get("XENIA_SEED_DEST", DEST)).absolute()
    try:
        identity = born(dest)
        source, metadata = release()
        tag = metadata.get("tag_name")
        sha = source_sha(metadata.get("target_commitish"))
        if sha is None and isinstance(tag, str) and tag.startswith("sha-"):
            sha = source_sha(tag[4:])
        if sha is None:
            raise ValueError("latest release does not identify a source commit")
        try:
            installed = manifest_sha(dest)
        except ValueError:
            installed = None
        current = installed == sha and all(directory(dest / name) for name in ("template", "vendor"))
        if args.action == "check":
            print("current" if current else "different")
            return 0 if current else 1
        apply(dest, identity, source, metadata, sha, current)
        return 0
    except (OSError, ValueError, tarfile.TarError, EOFError) as error:
        # Do not include full external URLs (redirects may carry signed query strings).
        if isinstance(error, HTTPError):
            detail = f"HTTP {error.code} from the release source"
        elif isinstance(error, URLError):
            detail = "release source unreachable"
        elif isinstance(error, OSError):
            detail = error.strerror or str(error)
        else:
            detail = str(error)
        parser.exit(1, f"starter files update failed: {detail}\n")


if __name__ == "__main__":
    raise SystemExit(main())
