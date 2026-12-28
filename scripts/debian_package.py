#!/usr/bin/env python3
"""Repackage a Linux glibc release archive as a .deb, without compiling anything.

    python3 scripts/debian_package.py --archive ergo-x86_64-unknown-linux-gnu.tar.gz --output DIR

The package holds the archive's own executables. It is written with the standard
library, so any platform builds the same package from the same archive.
"""

import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import re
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "ergo-node"
ARCHITECTURES = {"x86_64-unknown-linux-gnu": "amd64", "aarch64-unknown-linux-gnu": "arm64"}
EXECUTABLES = ("ergo-node", "ergo-wallet", "ergo-walletd")
UNITS = ("ergo-node.service", "ergo-walletd.service")
# The postinst script copies this to /etc/ergo-node when there is no configuration yet.
TEMPLATE = "usr/share/ergo-node/node.toml"
CONFFILE = "etc/needrestart/conf.d/ergo-node.conf"
DOCS = f"usr/share/doc/{PACKAGE}"
# The version that the documentation promises; Debian 12 and Ubuntu 22.04 have a
# newer one. The build machines are newer still, so nothing else notices when a
# program outgrows it.
OLDEST_GLIBC = (2, 34)
CONTROL = """\
Package: {package}
Version: {version}
Architecture: {architecture}
Maintainer: Ergo Rust node maintainers <https://github.com/arkadianet/ergo/issues>
Installed-Size: {installed_size}
Depends: libc6 (>= {glibc}), libgcc-s1
Recommends: systemd
Section: net
Priority: optional
Homepage: https://github.com/arkadianet/ergo
Description: independent Ergo node written in Rust
 A full node for the Ergo blockchain with a REST API and an operator dashboard,
 the ergo-wallet command line tool, and the ergo-walletd wallet daemon.
 .
 This is pre-1.0 alpha software. Read the compatibility notes in
 /usr/share/doc/ergo-node/docs/compatibility.md before relying on it.
"""


def deb_name(version, architecture):
    return f"{PACKAGE}_{version}_{architecture}.deb"


def debian_version(version):
    """A tilde makes dpkg sort a prerelease before its release."""
    return version.replace("-", "~", 1)


def required_glibc(binaries):
    """The newest glibc symbol version that any executable names."""
    data = b"\n".join(binaries)
    versions = {tuple(map(int, match)) for match in re.findall(rb"GLIBC_(\d+)\.(\d+)", data)}
    if not versions:
        raise ValueError("executables name no glibc version")
    needed, oldest = (".".join(map(str, version)) for version in (max(versions), OLDEST_GLIBC))
    # Markers such as GLIBC_ABI_DT_RELR carry no number; the first came with 2.36.
    marker = re.search(rb"GLIBC_ABI_\w+", data)
    if marker or max(versions) > OLDEST_GLIBC:
        raise ValueError(f"executables need glibc {marker[0].decode() if marker else needed}, "
                         f"newer than the documented {oldest}")
    return needed


def packaged_unit(text):
    """The archive installs into /usr/local/bin by hand; a package owns /usr/bin."""
    if "ExecStart=/usr/local/bin/" not in text:
        raise ValueError("systemd unit no longer starts /usr/local/bin; update the package layout")
    return text.replace("/usr/local/bin/", "/usr/bin/")


def tarball(files, timestamp):
    """A root-owned tar.xz of {path: (bytes, mode)}, parent directories included."""
    directories = {parent.as_posix() for name in files for parent in PurePosixPath(name).parents}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as bundle:
        for name in sorted(directories | set(files)):
            member = tarfile.TarInfo("./" if name == "." else f"./{name}")
            member.mtime = timestamp
            member.uname = member.gname = "root"
            if name in files:
                data, member.mode = files[name]
                member.size = len(data)
                bundle.addfile(member, io.BytesIO(data))
            else:
                member.type = tarfile.DIRTYPE
                member.mode = 0o755
                bundle.addfile(member)
    return lzma.compress(raw.getvalue())


def ar(members, timestamp):
    result = b"!<arch>\n"
    for name, data in members:
        result += f"{name:<16}{timestamp:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n".encode()
        result += data + b"\n" * (len(data) % 2)
    return result


def read_ar(data):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not a Debian package")
    members, offset = [], 8
    while offset < len(data):
        header = data[offset:offset + 60]
        if len(header) != 60 or header[58:] != b"`\n":
            raise ValueError("damaged Debian package")
        size = int(header[48:58])
        members.append((header[:16].decode().strip(), data[offset + 60:offset + 60 + size]))
        offset += 60 + size + size % 2
    if [name for name, _ in members] != ["debian-binary", "control.tar.xz", "data.tar.xz"]:
        raise ValueError("unexpected Debian package members")
    return dict(members)


def build(archive, output, *, root=ROOT):
    """Write the package beside `output` and return its path."""
    with tarfile.open(archive, "r:gz") as bundle:
        members = [member for member in bundle if member.isfile()]
        timestamp = max(member.mtime for member in members)
        contents = {member.name: bundle.extractfile(member).read() for member in members}
    info = json.loads(contents["release-info.json"])
    if info["target"] not in ARCHITECTURES:
        raise ValueError(f"no Debian package for {info['target']}")
    files = {}
    for name in EXECUTABLES:
        data = contents.pop(name)
        if hashlib.sha256(data).hexdigest() != info["executables"][name]["sha256"]:
            raise ValueError(f"executable sha256 mismatch: {name}")
        files[f"usr/bin/{name}"] = (data, 0o755)
    for name in UNITS:
        unit = packaged_unit(contents[f"deploy/{name}"].decode())
        files[f"usr/lib/systemd/system/{name}"] = (unit.encode(), 0o644)
    files[TEMPLATE] = (contents["config/ergo-node.toml"], 0o644)
    files[CONFFILE] = ((root / "scripts/debian/needrestart.conf").read_bytes(), 0o644)
    # The archive's documents link to each other, so they keep their layout. The
    # Dockerfile packages programs that lie beside it, which a package does not have.
    contents.pop("Dockerfile")
    files.update({f"{DOCS}/{name}": (data, 0o644) for name, data in contents.items()})
    files[f"{DOCS}/copyright"] = ((root / "scripts/debian/copyright").read_bytes(), 0o644)
    architecture = ARCHITECTURES[info["target"]]
    control = CONTROL.format(
        package=PACKAGE, version=debian_version(info["version"]), architecture=architecture,
        installed_size=sum(len(data) + 1023 for data, _ in files.values()) // 1024,
        glibc=required_glibc(files[f"usr/bin/{name}"][0] for name in EXECUTABLES))
    scripts = {name: ((root / "scripts/debian" / name).read_bytes(), 0o755)
               for name in ("postinst", "prerm", "postrm")}
    digests = "".join(f"{hashlib.md5(data, usedforsecurity=False).hexdigest()}  {name}\n"
                      for name, (data, _) in sorted(files.items()) if name != CONFFILE)
    path = output / deb_name(info["version"], architecture)
    path.write_bytes(ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", tarball({
            "control": (control.encode(), 0o644), "conffiles": (f"/{CONFFILE}\n".encode(), 0o644),
            "md5sums": (digests.encode(), 0o644), **scripts}, timestamp)),
        ("data.tar.xz", tarball(files, timestamp)),
    ], timestamp))
    return path


def packaged_executables(path):
    """SHA-256 of each executable that the package installs."""
    data = read_ar(path.read_bytes())["data.tar.xz"]
    hashes = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as bundle:
        for member in bundle:
            if member.isfile() and member.name.startswith("./usr/bin/"):
                name = member.name.removeprefix("./usr/bin/")
                hashes[name] = {"sha256": hashlib.file_digest(bundle.extractfile(member), "sha256").hexdigest()}
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    print(build(args.archive, args.output))


if __name__ == "__main__":
    main()
