#!/usr/bin/env python3
"""Build architecture-independent Debian packages on Ubuntu or macOS."""
import gzip
import io
from pathlib import Path, PurePosixPath
import tarfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "bms" / "VERSION.txt").read_text().strip()
CORE = "bms-server"
SHARE = "usr/share/bms/"


def archive(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        directories = {parent for path in files for parent in PurePosixPath(path).parents}
        for directory in sorted(directories, key=lambda path: (len(path.parts), str(path))):
            info = tarfile.TarInfo("./" if directory == PurePosixPath(".") else "./" + str(directory) + "/")
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            tar.addfile(info)
        for path, (contents, mode) in sorted(files.items()):
            info = tarfile.TarInfo("./" + path)
            info.mode = mode
            info.size = len(contents)
            tar.addfile(info, io.BytesIO(contents))
    return gzip.compress(stream.getvalue(), mtime=0)


def ar_member(name, data):
    header = f"{name:16}{0:<12}{0:<6}{0:<6}{'100644':8}{len(data):<10}`\n"
    return header.encode("ascii") + data + (b"\n" if len(data) % 2 else b"")


def stage(folder, prefix):
    return {prefix + str(path.relative_to(folder)): (path.read_bytes(), 0o644)
            for path in folder.rglob("*") if path.is_file() and path.suffix in {".py", ".html", ".js", ".css", ".json", ".txt"}}


def install_script(body):
    return ("#!/bin/sh\nset -eu\n" + body + "\nexit 0\n").encode(), 0o755


def package(name, description, depends, files, scripts=None):
    control = (f"Package: {name}\nVersion: {VERSION}\nArchitecture: all\nSection: web\nPriority: optional\n"
               f"Maintainer: Building Management System <root@localhost>\nDepends: {depends}\nDescription: {description}\n")
    metadata = {"control": (control.encode(), 0o644), **(scripts or {})}
    output = ROOT / "dist" / f"{name}_{VERSION}_all.deb"
    output.write_bytes(b"!<arch>\n" + ar_member("debian-binary", b"2.0\n") +
                       ar_member("control.tar.gz", archive(metadata)) + ar_member("data.tar.gz", archive(files)))
    print(output)


def main():
    (ROOT / "dist").mkdir(exist_ok=True)
    core_files = stage(ROOT / "bms", SHARE)
    for name, destination in {
        "bms.service": "lib/systemd/system/bms.service",
        "server.env.example": SHARE + "examples/server.env",
        "Caddyfile.example": SHARE + "examples/Caddyfile",
    }.items():
        core_files[destination] = ((ROOT / "packaging" / name).read_bytes(), 0o644)
    core_files["usr/share/doc/bms-server/README.md"] = ((ROOT / "README.md").read_bytes(), 0o644)
    core_files["usr/share/doc/bms-server/LOCAL_CERTIFICATES.md"] = (
        (ROOT / "docs/LOCAL_CERTIFICATES.md").read_bytes(), 0o644)
    core_files[SHARE + "migrate_panasonic.py"] = ((ROOT / "scripts/migrate_panasonic.py").read_bytes(), 0o644)
    core_files["usr/share/doc/bms-server/PANASONIC_MIGRATION.md"] = (
        (ROOT / "scripts/PANASONIC_MIGRATION.md").read_bytes(), 0o644)
    package(CORE, "Building Management System cloud server", "python3 (>= 3.10), python3-venv, adduser, tzdata",
            core_files, {
                "postinst": install_script("""
if [ "$1" = configure ]; then
    if ! getent passwd bms >/dev/null; then
        adduser --system --group --home /var/lib/bms --no-create-home bms
    fi
    install -d -m 0700 -o bms -g bms /var/lib/bms
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        if systemctl is-active --quiet bms.service; then
            deb-systemd-invoke restart bms.service
        fi
    fi
fi"""),
                "prerm": install_script("""
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    deb-systemd-invoke stop bms.service || true
fi"""),
                "postrm": install_script("""
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi"""),
            })
    for module, title in (("district", "District heating equipment adapter"), ("panasonic", "Panasonic CZ25 equipment adapter")):
        package("bms-" + module, title, f"{CORE} (>= {VERSION}), {CORE} (<< 1.0)",
                stage(ROOT / "modules" / module, SHARE + "modules/" + module + "/"))
    package("bms-widget-energy", "Electricity consumption and price widgets", f"{CORE} (>= {VERSION}), {CORE} (<< 1.0)",
            {SHARE + "widget-modules/energy.json": ((ROOT / "modules/energy/widgets.json").read_bytes(), 0o644)})


if __name__ == "__main__":
    main()
