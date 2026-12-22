#!/usr/bin/env python3
"""Writes latest.json, the manifest that Veil's in-app updater reads from the latest GitHub release.

    python3 app/tools/make-latest-json.py --version 1.0.0-beta.2 \
        --sig dist/Veil.app.tar.gz.sig [--notes-file notes.md | --notes "text"] [--out dist/latest.json]

That writes the darwin-aarch64 platform (Apple Silicon). The packages of the other systems are added to the
file of the same release later:

    python3 app/tools/make-latest-json.py --version 1.0.0-beta.2 --base dist/latest.json \
        --package windows-x86_64-nsis=dist/Veil-windows-x64-setup.exe.sig [--package ...] --out dist/latest.json

A signature must be the .sig that `cargo tauri signer sign --app-version <version>` wrote for the
package (the .sig's name without ".sig"): the app requires the signed version to match the announced one.
`--self-test` checks this script on sample data in a temporary folder.
"""

import argparse
import base64
import binascii
import datetime
import json
import os
import re
import sys
import tempfile

REPO = "orioshavfx/Veil"
ASSET = "Veil.app.tar.gz"
PLATFORM = "darwin-aarch64"
# What the updater of an installed Veil looks for, by the package it was installed from.
OTHER_PLATFORMS = ("windows-x86_64-nsis", "linux-x86_64-deb", "linux-x86_64-appimage")
# semver 2.0 (no leading "v"); build metadata is not allowed in a release version here.
SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?$"
)


class InputError(Exception):
    pass


def normalize_version(raw):
    v = raw.strip()
    if v.startswith("v"):
        v = v[1:]
    if not SEMVER.match(v):
        raise InputError(f"not a release version (semver, like 1.0.0 or 1.0.0-beta.2): {raw!r}")
    return v


def check_signature(sig, version, asset=ASSET):
    """`sig` is the .sig file content: base64 of a minisign signature box."""
    sig = sig.strip()
    if not sig:
        raise InputError("the signature file is empty")
    try:
        box = base64.b64decode(sig, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as e:
        raise InputError(f"the signature is not the base64 text of a .sig file: {e}") from None
    lines = box.splitlines()
    if len(lines) < 4 or not lines[0].startswith("untrusted comment:") or not lines[2].startswith("trusted comment:"):
        raise InputError("the signature is not a minisign signature box")
    fields = dict(f.split(":", 1) for f in lines[2][len("trusted comment:"):].strip().split("\t") if ":" in f)
    if fields.get("file") not in (None, asset):
        raise InputError(f"the signature is for {fields['file']!r}, not {asset}")
    signed = fields.get("version")
    if signed is None:
        raise InputError("the signature carries no version: sign with `cargo tauri signer sign --app-version <version>`")
    if signed.lstrip("v") != version:
        raise InputError(f"the signature is for version {signed}, not {version}")
    return sig


def build(version, sig, notes, pub_date=None):
    version = normalize_version(version)
    sig = check_signature(sig, version)
    if pub_date is None:
        pub_date = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    return {
        "version": version,
        "notes": notes.strip(),
        "pub_date": pub_date.isoformat().replace("+00:00", "Z"),
        "platforms": {
            PLATFORM: {
                "signature": sig,
                "url": f"https://github.com/{REPO}/releases/download/v{version}/{ASSET}",
            }
        },
    }


def add_packages(doc, version, packages):
    """Adds `packages` ((platform, asset, signature)) to the manifest of the same version."""
    version = normalize_version(version)
    if doc.get("version") != version or not isinstance(doc.get("platforms"), dict):
        raise InputError(f"the base file is for version {doc.get('version')}, not {version}")
    platforms = dict(doc["platforms"])
    for platform, asset, sig in packages:
        if platform not in OTHER_PLATFORMS:
            raise InputError(f"unknown platform {platform!r} (one of {', '.join(OTHER_PLATFORMS)})")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", asset):
            raise InputError(f"unexpected package name {asset!r}")
        platforms[platform] = {
            "signature": check_signature(sig, version, asset),
            "url": f"https://github.com/{REPO}/releases/download/v{version}/{asset}",
        }
    return {**doc, "platforms": platforms}


def read_package(arg):
    """`PLATFORM=PATH.sig` as (platform, asset name, signature)."""
    platform, _, path = arg.partition("=")
    if not path.endswith(".sig"):
        raise InputError(f"--package takes PLATFORM=PATH.sig, not {arg!r}")
    with open(path, encoding="utf-8") as f:
        return platform, os.path.basename(path)[: -len(".sig")], f.read()


def main(argv):
    p = argparse.ArgumentParser(description="Write latest.json for Veil's in-app updater.")
    p.add_argument("--version")
    p.add_argument("--sig", help="path of Veil.app.tar.gz.sig")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--notes", default="")
    g.add_argument("--notes-file")
    p.add_argument("--base", help="latest.json of the same version, to add packages to")
    p.add_argument("--package", action="append", default=[], metavar="PLATFORM=PATH.sig")
    p.add_argument("--out", default="dist/latest.json")
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.version or bool(a.sig) == bool(a.base) or bool(a.base) != bool(a.package):
        p.error("--version and either --sig, or --base with --package, are required")
    try:
        if a.base:
            with open(a.base, encoding="utf-8") as f:
                base = json.load(f)
            doc = add_packages(base, a.version, [read_package(x) for x in a.package])
        else:
            with open(a.sig, encoding="utf-8") as f:
                sig = f.read()
            notes = a.notes
            if a.notes_file:
                with open(a.notes_file, encoding="utf-8") as f:
                    notes = f.read()
            doc = build(a.version, sig, notes)
    except (InputError, OSError, ValueError) as e:
        print(f"make-latest-json: {e}", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    print(f"{a.out}: version {doc['version']}, {', '.join(doc['platforms'])}")
    return 0


def _sample_sig(version, file=ASSET):
    """A signature box of the right shape (not a real signature: only the format is checked here)."""
    trusted = f"timestamp:1794600000\tfile:{file}" + (f"\tversion:{version}" if version else "")
    box = (
        "untrusted comment: signature from tauri secret key\n"
        "RUTest0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000=\n"
        f"trusted comment: {trusted}\n"
        "GlobalTest000000000000000000000000000000000000000000000000000000000000000000000000000000000==\n"
    )
    return base64.b64encode(box.encode()).decode()


def self_test():
    def fails(fn, *args):
        try:
            fn(*args)
        except InputError:
            return True
        return False

    when = datetime.datetime(2026, 11, 14, 12, 0, 0, tzinfo=datetime.timezone.utc)
    d = build("v1.0.0-beta.2", _sample_sig("1.0.0-beta.2"), " Fixes\n", when)
    assert d["version"] == "1.0.0-beta.2", d
    assert d["notes"] == "Fixes"
    assert d["pub_date"] == "2026-11-14T12:00:00Z"
    plat = d["platforms"][PLATFORM]
    assert plat["url"] == "https://github.com/orioshavfx/Veil/releases/download/v1.0.0-beta.2/Veil.app.tar.gz", plat
    assert plat["signature"] == _sample_sig("1.0.0-beta.2")
    assert list(d["platforms"]) == [PLATFORM]
    # Input checks.
    assert fails(normalize_version, "1.0")
    assert fails(normalize_version, "1.0.0+build")
    assert fails(normalize_version, "01.0.0")
    assert normalize_version("1.0.0") == "1.0.0"
    assert fails(build, "1.0.0", "", "")
    assert fails(build, "1.0.0", "not base64!", "")
    assert fails(build, "1.0.0", base64.b64encode(b"hello").decode(), "")
    assert fails(build, "1.0.0", _sample_sig("0.9.0"), ""), "version mismatch"
    assert fails(build, "1.0.0", _sample_sig(None), ""), "unversioned signature"
    assert fails(build, "1.0.0", _sample_sig("1.0.0", file="Other.tar.gz"), "")
    # The file round trip through main().
    with tempfile.TemporaryDirectory() as tmp:
        sig = os.path.join(tmp, "Veil.app.tar.gz.sig")
        with open(sig, "w") as f:
            f.write(_sample_sig("1.2.3") + "\n")
        out = os.path.join(tmp, "dist", "latest.json")
        assert main(["--version", "1.2.3", "--sig", sig, "--notes", "n", "--out", out]) == 0
        with open(out) as f:
            back = json.load(f)
        assert back["platforms"][PLATFORM]["signature"] == _sample_sig("1.2.3")
        assert back["version"] == "1.2.3"
        datetime.datetime.fromisoformat(back["pub_date"].replace("Z", "+00:00"))
        assert main(["--version", "1.2.4", "--sig", sig, "--out", out]) == 1
        assert main(["--version", "1.2.3", "--sig", os.path.join(tmp, "missing.sig"), "--out", out]) == 1
        # The other systems' packages join the same file; what is there stays.
        setup = "Veil-windows-x64-setup.exe"
        setup_sig = os.path.join(tmp, setup + ".sig")
        with open(setup_sig, "w") as f:
            f.write(_sample_sig("1.2.3", file=setup))
        add = ["--version", "1.2.3", "--base", out, "--package", f"windows-x86_64-nsis={setup_sig}", "--out", out]
        assert main(add) == 0
        with open(out) as f:
            both = json.load(f)
        assert both["platforms"][PLATFORM] == back["platforms"][PLATFORM]
        assert both["platforms"]["windows-x86_64-nsis"]["url"].endswith(f"/v1.2.3/{setup}")
        assert {k: v for k, v in both.items() if k != "platforms"} == {k: v for k, v in back.items() if k != "platforms"}
        assert main([x.replace("1.2.3", "1.2.4") for x in add[:2]] + add[2:]) == 1, "another version"
        assert main([x.replace("windows-x86_64-nsis", "windows-arm") for x in add]) == 1, "unknown platform"
        with open(setup_sig, "w") as f:
            f.write(_sample_sig("1.2.3", file="Other.exe"))
        assert main(add) == 1, "a signature of another file"
    print("make-latest-json: self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
