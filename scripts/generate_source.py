#!/usr/bin/env python3
"""Generate or update an AltStore / iLoader compatible source.json manifest from an IPA."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import plistlib
import sys
import zipfile
from pathlib import Path
from typing import Any


def extract_ipa_metadata(ipa_path: Path) -> dict[str, Any]:
    with zipfile.ZipFile(ipa_path, "r") as zf:
        info_plist_candidates = [
            name
            for name in zf.namelist()
            if name.startswith("Payload/") and name.endswith(".app/Info.plist") and name.count("/") == 2
        ]
        if not info_plist_candidates:
            raise ValueError(f"No Payload/*.app/Info.plist found inside {ipa_path}")
        with zf.open(info_plist_candidates[0]) as fp:
            plist_data = plistlib.load(fp)

    return {
        "name": plist_data.get("CFBundleDisplayName") or plist_data.get("CFBundleName") or "ZeroStore",
        "bundleIdentifier": plist_data.get("CFBundleIdentifier", "dev.zerostore.app"),
        "version": plist_data.get("CFBundleShortVersionString", "1.0.0"),
        "buildVersion": str(plist_data.get("CFBundleVersion", "1")),
        "minOSVersion": plist_data.get("MinimumOSVersion", "16.0"),
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def update_source_manifest(
    source_path: Path,
    ipa_path: Path,
    download_url: str,
    release_notes: str,
    output_path: Path,
) -> dict[str, Any]:
    manifest = json.loads(source_path.read_text(encoding="utf-8"))
    meta = extract_ipa_metadata(ipa_path)
    file_size = ipa_path.stat().st_size
    file_sha256 = sha256_file(ipa_path)
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    version_entry = {
        "version": meta["version"],
        "buildVersion": meta["buildVersion"],
        "date": now_iso,
        "localizedDescription": release_notes,
        "downloadURL": download_url,
        "size": file_size,
        "sha256": file_sha256,
        "minOSVersion": meta["minOSVersion"],
    }

    apps = manifest.setdefault("apps", [])
    target_app = next(
        (app for app in apps if app.get("bundleIdentifier") == meta["bundleIdentifier"]),
        None,
    )
    if target_app is None:
        target_app = {
            "name": meta["name"],
            "bundleIdentifier": meta["bundleIdentifier"],
            "developerName": "ZeroStore Contributors",
            "subtitle": "Deterministic on-device iOS sideloader",
            "localizedDescription": release_notes,
            "tintColor": manifest.get("tintColor", "#0A84FF"),
            "category": "utilities",
            "versions": [],
        }
        apps.insert(0, target_app)

    versions = target_app.setdefault("versions", [])
    versions = [
        v
        for v in versions
        if not (v.get("version") == meta["version"] and v.get("buildVersion") == meta["buildVersion"])
    ]
    versions.insert(0, version_entry)
    target_app["versions"] = versions

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return version_entry


def main() -> int:
    parser = argparse.ArgumentParser(description="Update AltStore/iLoader source.json from an IPA.")
    parser.add_argument("--ipa", required=True, type=Path, help="Path to the packaged .ipa file")
    parser.add_argument("--download-url", required=True, help="Public HTTPS URL where the .ipa is hosted")
    parser.add_argument(
        "--source",
        default=Path(__file__).resolve().parents[1] / "config" / "source.json",
        type=Path,
        help="Input source.json template path",
    )
    parser.add_argument(
        "--output",
        default=Path(__file__).resolve().parents[1] / "config" / "source.json",
        type=Path,
        help="Output source.json path",
    )
    parser.add_argument(
        "--notes",
        default="Automated ZeroStore build.",
        help="Localized release description for the version entry",
    )
    args = parser.parse_args()

    if not args.ipa.is_file():
        print(f"Error: IPA not found at {args.ipa}", file=sys.stderr)
        return 1

    entry = update_source_manifest(args.source, args.ipa, args.download_url, args.notes, args.output)
    print(f"Updated {args.output}: {json.dumps(entry, indent=2)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
