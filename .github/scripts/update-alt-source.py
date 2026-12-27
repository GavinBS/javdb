import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import subprocess
import tempfile
import zipfile


UPSTREAM = "bdvajstudio/javdb"
SOURCE_PATH = Path("alt.json")
STANDARD_ENTITLEMENTS = {
    "application-identifier",
    "com.apple.developer.team-identifier",
}


def bundle_entitlements(archive, info_path, info, temp_dir):
    executable = temp_dir / "app-executable"
    executable.write_bytes(archive.read(str(info_path.parent / info["CFBundleExecutable"])))
    ldid = os.environ.get("LDID_PATH")
    command = [ldid, "-e"] if ldid else ["codesign", "-d", "--entitlements", "-"]
    result = subprocess.run(
        [*command, str(executable)],
        capture_output=True,
        env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode:
        # Official releases may ship an unsigned executable for AltStore to sign.
        unsigned = b"requre a signed binary" if ldid else b"code object is not signed at all"
        if unsigned in result.stderr:
            return set()
        raise RuntimeError(result.stderr.decode(errors="replace").strip())
    if not ldid:
        return set(plistlib.loads(result.stdout)) if result.stdout else set()

    # ldid prints a separate XML property list for each signed architecture.
    closing_tag = b"</plist>"
    slices = result.stdout.split(closing_tag)
    if slices.pop().strip():
        raise ValueError("Unexpected entitlement output from ldid.")
    return set().union(*(plistlib.loads(part.strip() + closing_tag) for part in slices))


def read_ipa(package, temp_dir):
    with zipfile.ZipFile(package) as archive:
        info_paths = [
            PurePosixPath(name)
            for name in archive.namelist()
            if name.startswith("Payload/") and name.endswith(".app/Info.plist")
        ]
        main_info_path, = [path for path in info_paths if len(path.parts) == 3]
        extension_info_paths = [
            PurePosixPath(name)
            for name in archive.namelist()
            if name.startswith(f"{main_info_path.parent}/") and name.endswith(".appex/Info.plist")
        ]
        app_info = plistlib.loads(archive.read(str(main_info_path)))
        entitlements = bundle_entitlements(archive, main_info_path, app_info, temp_dir)
        privacy = {}
        for path in [*extension_info_paths, main_info_path]:
            info = plistlib.loads(archive.read(str(path)))
            if path != main_info_path:
                entitlements.update(bundle_entitlements(archive, path, info, temp_dir))
            privacy.update({
                key: value if value.isascii() else "See the permission prompt in JavDB for details."
                for key, value in info.items()
                if key.endswith("UsageDescription") and isinstance(value, str)
            })
    permissions = {
        "entitlements": sorted(entitlements - STANDARD_ENTITLEMENTS),
        "privacy": dict(sorted(privacy.items())),
    }
    return app_info, permissions


def latest_ios_release():
    releases = json.loads(subprocess.check_output([
        "gh", "api", f"repos/{UPSTREAM}/releases?per_page=20",
    ]))
    stable_releases = [release for release in releases if not release["draft"] and not release["prerelease"]]
    for release in sorted(stable_releases, key=lambda entry: entry["published_at"], reverse=True):
        assets = [
            asset for asset in release["assets"]
            if asset["state"] == "uploaded" and asset["name"].lower().endswith(".ipa")
        ]
        if assets:
            return release, max(assets, key=lambda entry: (entry["updated_at"], entry["id"]))
    raise RuntimeError("No recent stable release contains an iOS package.")


def main():
    source = json.loads(SOURCE_PATH.read_text(encoding="utf-8"))
    app, = source["apps"]
    release, asset = latest_ios_release()
    current_version = next(iter(app.get("versions", [])), {})
    if current_version.get("date", "") > release["published_at"]:
        print("Upstream has no IPA as recent as the one already listed. Keeping the current source.")
        return
    download_url = asset["browser_download_url"]
    if not download_url.startswith(f"https://github.com/{UPSTREAM}/releases/download/"):
        raise ValueError(f"Unexpected upstream IPA URL: {download_url}")
    expected_digest = asset.get("digest")
    if (
        expected_digest
        and expected_digest == f"sha256:{current_version.get('sha256')}"
        and download_url == current_version.get("downloadURL")
        and os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
    ):
        print(f"Source already lists {asset['name']}.")
        return

    with tempfile.TemporaryDirectory() as directory:
        temp_dir = Path(directory)
        package = temp_dir / "release.ipa"
        subprocess.run([
            "curl", "--fail", "--silent", "--show-error", "--location",
            "--retry", "3", "--max-time", "180", "--proto", "=https",
            "--proto-redir", "=https", "--output", str(package), download_url,
        ], check=True)

        size = package.stat().st_size
        hasher = hashlib.sha256()
        with package.open("rb") as contents:
            for chunk in iter(lambda: contents.read(1024 * 1024), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
        if size != asset["size"] or (expected_digest and expected_digest != f"sha256:{digest}"):
            raise ValueError("Downloaded IPA does not match the upstream asset metadata.")
        info, permissions = read_ipa(package, temp_dir)

    version = {
        "version": str(info["CFBundleShortVersionString"]),
        "buildVersion": str(info["CFBundleVersion"]),
        "date": release["published_at"],
        "downloadURL": download_url,
        "size": size,
        "sha256": digest,
    }
    if info.get("MinimumOSVersion"):
        version["minOSVersion"] = info["MinimumOSVersion"]
    notes = (release.get("body") or "").strip()
    version["localizedDescription"] = (
        notes if notes and notes.isascii() else f"See the official release notes at {release['html_url']}"
    )

    for key in ("version", "versionDate", "versionDescription", "downloadURL", "size"):
        app.pop(key, None)
    app["bundleIdentifier"] = info["CFBundleIdentifier"]
    app["versions"] = [version]
    app["appPermissions"] = permissions
    SOURCE_PATH.write_text(json.dumps(source, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Published metadata for {asset['name']} (app version {version['version']}).")


if __name__ == "__main__":
    main()
