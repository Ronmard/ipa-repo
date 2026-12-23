"""Publish a sanitized IPA from macOS. Never modify the input archive."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
REPO = "Ronmard/ipa-repo"
RAW = f"https://raw.githubusercontent.com/{REPO}/main"
MANIFEST = ROOT / "apps.json"
MACH = {bytes.fromhex(x) for x in (
    "cefaedfe", "cffaedfe", "feedface", "feedfacf",
    "cafebabe", "cafebabf", "bebafeca", "bfbafeca")}
PRIVATE = re.compile(rb"-----BEGIN (?:[A-Z ]*PRIVATE KEY|CERTIFICATE)-----|"
                     rb"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}\b|"
                     rb"com.apple.developer.team-identifier</key>\s*<string>[A-Z0-9]{10}")


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()



def permissions(source):
    privacy = {}
    with zipfile.ZipFile(source) as archive:
        for n in archive.namelist():
            if re.fullmatch(r"Payload/[^/]+\.app/(?:PlugIns/[^/]+\.appex/)?Info.plist", n):
                for key, value in plistlib.loads(archive.read(n)).items():
                    if re.fullmatch(r"NS.*UsageDescription", key) and isinstance(value, str):
                        privacy.setdefault(key, value)
    # All embedded signatures, including extension entitlements, have been removed.
    return {"entitlements": [], "privacy": privacy}


def prepare(source, tmp):
    output = tmp / "clean.ipa"
    teams = set()
    removed = stripped = 0
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(output, "w") as dst:
        names = src.namelist()
        plists = [n for n in names if re.fullmatch(r"Payload/[^/]+\.app/Info.plist", n)]
        require(len(plists) == 1 and len(names) == len(set(names)), "Ambiguous IPA")
        base = plists[0][:-10]
        info = plistlib.loads(src.read(plists[0]))
        require(base + info["CFBundleExecutable"] in names, "Missing executable")
        icons = [n for n in names if n.startswith(base) and
                 re.fullmatch(r"(?i)[^/]*icon[^/]*\.png", n[len(base):])]
        require(icons, "No standalone icon found")
        icon = tmp / "icon.png"
        icon.write_bytes(src.read(max(icons, key=lambda n: src.getinfo(n).file_size)))
        if b"CgBI" in icon.read_bytes()[:32]:
            run("xcrun", "pngcrush", "-q", "-revert-iphone-optimizations", icon, tmp / "rgb.png")
            (tmp / "rgb.png").replace(icon)
        require(icon.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"), "Invalid icon")
        run("sips", "-g", "pixelWidth", icon)
        for item in src.infolist():
            n = item.filename
            parts = n.lower().split("/")
            require(not n.startswith("/") and ".." not in parts and "\\" not in n and
                    item.external_attr >> 28 != 10, "Unsafe archive path")
            if "_codesignature" in parts or parts[-1].endswith((".mobileprovision", ".provisionprofile")):
                removed += 1
                continue
            require(not n.lower().endswith((".p12", ".pfx", ".cer", ".p8", ".key", ".der")),
                    f"Review possible credential in {n}")
            data = src.read(item)
            if data[:4] in MACH:
                binary = tmp / "binary"
                binary.write_bytes(data)
                details = subprocess.run(["codesign", "-dv", binary], capture_output=True)
                teams.update(re.findall(rb"TeamIdentifier=([A-Z0-9]{10})\b", details.stderr))
                if details.returncode == 0:
                    run("codesign", "--remove-signature", binary)
                    stripped += 1
                    data = binary.read_bytes()
                require("LC_CODE_SIGNATURE" not in run("otool", "-l", binary), f"Signature in {n}")
            # Node includes public TLS trust anchors. Only exempt parsed CA certificates.
            scan = data
            if b"-----BEGIN CERTIFICATE-----" in data:
                def trust_anchor(match):
                    cert = subprocess.check_output(["openssl", "x509", "-noout", "-text"],
                                                   input=match.group())
                    require(b"CA:TRUE" in cert, f"Non-CA certificate in {n}")
                    return b""
                scan = re.sub(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                              trust_anchor, data, flags=re.S)
            require(not PRIVATE.search(scan), f"Review possible signing identity in {n}")
            item.extra = item.comment = b""
            dst.writestr(item, data)
    with zipfile.ZipFile(output) as check:
        for n in check.namelist():
            require("_codesignature" not in n.lower().split("/") and
                    not n.lower().endswith((".mobileprovision", ".provisionprofile")), n)
            data = check.read(n)
            require(not any(t in data for t in teams), f"Team ID remains in {n}")
    print(info["CFBundleIdentifier"], "removed signing entries:", removed,
          "stripped binaries:", stripped, flush=True)
    return info, output, icon


def release(tag, ipa, title, notes):
    def gh(*args):
        return run("gh", "release", *args, "--repo", REPO)

    def view():
        return json.loads(gh("view", tag, "--json", "assets,isDraft,publishedAt"))

    tags = run("gh", "api", "--paginate", f"repos/{REPO}/releases?per_page=100",
               "--jq", ".[].tag_name").splitlines()
    if tag not in tags:
        gh("create", tag, "--draft", "--target", "main", "--title", title, "--notes", notes)
    result = view()
    if result["isDraft"] and not result["assets"]:
        gh("upload", tag, ipa)
        result = view()
    assets = result["assets"]
    require(len(assets) == 1 and assets[0]["name"] == ipa.name and
            assets[0]["digest"] == "sha256:" + digest(ipa),
            "Existing asset differs or could not be verified. Use a new build number.")
    if result["isDraft"]:
        gh("edit", tag, "--draft=false")
        result = view()
    return result["publishedAt"], f"https://github.com/{REPO}/releases/download/{tag}/{ipa.name}"


def publish(args, tmp):
    info, ipa, icon = prepare(args.ipa, tmp)
    name = info.get("CFBundleDisplayName") or info["CFBundleName"]
    bundle, version, build, minimum = [str(info[k]) for k in (
        "CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion", "MinimumOSVersion")]
    slug = re.sub("[^a-z0-9]+", "-", name.lower()).strip("-")
    require(slug and all(re.fullmatch(r"[a-zA-Z0-9][\w.-]*", x) for x in
                         (bundle, version, build, minimum)), "Invalid metadata")
    tag = f"{slug}-v{version}-b{build}"
    ipa = ipa.rename(tmp / (tag + ".ipa"))
    if args.check:
        print(tag, ipa.stat().st_size, digest(ipa))
        return
    require(run("git", "branch", "--show-current") == "main" and
            not run("git", "status", "--porcelain"), "Use a clean ipa-repo main checkout")
    run("git", "pull", "--ff-only", "origin", "main")
    manifest = json.loads(MANIFEST.read_text())
    apps = manifest["apps"]
    app = next((a for a in apps if a["bundleIdentifier"] == bundle), None)
    if app is None:
        app = dict(bundleIdentifier=bundle, developerName="Ronmard", versions=[])
        apps.append(app)
    versions = app["versions"]
    old = next((v for v in versions if (v["version"], v["buildVersion"]) == (version, build)), None)
    if versions and not old:
        require(int(build) > int(versions[0]["buildVersion"]), "Build must increase")
    date, url = release(tag, ipa, f"{name} {version} ({build})", args.notes)
    if not old:
        versions.insert(0, dict(version=version, buildVersion=build, date=date,
            localizedDescription=args.notes, downloadURL=url, size=ipa.stat().st_size,
            minOSVersion=minimum))
    latest = versions[0]
    if not old or old is latest:
        platform = "tvOS" if "AppleTVOS" in info["CFBundleSupportedPlatforms"] else "iOS"
        target = ROOT / "icons" / (bundle + ".png")
        target.write_bytes(icon.read_bytes())
        app.update(name=name, appPermissions=permissions(ipa), iconURL=f"{RAW}/icons/{target.name}",
                   localizedDescription=f"{name} for {platform}. {latest['localizedDescription']}",
                   version=version, versionDate=date, versionDescription=latest["localizedDescription"],
                   downloadURL=url, size=ipa.stat().st_size, minOSVersion=minimum, buildVersion=build)
    apps.sort(key=lambda a: a["name"].casefold())
    encoded = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    json.loads(encoded)
    staging = tmp / "apps.json"
    staging.write_text(encoded)
    os.replace(staging, MANIFEST)
    run("git", "add", "apps.json", "icons")
    if run("git", "diff", "--cached", "--name-only"):
        run("git", "commit", "-m", "Publish " + tag)
    run("git", "push", "origin", "main")
    print(url)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ipa", type=Path)
    parser.add_argument("--notes", default="New build.")
    parser.add_argument("--check", action="store_true", help="Inspect and sanitize locally only")
    with (ROOT / ".git/publish.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=ROOT / ".git") as d:
        fcntl.flock(lock, fcntl.LOCK_EX)
        publish(parser.parse_args(), Path(d))
