# Ronmard Apps

[Add this source URL](https://raw.githubusercontent.com/Ronmard/ipa-repo/main/apps.json) to your IPA client. Choose the build for your platform and sign it before installation. Nuvio TV requires tvOS. Beta versions retain their original version labels.

## Publish from a clean main checkout

Use macOS with Xcode, Python 3, OpenSSL, Git and authenticated GitHub CLI.

```sh
scripts/publish-ipa.sh /path/to/app.ipa --check
scripts/publish-ipa.sh /path/to/app.ipa --notes "Describe this build"
```

Only submit apps intended for public redistribution. Check the build number, changelog and app resources for private data first. The helper sanitizes a temporary copy, removes profiles and signing material, checks Mach-O binaries, extracts an icon and verifies the GitHub asset digest before publishing. These checks cannot detect every secret in an app.

A repeated identical build reuses the release. Changed bytes require a new build. If a push fails, resolve any Git divergence and rerun the command. This repo holds only the index, icons, and tooling. IPAs are hosted on Releases.
