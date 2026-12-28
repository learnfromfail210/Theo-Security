# Theo Security

A lightweight, privacy-first Windows security scanner.

Theo Security is made for people who want a simple, transparent tool they can actually understand—without background tracking, ads, or forced cloud uploads.

## Key Features
- **Local file scanning**: Checks files on your computer using known threat hashes (digital fingerprints) and simple, readable rules.
- **Zero tracking**: No telemetry (automatic usage stats), no ads, and no file uploads. Everything stays on your machine.
- **Opt-in internet access**: The app only connects to the internet when you explicitly choose to update the threat database.
- **Local quarantine & logs**: Suspicious files are moved to a local quarantine folder and logged so you can review what happened.

## Philosophy
- **Privacy first**: Your files and scan history belong to you.
- **Honest about limits**: Simple scanners are great as an extra check, not a replacement for full real-time antivirus protection.
- **Open & readable**: Source code is kept straightforward so anyone can inspect how it works.

## Web Installer (Experimental)
### Web Installer release note
TheoSecurity-WebSetup.exe is an NSIS web installer meant to grab the newest GitHub release automatically, but this download path has not been fully verified yet.

If the web installer fails, download the release package manually from this Releases page.
Keep your main antivirus turned on—Theo Security is meant to be an extra layer, not a replacement.

## Report a false positive

Theo Security can create a local report and open a prefilled GitHub Issue for review. It does **not** upload the file or file contents. Reports include the file name, size, SHA-256 hash, detection/rule name, app version, and optional user context.

Install the package from the repository root, then create a report:

```powershell
py -m pip install -e .
py -m theo_security --detection "Detection name" --path "C:\Downloads\quarantined-file.exe"
```

If you already know the SHA-256 hash:

```powershell
py -m theo_security --detection "Detection name" --hash "64_HEX_CHARACTERS"
```

The command saves `false-positive-report.json` and opens GitHub so you can review the report before submitting it. Use `--no-open` to save only the local report.

## v2.0.1 and v2.0.2

The v2.0.1 release package is available under `releases/v2.0.1/`; the original archive is
included and its contents are unzipped alongside it.

The C# source snapshot for the v2.0.2 update is under `v2.0.2/source/`. This update:

- bumps application and installer metadata to version 2.0.2;
- adds a **Report false positive** action to the Quarantine page;
- saves a local JSON report without uploading file contents;
- opens a prefilled GitHub Issue only after the user reviews and chooses to continue.
