# Theo-Security
Lightweight, open-source security toolkit for Windows. Focused on privacy, clear detections, and keeping users in control of their data.

## Privacy & Security Notice

### Privacy
- **No tracking or ads**: Zero telemetry (automatic usage stats), no ads, and no file uploads. Everything stays on your PC.
- **Opt-in updates**: Internet access only happens when you click **Update Threat Database** and confirm the prompt.

### Security & Current Limits
- **Quarantine behavior**: Flagged files are moved to `%LOCALAPPDATA%\Learnfromfail\TheoSecurity\quarantine` and logged locally. Moved files are **not encrypted**, so treat the folder as sensitive.
- **Detection scope**: Matches known file hashes (digital fingerprints), plus two basic rules: double extensions (like `.pdf.exe`) and scripts/executables in Temp folders.
- **Scan blind spots**: Files over **500 MB** are skipped, and symlinks (shortcut-like file links) are ignored.
- **False alarms**: Temp-folder and double-extension rules can flag legitimate installers or tools.
- **Not a full antivirus**: Hash lists miss modified malware and cannot replace real-time behavioral protection.

### Download & Update Trust
- **Threat list source**: Updates pull from a GitHub URL without checksum or signature verification yet.
- **Release verification (recommended)**: When downloading a `.exe` release, compare its SHA-256 hash (digital fingerprint) against the published checksum before running it.
