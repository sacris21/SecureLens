# Changelog

## 0.3.2

- Recognize OpenSSH `keyboard-interactive`, `keyboard-interactive/pam` and `gssapi-with-mic` events across CLI, desktop and web.
- Read `.gz` compressed log archives directly in CLI and desktop with a 100 MiB decompression guard.
- Add formula-safe CSV export (`--csv` in CLI, `CSV` in desktop, and `Filtered CSV` in HTML reports), plus status filtering and sortable table columns in desktop.
- Instaladores sin firma de editor / Unsigned installers. Verify downloads against SHA256SUMS.txt.

## 0.3.1

- Reject malformed ISO timestamps in desktop and CLI. Try the 10,000-event synthetic sample on GitHub Pages.
- Instaladores sin firma de editor / Unsigned installers. Verify downloads against SHA256SUMS.txt.
