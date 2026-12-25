# Changelog

All notable changes to MCP Config Manager are documented in this file.

## [Unreleased]

- Added optional `--summary` for a compact, redacted CLI report.

- Added CI, Python, and License badges in `README.md`.
- Added `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, and GitHub issue/PR templates.
- Current baseline includes:
  - Offline JSON MCP server config review and merge CLI (`servers` and `mcpServers`)
  - Credential flag warnings, duplicate input ID detection, and invalid reference checks
  - Exclusive output writes with mode `0600` where supported
  - Automated Windows and Linux CI workflow