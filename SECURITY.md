# Security Policy

## Supported versions

Security fixes are provided for the latest released minor version on the `main` branch.

| Version | Supported |
| --- | --- |
| 0.7.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities that could weaken or bypass the safety valve privately, before any public disclosure:

1. Use GitHub's **Security → Report a vulnerability** (private security advisory) on this repository.
2. Include the affected version, a minimal reproduction (command/script text and the configuration), the observed verdict, and the expected verdict.
3. Do not include real credentials, personal data, or destructive payloads that target machines outside your own isolated test environment.

## Scope

In scope:

- Dangerous PowerShell/cmd commands or scripts that the analyzer fails to flag for an enabled, applicable rule (false negatives).
- Ways for the model to bypass `PWSH.VALVE_TAMPER` self-protection, disable or uninstall **the safety valve itself**, rewrite its protected installed copies or its own entries inside shared DSH profile manifests, or rewrite the protected core state file `user-modules.json` through the DSH tool pipeline. Managing or removing **other plugins** is not a self-protection bypass and is intentionally allowed. The development checkout (`Project`) is intentionally unlocked for maintenance and is not a self-protection target.
- Incorrect privilege handling that lets the model enable/disable/tamper with the six model-locked modules (the five core protections and `self-protect`). Note that the 14 extended modules are intentionally toggleable by both the model and the user and default to off; toggling an extended module is by design, not a vulnerability.
- Authenticated bypasses of the `/api/powershell-safety-valve/*` bridge that alter module state without going through the user's Plugins page.

Out of scope / known boundaries:

- False positives on benign commands (please open a normal issue with the exact command).
- Direct user actions outside the model's tool pipeline (desktop UI buttons, editing files by hand, local administrator actions). Those are intentionally user privileges.
- Dynamic JavaScript string assembly or CUA desktop input that bypasses the tool pipeline entirely; static analysis cannot exhaustively cover every such path.
- Bugs in DeepSeek Harness itself — report those to the DSH maintainers.

## Design note

This project is a **guard against accidental or model-initiated destructive shell commands**, not a replacement for a full endpoint security product. All tests use static strings or stub tools; no dangerous command is ever executed by the test suite.
