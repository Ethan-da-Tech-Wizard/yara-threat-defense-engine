# Security Policy

## Supported Versions

Security fixes and ruleset integrity updates are maintained for the following versions:

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |
| < 1.0   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability, sandbox bypass, ruleset tampering vector, or fail-open defect in **YARA Threat Defense Engine**, please report it responsibly without public disclosure until a fix is available:

1. **GitHub Security Advisories (Preferred):** Use the **Security** tab -> **Advisories** -> **Report a vulnerability** on this repository.
2. **Include Reproduction Details:** Provide the affected script or ruleset path, minimal reproduction steps, expected vs. actual verdict/exit code, and your Python/YARA/ClamAV versions.

Please do **not** open public GitHub Issues for unpatched security vulnerabilities or include sensitive personal data in reports.

## Security Architecture & Invariants

This project is designed around strict offline-first defense-in-depth guarantees:

* **Fail-Closed Execution:** Missing binaries (`yara`, `clamscan`), unreadable targets, or timeouts return `COULD-NOT-SCAN` with non-zero exit codes rather than falsely reporting clean.
* **Non-Executable Staging Sandbox:** Untrusted targets and symlinks are contained and validated before inspection so payloads are never executed.
* **Cryptographic Ruleset Integrity:** `scripts/twu_yara_vet.py verify` enforces SHA-256 manifest verification (`data/yara_rules/MANIFEST.json`) and an AST module allowlist prior to Ahead-of-Time (`yarac`) compilation.
* **Zero Telemetry & Zero Runtime Python Dependencies:** All scanning runs locally using the Python standard library and local OS binaries.

## License

This project is licensed under the [MIT License](LICENSE).
