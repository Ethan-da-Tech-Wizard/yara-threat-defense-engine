# Contributing to YARA Threat Defense Engine

Contributions that improve detection accuracy, sandbox safety, documentation clarity, or test coverage are welcome.

## Development Setup

1. Fork the repository and create a feature branch from `main`.
2. Ensure Python 3.10–3.13 is available (this project intentionally uses **zero** third-party runtime Python dependencies).
3. Install `yara` and `clamav` via your OS package manager if testing live scanning.

## Engineering Standards

Before opening a pull request, please verify that your changes follow the repository's standards:

* **Offline-First & Zero Runtime Dependencies:** Keep `pyproject.toml` `dependencies = []` and rely only on the Python standard library plus local `yara`/`clamav` binaries.
* **Fail-Closed Guarantees:** Never return exit code `0` (`CLEAN`) when an engine is unavailable, a file is unreadable, or a scan times out.
* **Zero PII:** Do not commit personal emails, local user paths, tokens, or credentials.
* **Documentation & Comment Quality:** Follow [MAGI_BIBLE.md](MAGI_BIBLE.md) and [MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md) (including Rule 16 comment density for structural clarity and rationale).
* **Ruleset Changes:** Any addition or update under `data/yara_rules/` must preserve upstream attribution/licenses and pass cryptographic manifest and AST allowlist verification.

## Running Verification & Tests

Run both the ruleset integrity verifier and the full unit test suite before submitting a PR:

```sh
# 1. Verify YARA ruleset SHA-256 manifest and AST compilation
python3 scripts/twu_yara_vet.py verify

# 2. Run the full unit test suite (all 58 tests)
python3 -m unittest scripts/test_twu_scan.py scripts/test_twu_yara_vet.py scripts/test_twu_scan_event.py

# Or run via the launcher script
./launch.sh test
```

## Pull Request Process

1. Keep pull requests focused and well-scoped.
2. Include unit tests for any new scanning logic, edge cases, or bug fixes.
3. Confirm CI passes across the Python 3.10–3.13 matrix.

## License

By contributing to this repository, you agree that your contributions will be licensed under the [MIT License](LICENSE).
