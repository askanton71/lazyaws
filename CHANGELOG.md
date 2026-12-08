# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Fixed
- Preserve incomplete AWS checks as UNKNOWN in JSON and Excel, including runall discovery failures.
- Separate artifacts by account, profile, region and target; write results atomically.
- Redact sensitive API evidence and store imported Excel values as text.
- Trace every pagination request and match report evidence to the relevant APIs.
- Correct S3 severity, TLS policy scope, Lambda layer/signing/secret/runtime checks and EC2 patch counters.
- Correct App Runner ingress and MSK public broker discovery.

### Maintenance
- Add offline regression tests and Windows/Linux CI for Python 3.10, 3.12 and 3.14.
- Lock tested dependencies and document PowerShell setup and full audit execution.

### Added
- Initial public release of LazyAWS
- REPL console and S3/EC2/IAM/Lambda modules
- Excel report with severity mapping
- RawData artifacts with CLI request/response trace

## [0.1.0] - 2025-08-26
- First tagged release
