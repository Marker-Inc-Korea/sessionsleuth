# Security Policy

## Supported Versions

| Version | Security fixes |
|---|---|
| Latest minor release | Yes |
| Older minor and pre-release builds | No guaranteed fixes |

## Reporting A Vulnerability

Use GitHub's **Report a vulnerability** private security-advisory flow for this
repository. Do not open a public issue with session artifacts, report bundles,
credentials, exploit details, or personal data.

Include only the minimum reproduction material:

- affected SessionSleuth version and Python/OS version;
- impact and expected security boundary;
- sanitized reproduction steps;
- whether the issue is already public or actively exploited;
- a proposed disclosure date if relevant.

Maintainers should acknowledge a complete report within five business days and
provide an initial severity assessment or request for information within ten
business days. These are response targets, not a bounty or remediation-time
guarantee.

## Relevant Security Boundaries

High-priority reports include evidence disclosure, unsafe file handling, output
overwrite, integrity-verification bypass under an expected-key policy, HTML
injection, package/release compromise, or a reliable resource-exhaustion bypass
of documented bounds.

Rule false positives, unsupported upstream schema changes, and findings that
correctly state their documented limitations are normally quality issues rather
than vulnerabilities. They can be reported with a sanitized public issue.
