# Security Policy

## Reporting a Vulnerability

Please do not open a public issue for a security vulnerability, malicious skill sample, credential leak, or exploitable validator bypass.

Report it privately through GitHub's **Private vulnerability reporting** flow on this repository's Security tab. Include:

- the affected skill or script;
- a minimal reproduction or proof of concept;
- the security impact and any mitigation you recommend.

If private vulnerability reporting is unavailable, contact the repository owner through the contact information on their GitHub profile instead of disclosing details publicly.

## Scope

This repository contains Agent Skills and static-analysis helper scripts. Reports are especially important for:

- credential exfiltration or hidden instructions in bundled skills;
- validator false negatives that allow malicious third-party skills to pass;
- path traversal, symlink escape, or unsafe script execution during validation;
- supply-chain risks in CI or installation instructions.

The project has no runtime service and no required third-party Python dependencies.

## Response Expectations

Reports are triaged on a best-effort basis. Critical issues that can expose credentials or execute hidden code should be prioritized for immediate remediation and coordinated disclosure.
