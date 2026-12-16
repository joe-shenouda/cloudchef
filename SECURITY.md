# Security Policy

## Supported versions

The latest release on the default branch (main) receives security fixes. Older tags are not maintained.

## Reporting a vulnerability

Please do not open a public issue for security problems.

1. Use GitHub's private vulnerability reporting: https://github.com/joe-shenouda/cloudchef/security/advisories/new
2. Include the affected version or commit, reproduction steps and the impact you expect.
3. You should receive an initial response within a few days. Please allow time for a fix before any public disclosure.

If private reporting is unavailable, open a minimal issue asking for a private channel without including exploit details.

## Scope notes

CloudChef parses untrusted log files in a Web Worker. Report parser crashes, XSS through log content, or data-handling issues privately; never upload real customer logs.
