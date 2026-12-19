# Security Policy

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems.

Contact the maintainer privately (e.g. via GitHub's "Report a vulnerability"
tab on this repo, or the contact address published on mytriv.com) with:

- a description of the issue and its impact
- steps to reproduce or a proof of concept
- the version / commit affected

You can expect an acknowledgement, and a fix or mitigation plan for confirmed
issues. Responsible disclosure is appreciated.

## Scope notes

CSO is a *passive* scanner: it must never exploit or attack the target site.
Any change that adds active testing is out of scope for this project.

The API intentionally blocks private, local and cloud-metadata addresses
(SSRF protection). Reports of bypasses of that guard are in scope and welcome.
