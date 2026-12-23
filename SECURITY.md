# Security policy

twokey sits between an AI model and side effects, so a bug in it can be a vulnerability in every application that uses it. Reports are welcome.

## Reporting a vulnerability

Use GitHub's private reporting: **Security → Report a vulnerability** on
https://github.com/vibhorrrrr/twokey/security/advisories/new

Please do not open a public issue for a vulnerability. Include the version, a minimal reproduction and the impact you expect. You should get a first reply within 7 days.

## Supported versions

Only the latest release receives fixes while twokey is pre-1.0.

## What counts

Anything that lets a model-proposed action run without passing every check the policy requires, for example:

- executing a write without a valid confirmation, or with arguments other than the ones confirmed
- reusing, transferring or forging a confirmation token
- acting as a different principal than the session's
- bypassing a configured limit, role or enabled-tools list
- repeating a committed write after a timeout
- editing the audit trail without `verify()` detecting it

See [docs/threat-model.md](docs/threat-model.md) for the assumptions twokey makes and what is out of scope.
