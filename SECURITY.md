# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem. Report it privately, in one of two ways:

- **On GitHub:** [report a vulnerability](https://github.com/securityassist/Dolos-Recon/security/advisories/new)
  (the Security tab of this repository). Only you and the maintainer can see the report.
- **By email:** **info@securityassist.nl**, with "Dolos security" in the subject.

Please include the version (`pta --version` or the commit), what you found, and how to
reproduce it.

We confirm receipt within 3 working days, give a first assessment within 10 working days,
and agree a disclosure date with you. We credit reporters who want to be named.

## What counts

Anything that lets Dolos do more than its documented boundary, for example:

- running an action, a binary, a script or a parameter outside the registry
  (`src/pta/cage/actions.py`);
- touching an address outside the scope, an excluded address, or acting outside the
  authorization period or scan window;
- trying a password, reading file contents, or any other step beyond read-only recon;
- target output (a banner, a page, an LDAP or DNS answer) that steers the planner or the
  cage into something the cage should have refused;
- sending data off the Dolos host;
- breaking or forging the audit log's hash chain without detection;
- getting past the dashboard's token, Host or Origin checks;
- a privilege escalation from the Dolos container.

Detections that miss a technique or fire too often are not security vulnerabilities; open a
normal issue for those.

## Supported versions

Security fixes go into the latest release. Production users should follow releases; the
[CHANGELOG](CHANGELOG.md) marks security fixes.

## Using Dolos safely

See [docs/production/](docs/production/README.md): threat model, runbook and residual risks.
Only run Dolos against networks you are authorized to test.
