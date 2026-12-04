# Security Policy

## Supported versions

Only the latest release is supported. Security fixes are published as a new release; older versions are not patched.

## Reporting a vulnerability

Please **do not** report security vulnerabilities through public issues, discussions or pull requests.

Report them privately through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/LanceTheDev/vexconv/security/advisories/new)

Please include:

- a description of the issue and its impact,
- steps or an input document to reproduce it,
- the version or commit you tested.

I will answer as soon as possible. Fixes are coordinated with you, and you will be credited in the advisory unless you prefer otherwise.

## Scope

vexconv converts VEX documents; its output can suppress vulnerability findings in tools like Dependency-Track. Issues where crafted input leads to findings being suppressed that the input does not justify are in scope, as are crashes or excessive resource use on malformed input.
