# Security

## Reporting a vulnerability

Use the private vulnerability reporting of this repository: open the **Security** tab and choose **Report a vulnerability**. Please do not open a public issue.

Include the version (`kuorun version`), the configuration without tokens or keys, and the steps to reproduce the problem. Never send private keys, client tokens or the contents of a production `keys` directory.

## What we consider a vulnerability

- A cosignature on a checkpoint that is smaller than, or inconsistent with, an earlier one
- A cosignature released before the state is durable
- A way to start a witness with a state that its marker does not name
- A hybrid witness that signs with only one of its keys
- `kuorun verify` accepting a checkpoint that does not meet the policy
- A request that goes through `kuorun-journal mcp` without its record
- `kuorun-journal verify` accepting, or showing, something other than the signed record
- Private keys or client tokens in replies, logs or metrics
- A bypass of client limits or of the mutual TLS between gateway and witness

The [threat model](docs/threat-model.md) lists what is out of scope.

## Supported versions

Fixes are made for the latest release.
