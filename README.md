<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/images/banner-dark.png">
  <img src=".github/images/banner-light.png" alt="Kuorun, open-source witness for transparency logs">
</picture>

# Kuorun witness

[![Test](https://github.com/kuorun/kuorun-witness/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/kuorun/kuorun-witness/actions/workflows/test.yml)
[![Quality gate](https://sonarcloud.io/api/project_badges/measure?project=kuorun_kuorun-witness&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=kuorun_kuorun-witness)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-black)](LICENSE)
[![Go 1.26](https://img.shields.io/badge/go-1.26-black)](go.mod)

**[Documentation](https://docs.kuo.run)** | **[Operator guide](docs/operation.md)** | **[Threat model](docs/threat-model.md)** | **[Contributing](CONTRIBUTING.md)**

Kuorun is an independent witness for transparency logs. It follows one or many logs, checks that every new checkpoint of a log extends the last one it accepted, and cosigns it. A client that requires cosignatures from several witnesses can detect a log that shows different histories to different people.

It implements the [C2SP tlog-witness](https://c2sp.org/tlog-witness) protocol on top of the [transparency.dev witness](https://github.com/transparency-dev/witness) library. This project adds what an operator needs around it: durable state that survives crashes and detects restored backups, two signature types, keys in AWS KMS, lists of logs, client limits, a gateway, a heartbeat log, metrics and an observer.

## How it works

```mermaid
sequenceDiagram
    participant L as Log
    participant W as Witness
    participant C as Client
    L->>W: New checkpoint and consistency proof
    W->>W: Does it extend the last one I signed?
    W->>W: Store the new state on both volumes
    W-->>L: Two cosignatures, Ed25519 and ML-DSA-44
    L->>C: Checkpoint with the cosignatures of several witnesses
    C->>C: Are there enough for my policy?
```

If the new checkpoint does not extend the last one, the witness refuses to sign it. A log that wants to show another history has to convince as many witnesses as each client requires.

## What it guarantees

These guarantees hold while the host has not been tampered with, the keys are used nowhere else, and the state and its marker are intact or a loss of either can be noticed.

- **One history.** The witness refuses a tree of a log that is smaller than, or inconsistent with, the last one that its state remembers for that log.
- **Signature after storage.** A cosignature leaves the process only when the new state is on both volumes. After a crash with both volumes intact, the next start completes or discards the update without an operator. A lost volume or evidence that does not match needs a person, and can mean retiring the witness.
- **Restored backups are detected.** A state volume restored on its own does not match its marker, and the witness does not start. With a number kept [outside the host](docs/configuration.md#outside-counter), the same happens when both volumes are restored together, except to a moment after the last confirmed advance of that number. A witness that gets no confirmation stops signing five minutes after the start of the first update without cover.
- **Both signatures or none.** A hybrid witness signs each checkpoint with Ed25519 and ML-DSA-44. It never falls back to one of them.
- **Evidence is kept.** When a log signs two roots for the same size, the witness refuses the second one and stores both.
- **A list cannot replace a log.** Lists only add logs. The key of a log that the witness follows never changes.

## What it does not guarantee

- It does not read log entries or decide whether they are correct.
- It cannot detect that every volume and everything outside the host were restored to the same earlier moment, and it could then sign a second history. See the [threat model](docs/threat-model.md).
- One witness proves little. Independence comes from different organizations, and the client decides which ones it trusts.
- It has not had an external security audit.

## Quick start

You need Go 1.26, `curl` and `jq` on Linux. The sample log and all its keys are disposable.

```sh
go build -o kuorun ./cmd/kuorun
export PATH="$PWD:$PATH"
cd "$(mktemp -d)"

# A sample log, two submissions and a witness for that log
LOG_KEY=$(kuorun log)
kuorun fixture > submissions.json
kuorun init-hybrid ./node atlas "$LOG_KEY" > keys.json
kuorun serve ./node &

until kuorun probe readyz 2> /dev/null; do sleep 0.2; done

# Submit both checkpoints in order. Each reply has two cosignatures
for i in 0 1; do
  jq -j ".[$i]" submissions.json > submission
  curl --fail --silent --show-error --data-binary @submission \
    http://127.0.0.1:8080/add-checkpoint > cosignatures
done
```

A client adds the cosignatures to the checkpoint and verifies them with its own policy.

```sh
sed '1,/^$/d' submission | cat - cosignatures > checkpoint
jq -n --arg log "$LOG_KEY" --slurpfile keys keys.json \
  '{Stage: "staging", Log: $log, Threshold: 1, QuorumPostQuantum: 1, QuorumBoth: 1,
    Organizations: {atlas: $keys[0]}}' > policy.json
kuorun verify policy.json checkpoint

kill %1
```

The last command prints `quorum verified`. Before you run a witness for a real log, read the [operator guide](docs/operation.md).

## Commands

`kuorun help` lists every command and `kuorun help COMMAND` explains one.

| Task | Commands |
|---|---|
| Create a witness | `init`, `init-hybrid`, `init-kms` |
| Move a KMS witness to a new host | `rejoin-kms` |
| Prove control of its keys | `public`, `prove`, `prove-hybrid` |
| Apply client limits | `sync`, `allocate`, `check` |
| Follow more logs | `logs`, `unfollow`, `follow` |
| Review it | `doctor` |
| Run it | `serve`, `serve-recovered`, `gateway` |
| Maintain it | `drain`, `resume`, `accept-clock`, `renew-counter`, `probe` |
| Report it to the Kuorun console | `pulse` |
| Submit a checkpoint every minute | `heartbeat-key`, `heartbeat` |
| Verify checkpoints | `verify` |
| Observe a log independently | `observe-init`, `observe`, `audit-observations`, `export-observation`, `archive-s3` |
| Try it | `log`, `fixture`, `version` |

`kuorun-journal` is a second program, for whoever has records to protect. It keeps a private log of what a program does and has it cosigned by witnesses. See the [journal guide](docs/journal.md).

## Documentation

- [Configuration](docs/configuration.md), environment, lists of logs, client limits and files
- [Operator guide](docs/operation.md), installation, maintenance, faults and recovery
- [Architecture](docs/architecture.md), durable state and the life of a submission
- [Key custody](docs/custody.md), local keys and AWS KMS
- [Gateway](docs/gateway.md), a public endpoint in front of a private witness
- [Heartbeat](docs/heartbeat.md), a log that shows every minute whether a witness signs
- [Observer](docs/observer.md), an independent chain of checkpoints
- [Journal](docs/journal.md), verifiable records of what a program does
- [Threat model](docs/threat-model.md)
- [Reliability](docs/reliability.md), failure tests, measurements and other implementations

## Standards

- [C2SP tlog-witness](https://c2sp.org/tlog-witness), [tlog-checkpoint](https://c2sp.org/tlog-checkpoint), [tlog-cosignature](https://c2sp.org/tlog-cosignature), [tlog-proof](https://c2sp.org/tlog-proof) and [signed-note](https://c2sp.org/signed-note)
- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) Merkle trees and consistency proofs
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) Ed25519 and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ML-DSA

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0, see [LICENSE](LICENSE). [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES) cover the software this project builds on.
