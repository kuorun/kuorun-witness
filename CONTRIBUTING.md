# Contributing

Bug reports, questions and changes are welcome. For anything larger than a fix, open an issue first so that we can agree on the approach before you write it.

## Working on the code

You need Go 1.26 and Linux. The tests create their own keys, certificates and listeners on the loopback interface, and contact nothing else.

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

The long tests take one to five minutes each. Run them when a change touches the state, the faults or the server.

```sh
KUO_SOAK=1 go test -count=1 -run '^TestKilledWriter$' -v ./cmd/kuorun
KUO_SOAK=1 go test -count=1 -run '^TestRandomFaults$' -v ./internal/witness
KUO_SOAK=1 go test -count=1 -run '^TestGrowingHybridLog$' -v ./internal/witness
KUO_SOAK=1 go test -count=1 -run '^TestRotatingOutages$' -v ./internal/witness
KUO_SOAK=1 go test -count=1 -run '^TestManyLogs$' -v ./internal/witness
KUO_SOAK=1 go test -count=1 -run '^TestKilledJournal$' -v ./cmd/kuorun-journal
```

When a change touches the protocol, also run it against the programs that Tessera and Sigsum publish. The first time this downloads their source and a newer Go.

```sh
sh scripts/interop.sh
```

On many systems `/tmp` is kept in memory. Set `TMPDIR` to a directory on a real disk when you measure times.

## What a change needs

- A test that fails without it.
- Compatibility with existing installations. Files below `keys`, `state` and `guard`, the files of a journal, observer records, metric names, environment variables and command arguments are stable interfaces.
- No new cryptography. Signatures, hashes and proofs come from the Go standard library, `filippo.io/mldsa` and the transparency.dev modules.
- An entry in [CHANGELOG.md](CHANGELOG.md) when an operator or a client can notice it.
- An updated `THIRD_PARTY_LICENSES` when dependencies change: `sh scripts/licenses.sh > THIRD_PARTY_LICENSES`.

## Where things are

| Package | Responsibility |
|---|---|
| `cmd/kuorun`, `cmd/kuorun-journal` | Command lines |
| `internal/witness` | Protocol, durable state, faults and maintenance |
| `internal/installation`, `internal/durable` | Files of a witness and how they are replaced |
| `internal/custody`, `internal/cloud` | Local and AWS KMS keys, enrolment proofs |
| `internal/loglist` | Lists of logs and where they are read from |
| `internal/limits`, `internal/admission` | Client limits, concurrency, probes and metrics |
| `internal/gateway`, `internal/transport` | Public endpoint and certificates |
| `internal/heartbeat` | Log that submits a checkpoint every minute |
| `internal/journal`, `internal/mcp` | Records of what a program does, and where they are taken |
| `internal/tree`, `internal/submission` | Merkle tree of a log and its submissions to witnesses |
| `internal/counter` | Number kept outside the host |
| `internal/server` | Listeners, signals and supervision |
| `internal/policy`, `internal/observer` | Verification by clients and observers |
| `internal/doctor`, `internal/pulse` | Review of an installation and status reports |
| `internal/testkit` | Helpers for tests |

Contributions are accepted under the licence of the project.
