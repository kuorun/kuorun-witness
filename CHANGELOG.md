# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

First public version.

### Added

- C2SP tlog-witness with Ed25519 cosignatures, or with Ed25519 and ML-DSA-44 together
- Up to 10,000 logs in one witness, added from lists in the format of the Witness Network, which can also decide when to stop. Each log has its own state and its own turn, so a slow one does not delay the rest, and `kuorun logs`, `unfollow` and `follow` manage them
- Public checkpoints that caches and browsers can read
- Durable state on two volumes, completion of interrupted updates and detection of restored state
- Automatic recovery from storage and key service faults. A damaged file of one log does not stop the others
- Refusal to sign when the clock is behind the last cosignature, or when AWS KMS has another time
- Evidence of conflicting log histories
- Detection of volumes that go back together while the witness runs, and with `KUO_COUNTER` also while it is stopped. The number that shows it is kept in Amazon S3 or in a directory of another host, and a copy of the volumes on another host is noticed too. A witness that cannot reach that place signs for five minutes at most, and continues by itself when it answers
- Tests against the programs that Tessera and Sigsum publish
- A part of each minute for every log, so that one of them cannot use up the limit of the rest
- A limit of connections for each address with `KUO_MAX_PER_ADDRESS`, for a listener without a proxy in front
- Keys in AWS KMS with pinned public keys, in any region that has both algorithms
- `kuorun rejoin-kms`, which continues a witness with keys in AWS KMS on a new host from its two original volumes
- Client limits, renewed without a restart when their file changes. Production requires them, a list of logs or a public main log
- A limit for the submissions without a client token, also in the reported load. The main log submits without one while a list has it, or with `KUO_PUBLIC_MAIN`
- `kuorun heartbeat`, a log without storage that submits a real checkpoint to each witness every minute, and can keep to public addresses with `KUO_PUBLIC_TARGETS`. With the keys of a witness it verifies each cosignature, and it measures how long the answer takes
- HTTPS on the main listener with `KUO_TLS`, for a witness behind a load balancer or with its own certificate, with a public `GET /readyz` and without metrics
- A gateway over mutual TLS
- Probes, Prometheus metrics with the time that each signature takes, `kuorun doctor` and systemd integration
- `kuorun allocate`, which creates the client tokens and the limits file from the reservations of the Kuorun console
- `kuorun sync`, which keeps those limits like the reservations without the operator
- `kuorun pulse`, which reports the status of a witness to the Kuorun console
- `kuorun verify` for client policies, and an observer with an optional immutable archive in Amazon S3
- `kuorun-journal`, a program that keeps a private log of what a program does, submits its checkpoints to witnesses and proves one record without showing the others. `kuorun-journal mcp` records every request to a server of the Model Context Protocol before the server sees it
