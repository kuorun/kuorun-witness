# Heartbeat

A witness signs when somebody submits a checkpoint. Without clients it can stay silent for days, and nobody knows whether it would still sign. `kuorun heartbeat` runs a small log that adds one entry a minute and submits its checkpoint to a list of witnesses. Each of them then does real work every minute, and a missing cosignature shows a fault within minutes.

## The log

Entry *n* is the text of minute *n* since the start, in RFC 3339 and UTC, such as `2026-12-23T10:00:00Z`. The first entry is number 0. At any time the size of the log is the number of whole minutes since the start, plus one.

Everything follows from the first minute, so the log has no storage. A restart, or a second copy on another host, produces the same trees and can never show two histories. Anyone can compute them again and check a checkpoint without asking for the entries.

Two things keep this true:

- **Never change the start or the key of a log.** The same key with another start is a log with two histories, and the witnesses will report it. Create a log with a new name instead.
- **Synchronize the clock.** The service never signs a smaller tree than its last one, but a clock that is ahead signs minutes that have not happened yet. The witnesses then refuse the right ones until that time arrives. With its key in AWS KMS it signs nothing while both clocks differ by more than a minute.

## Files

The first file describes the log. In production its Ed25519 key is in AWS KMS, of the type `ECC_NIST_EDWARDS25519`. The process only needs `kms:Sign` on it.

```json
{
  "Stage": "production",
  "Log": "heartbeat.example.org/log",
  "Start": "2027-01-01T00:00:00Z",
  "KeyARN": "arn:aws:kms:eu-central-1:000000000000:key/00000000-0000-0000-0000-000000000003",
  "Public": "base64 of the 32 bytes of the Ed25519 public key"
}
```

`Stage` and `Log` must be those of `KUO_STAGE` and `KUO_LOG_ORIGIN`, and `Start` a whole minute. In staging, `KeyFile` can replace `KeyARN` and `Public` with the path of a private key in the format of signed notes, such as the one that `kuorun log` creates.

The second file is the list of witnesses, up to 10,000:

```json
[
  {
    "name": "atlas-01",
    "url": "https://atlas-01.example.org",
    "keys": [
      "atlas-01.example.org+00000000+base64 of the Ed25519 key",
      "atlas-01.example.org+00000000+base64 of the ML-DSA-44 key"
    ]
  },
  {"name": "boreal-01", "url": "https://witness.example.com/boreal"}
]
```

`name` has up to 60 lowercase letters, digits, dots, hyphens and underscores. `url` is the prefix before `/add-checkpoint`. It needs HTTPS, except for a loopback IP address in staging.

`keys` has the verifier keys of the witness, one of each algorithm at most, as `init-hybrid` prints them. With them a reply only counts when it has a valid cosignature of every key. Without them any reply with the form of a cosignature counts, so leave them out only while you try a witness.

The list is read again every minute. When it is missing or has an error, the service logs it and continues with the last valid one. Replace the file atomically.

## Start

```sh
export KUO_STAGE=production KUO_LOG_ORIGIN=heartbeat.example.org/log

kuorun heartbeat-key log.json                  # Verifier key of the log
kuorun heartbeat log.json witnesses.json
```

Each witness follows the log like any other. It can be its main log, with that verifier key in `init-hybrid` or `init-kms`, or come from a [list](configuration.md#lists-of-logs) with at least `qpd 1440`. The service sends no client token. A witness that has this log as its main one and also has clients needs [`KUO_PUBLIC_MAIN=1`](configuration.md#client-limits).

[`kuorun-heartbeat.service`](../deploy/systemd/kuorun-heartbeat.service) runs it under systemd, with its variables in `/etc/kuorun/heartbeat.env` and both files in `/etc/kuorun/heartbeat`, readable by every account because they have no secrets.

Two hosts can run the same log at once. In the same minute both submit the same tree, and the witness accepts the second as a repetition.

## Every minute

The service signs one checkpoint and submits it to all witnesses, spread over 20 seconds and with 128 connections at most. A submission has ten seconds. Witnesses that failed the last time share 32 of their own, so they never delay the others. Redirects and proxy variables are ignored. With `KUO_PUBLIC_TARGETS=1` it only connects to public addresses, which keeps a list written by others out of your own network.

When a witness answers 409 with its size, the proof is built from there and sent at once. That is also how the service learns the size of every witness after a restart. A slow or unreachable witness does not delay the others or the next minute.

## Probes and metrics

The service only listens on `KUO_MONITOR_LISTEN`, with the default `127.0.0.1:8081`. `GET /livez` answers while the process runs. `GET /readyz` fails when the log has not been signed for two and a half minutes.

| Metric | Meaning |
|---|---|
| `kuorun_heartbeat_size` | Size of the last checkpoint |
| `kuorun_heartbeat_signed_seconds` | When it was signed |
| `kuorun_heartbeat_witnesses` | Witnesses in the list |
| `kuorun_heartbeat_list_read_seconds` | When the list was last read without errors |
| `kuorun_heartbeat_last_success_seconds{witness}` | When the witness last accepted a checkpoint, or 0 |
| `kuorun_heartbeat_accepted_total{witness}` | Submissions accepted |
| `kuorun_heartbeat_failed_total{witness}` | Submissions without a valid cosignature of each key |
| `kuorun_heartbeat_duration_seconds{witness}` | How long the last submission took, with its retries |
| `kuorun_heartbeat_answer_seconds{witness}` | How long the witness took to answer the last checkpoint that it signed |

Counters start again with the process.

## What it does not show

The time of an answer includes the network between both hosts. Measure from more than one place, and take the best one, before you blame the witness. A witness that signs this log can still have a closed log or a client without capacity, so keep watching its own [metrics](operation.md#health).
