# Configuration

A witness is configured with environment variables. They apply to every command, so use the same values for `kuorun doctor` as for the service.

| Variable | Default | Meaning |
|---|---|---|
| `KUO_STAGE` | `staging` | `staging` or `production`. Keys, state and limits of one stage are never valid in the other |
| `KUO_LOG_ORIGIN` | `staging.kuo.run/log` in staging | First line of the checkpoints of the main log. Required in production |
| `KUO_LOG_LISTS` | none | [Lists](#lists-of-logs) with more logs to follow, separated by spaces |
| `LISTEN` | `127.0.0.1:8080` | Address of the service |
| `KUO_CLIENTS` | none | File with the client limits. Production requires it, `KUO_LOG_LISTS` or `KUO_PUBLIC_MAIN` |
| `KUO_RPM` | `1500` | Submissions admitted in any 60 seconds, from 1 to 100000. Without it, a limits file that names the witness sets its own total |
| `KUO_LISTED_ONLY` | none | `1` pauses a log a day after it leaves every list |
| `KUO_PUBLIC_RPM` | `1500` | Submissions admitted in any 60 seconds without a client token, from 2 to 100000. They are added to those of `KUO_RPM`. Without it, the total of the limits file applies here too |
| `KUO_PUBLIC_MAIN` | none | `1` lets the main log submit without a client token, also when `KUO_CLIENTS` is set |
| `KUO_READS` | none | `1` lets anyone read the last cosigned checkpoint of each log |
| `KUO_COUNTER` | none | Where the [counter](#outside-counter) is kept outside the host. `none` stops using it |
| `KUO_MAX_INFLIGHT` | `16` | Simultaneous submissions, from 1 to 256. One client holds at most half of them when there are several |
| `KUO_MAX_PER_ADDRESS` | none | Connections that `LISTEN` admits from each address, or from each `/64` network with IPv6. Only for a listener without a proxy or a load balancer in front |
| `KUO_TLS` | none | Directory with the [certificate](#certificates) of a public listener. `LISTEN` then serves HTTPS |
| `KUO_MTLS` | none | Directory with the certificates of a private listener for a [gateway](gateway.md). It cannot be combined with `KUO_TLS` |
| `KUO_MONITOR` | none | `1` also serves the last cosigned checkpoint on the monitor address |
| `KUO_MONITOR_LISTEN` | `127.0.0.1:8081` | Monitor address, always on the loopback interface. Each witness of a host needs its own |
| `KUO_PORTAL` | none | Console that receives `kuorun pulse`: `https://app-staging.kuo.run` in staging, `https://app.kuo.run` in production |

An origin has up to 200 ASCII letters, digits, dots, hyphens, underscores, colons and slashes. It is a name and is never used as a URL.

Under systemd the process also reads `NOTIFY_SOCKET` and `WATCHDOG_USEC`. Installations with AWS KMS use the [default credential chain](https://docs.aws.amazon.com/sdkref/latest/guide/standardized-credentials.html) of the AWS SDK.

## Addresses

What `LISTEN` serves depends on its certificates. With `KUO_READS=1` it also has `GET /ORIGIN_SHA256/checkpoint` in the three cases.

| `LISTEN` | Who connects | Serves |
|---|---|---|
| Plain HTTP | A proxy on the same host | `POST /add-checkpoint`, `GET /livez`, `GET /readyz` and `GET /metrics` |
| `KUO_TLS`, version 1.2 or later | Anyone, or a load balancer | `POST /add-checkpoint` and `GET /readyz` |
| `KUO_MTLS`, version 1.3 | A gateway with its own certificate | The same as plain HTTP |

`KUO_MONITOR_LISTEN` serves probes and metrics when `KUO_TLS`, `KUO_MTLS` or `KUO_MONITOR` is set, and the last checkpoint with `KUO_MONITOR=1`.

Keep plain HTTP on the loopback interface behind a TLS proxy that only forwards `POST /add-checkpoint` and, with `KUO_READS=1`, `GET /*/checkpoint`. In production a witness only listens elsewhere with `KUO_TLS` or `KUO_MTLS`.

The public `GET /readyz` returns 204 or 503 and nothing else, and repeats its last answer for one second. A disk that does not answer within a second also gives a 503. Each witness holds at most 2,048 connections, and the rest wait.

A submission has two seconds to arrive and takes one of the `KUO_MAX_INFLIGHT` places only when it is complete. Submissions with a valid client token arrive in places of their own, so nobody else can hold them with slow uploads. A proxy or a load balancer should still receive the whole body before it opens a connection, and limit the connections of each address. Without one in front, set `KUO_MAX_PER_ADDRESS`. Behind one, leave it out, because every connection has the address of the proxy.

The path of a public checkpoint has the SHA-256 of the origin in hexadecimal, as in the [C2SP protocol](https://c2sp.org/tlog-witness). The reply can be cached for one minute, and for most of an hour while the witness does not answer. A cache in front of it can serve any number of readers.

## Lists of logs

The witness always follows the log of `KUO_LOG_ORIGIN`, the main one. `KUO_LOG_LISTS` adds the logs of one or more lists in the format of the [Witness Network](https://witness-network.org/log-list-format), up to 10,000 logs in total. A list is an HTTPS address or an absolute path.

```text
logs/v0

vkey example.org/log+a1b2c3d4+AQIDBAUG...
origin example.org/log/2026
qpd 1440
contact ops@example.org
```

| Line | Meaning |
|---|---|
| `vkey` | Verifier key of the log, Ed25519 or ML-DSA-44 |
| `origin` | First line of its checkpoints, when it is not the name of the key |
| `qpd` | Submissions that the log may make in a day |
| `contact` | Who answers for the log |

A list has up to 20,000 entries, 8 MiB and 4,096 bytes in each line. A longer one is not read, and the witness continues with what it knew. An entry with a key that the witness does not support is skipped.

The witness reads the lists when it starts, when its limits change and every 15 minutes. A server can ask for a shorter time with `Cache-Control: max-age`, down to one minute. New entries are added and a new `qpd` applies to the logs it already follows. The witness keeps the last entry of each log for the next start. When an entry disappears, or its key changes, it continues with the log as it was. `kuorun unfollow` stops following it.

With `KUO_LISTED_ONLY=1` the lists also decide when to stop. A log that has been missing from all of them for a day is paused, and submissions to it receive a 404. Its state stays, so it continues from there if it returns. The day only counts while every list can be read, and starts again with the process.

Logs from a list submit without a token. They share `KUO_PUBLIC_RPM`, and each of them has its own daily allowance, which it can save for up to a day. A new log starts with one hour of it. One log can use a quarter of `KUO_PUBLIC_RPM` at once, or 10 submissions if that is more. While the main log submits without a token by `KUO_PUBLIC_MAIN`, a quarter is kept for it. Repeated submissions of the same tree have a separate allowance and use half of `KUO_PUBLIC_RPM` at most.

A submission counts once the witness has signed it, even if its client leaves without the answer. Nobody can then spend the allowance of a log without its key. At most two submissions without a token wait for the previous one of the same log, and the rest receive a 503.

## Client limits

Without `KUO_CLIENTS` every submission to the main log shares `KUO_RPM`. With it, each client sends its own token as `Authorization: Bearer TOKEN`, and a submission without one is refused. When a list has the main log with the same key, the log also submits without a token, like the others on the list, until it has been missing for a day. `KUO_PUBLIC_MAIN=1` admits those submissions without a list when the main log is public, within `KUO_PUBLIC_RPM`. That is what a [heartbeat](heartbeat.md) log needs. A token has 64 characters and the witness only stores its SHA-256. This creates one:

```sh
openssl rand -hex 32
```

Staging accepts a plain map from token hash to submissions per minute. The sum cannot exceed `KUO_RPM`.

```json
{"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08": 60}
```

Production requires the second version of the file, which names the witness that it belongs to. An operator listed in the Kuorun console gets the file from its reservations with [`kuorun sync`](operation.md#client-limits-from-the-kuorun-console). Any other program can write it with these fields:

| Field | Meaning |
|---|---|
| `Stage` | Same as `KUO_STAGE` |
| `Node` | Name of the witness |
| `Policy.Origin` | Same as `KUO_LOG_ORIGIN` |
| `Policy.Ed`, `Policy.PQ` | Raw public keys in base64. `PQ` is empty for a witness without ML-DSA-44 |
| `Policy.Revision` | UUID of this version of the limits |
| `Policy.Slots` | Largest number of clients, up to 1000 |
| `Policy.RPM`, `Policy.PerClient` | Total limit, which cannot exceed `KUO_RPM` when that is set, and the largest limit of one client |
| `Policy.Checksum` | SHA-256 described below |
| `Clients` | List of `ID` (UUID), `Hash` (SHA-256 of the token) and `RPM` |
| `Probe` | Hash of a token of the operator, admitted once a minute. Only valid, and required, while `Clients` is empty |

The checksum covers the UTF-8 text of these values separated by `|`. The allocations are `ID:RPM` pairs in alphabetical order separated by commas.

```text
kuorun-limits-v2|Stage|Revision|Node|Origin|Ed|PQ|Slots|RPM|PerClient|Allocations
```

The checksum lets a gateway and its witness confirm that they apply the same limits. It is not a signature. `kuorun check ROOT` validates the file against an installation and prints the public host name of its gateway.

Replace the file atomically. The process looks for a new one every ten seconds, or at once with `SIGHUP`. The current minute is kept. A file that is invalid or belongs to another witness changes nothing. A witness with `KUO_LOG_LISTS` or `KUO_PUBLIC_MAIN` can start before its first file exists. In a container, mount the directory instead of the file, or the new version will not be visible.

## Outside counter

`KUO_COUNTER` is a place that is not restored together with the host. The witness keeps a number in `guard` and there, and compares both before it starts. When both volumes come back from the same earlier moment, their number is older than the one outside and the witness does not start.

| Place | Example |
|---|---|
| Bucket in Amazon S3 | `s3://BUCKET/PATH?region=eu-central-1` |
| Directory that another host stores | `/mnt/elsewhere` |

Each witness uses its own object or file, with its name and a part of its identity, so several can share a place. A bucket needs `s3:GetObject` and `s3:PutObject` for that path and `s3:ListBucket` for the bucket, and the host needs credentials as with [AWS KMS](custody.md#aws-kms). The number has no secrets. Give the place another administrator when you can, and never restore it from a backup.

The systemd unit only lets the witness write in its volumes. For a directory, add it with `systemctl edit kuorun-witness@NAME`:

```ini
[Unit]
RequiresMountsFor=/mnt/elsewhere

[Service]
ReadWritePaths=/mnt/elsewhere
```

The witness tries to advance the number once a minute while there are new cosignatures. A number covers what was stored before it left, and only once the place has confirmed it. Volumes restored to a moment after the last confirmed advance cannot be told from the last ones.

**The allowance.** From the start of the first update that no confirmed number covers, the witness signs for five minutes at most. A request without an answer does not extend it. Then it stops with the fault `counter` and signs again by itself when an advance is confirmed. A checkpoint stored at that limit, or left by an interrupted write, is not served by `KUO_READS` either until then. The cosignatures made in that time are the most that a restore can hide. With a place that answers there is usually about a minute of them, but only the five minutes are a limit.

**Moving to another host.** A copy of the volumes put into service on another host moves the number, and the first host stops at its next attempt to advance. The allowance does not start with the move. A first host that was idle starts it with its next cosignature, whenever that is, and until it stops both can sign. Always stop the first host before you start the other one. When several copies start at once, only one of them does.

The witness does not start without the place. `kuorun_counter_behind_seconds` is the age of the first update without cover.

Witnesses that share one place stop together when it fails. Use different ones for the witnesses that a client needs at the same time.

The number also shows a copy. If the volumes are copied and both hosts run, the number of one of them stops being valid. That one stops with an `integrity` fault at its next attempt to advance, or with `counter` when its allowance ends.

Once a witness has a counter it does not start without `KUO_COUNTER`, because a host restored as a whole can have its earlier settings. Set it to `none` to stop using it on purpose.

## Certificates

`KUO_TLS`, `KUO_MTLS` and the second argument of `kuorun gateway` name a directory with PEM files:

| File | Contents |
|---|---|
| `cert.pem` | Own certificate, followed by the intermediate ones. With `KUO_MTLS` it covers the private IP address of the witness |
| `key.pem` | Its private key |
| `peer-ca.pem` | Authorities that sign the certificate of the other side. Not used with `KUO_TLS` |

`SIGHUP` reads them again for new connections. A certificate that does not match its key changes nothing. `kuorun_tls_expiry_seconds` has the expiry date.

## Files of an installation

| File | Contents |
|---|---|
| `keys/log` | Verifier key of the log |
| `keys/public`, `keys/pq-public` | Verifier keys of the witness |
| `keys/private`, `keys/pq-private` | Local private keys |
| `keys/kms.json` | Pins of the AWS KMS keys, instead of the private keys |
| `state/latest` | Last accepted checkpoint with its cosignatures |
| `guard/head` | Marker of that checkpoint |
| `guard/next` | Update in progress |
| `guard/lock` | Lock of the only writer |
| `guard/log` | Entry of the main log while a list has it |
| `guard/maintenance` | Present while the witness is drained |
| `guard/counter` | Number compared with the [outside counter](#outside-counter) |
| `guard/clock` | Decision of the operator about the clock |
| `guard/conflicts/` | Pairs of conflicting checkpoints, up to 16 of the main log and 4 of each of the others |
| `state/logs/ORIGIN_SHA256/latest` | The same as `state/latest` for a log from a list |
| `guard/logs/ORIGIN_SHA256/` | Its `head`, `next` and `clock`, its entry in the list, and `ended` when it is no longer followed |

Directories have permissions `0700` and files `0600`. The service only writes in `state` and `guard`. See the [architecture](architecture.md) for why these are two volumes.
