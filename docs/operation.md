# Operator guide

This guide installs a witness for a real log on Linux and keeps it running. [Configuration](configuration.md) lists every variable, and the [architecture](architecture.md) explains why the files are arranged as they are.

## Before you start

- Obtain the verifier key of the main log through a trusted channel, not from the log itself. The name in the key must be the first line of its checkpoints. More logs can come from [lists](#following-more-logs) later.
- Choose a permanent name for the witness, such as `atlas-01`. It is part of its keys.
- Prepare two volumes, one for `state` and one for `guard`. They must never be restored together, and an [outside counter](configuration.md#outside-counter) notices it if they are. Do not share their disks with other busy programs. Each signature waits for both writes, so the delay of the disk is most of the delay of the witness.
- Synchronize the clock, and enable the service that waits for it when the system starts, such as `chrony-wait` or `systemd-time-wait-sync`. The witness starts after `time-sync.target`.
- Decide between local keys and [AWS KMS](custody.md).

## Installation with systemd

```sh
go build -trimpath -o kuorun ./cmd/kuorun
sudo useradd --system --home-dir /var/lib/kuorun --shell /usr/sbin/nologin kuorun
sudo install -m 0755 kuorun /usr/local/bin/kuorun
sudo install -m 0644 deploy/systemd/* /etc/systemd/system/
sudo install -d -m 0755 /etc/kuorun
sudo install -m 0600 deploy/witness.env.example /etc/kuorun/atlas-01.env
sudo install -d -m 0700 -o kuorun -g kuorun /var/lib/kuorun/atlas-01
```

Edit `/etc/kuorun/atlas-01.env` and set `KUO_STAGE`, `KUO_LOG_ORIGIN` and `KUO_COUNTER`. Mount the two volumes at `/var/lib/kuorun/atlas-01/state` and `/var/lib/kuorun/atlas-01/guard`, owned by `kuorun` with permissions `0700`. Then create the keys and review the result with the account and the environment of the service:

```sh
run() { sudo -u kuorun env KUO_STAGE=staging KUO_LOG_ORIGIN=example.org/log \
  KUO_COUNTER=/mnt/elsewhere kuorun "$@"; }

run init-hybrid /var/lib/kuorun/atlas-01 atlas-01 "$LOG_KEY"
run doctor /var/lib/kuorun/atlas-01
sudo systemctl enable --now kuorun-witness@atlas-01
```

`init-hybrid` prints the verifier keys. Give them to the clients through a channel that they can authenticate. Never run it on an existing installation.

`kuorun doctor` checks permissions, volumes, write times, private keys, continuity, the last signatures, the clock, external keys, client limits, certificates and the listener. It does not sign checkpoints or change the state. With AWS KMS it makes one test signature per key.

## Installation in a container

`docker build -t kuorun .` creates an image with only the binary, the root certificates and the licences. [`deploy/compose.yaml`](../deploy/compose.yaml) has the recommended limits. The process runs as UID 65532, so that account must own the four directories.

In production a container listens outside its own loopback interface, so it needs `KUO_TLS` or `KUO_MTLS`. For the second, add [`compose.production.yaml`](../deploy/compose.production.yaml), which mounts the certificates and publishes the port on a private address for the [gateway](gateway.md):

```sh
docker compose -f compose.yaml -f compose.production.yaml up -d
```

Run the gateway with systemd, or in a container with the network of its host. It only listens on loopback in production and a TLS proxy must reach it there.

Point the health check of the orchestrator at `kuorun probe livez`. Do not restart the container because `readyz` fails: maintenance and temporary faults are not solved by a restart.

## Publishing the service

There are three ways, and [Configuration](configuration.md#addresses) lists what each of them serves:

- **A TLS proxy on the same host.** The witness speaks plain HTTP on the loopback interface. The proxy only forwards `POST /add-checkpoint`.
- **A load balancer, or nothing, in front.** Set `KUO_TLS` to a directory with the certificate. A load balancer checks `GET /readyz` over HTTPS and expects a 204. With nothing in front, set `KUO_MAX_PER_ADDRESS` too, for example to 32.
- **A [gateway](gateway.md) on another host.** The witness stays in a private network with `KUO_MTLS`.

With `KUO_READS=1`, publish `GET /*/checkpoint` too, through a cache. Never publish the metrics or the monitor. Whatever is in front should receive the whole request before it forwards it, and limit the connections of each address.

Several witnesses can share a host. Give each its own `LISTEN` and, if it uses `KUO_TLS`, `KUO_MTLS` or `KUO_MONITOR`, its own `KUO_MONITOR_LISTEN`.

## Following more logs

Set `KUO_LOG_LISTS` to the [lists](configuration.md#lists-of-logs) that you trust and restart the service once. New entries go into service within 16 minutes. `systemctl reload` reads the lists at once.

Whoever controls a list can add logs to your witness, up to the limits you set. They cannot change one that you already follow, and they only pause one if you set `KUO_LISTED_ONLY=1`.

```sh
run logs $ROOT                          # Every log, its size and its last signature
run unfollow $ROOT example.org/log      # Stop following one
run follow $ROOT example.org/log        # Continue with it later
```

Both take effect at once. The witness keeps the last checkpoint of the log and continues from it. A list alone never brings back a log that you ended.

With 10,000 logs the process uses about 70 MB of memory, 40 MB in `state` and 160 MB in `guard`. Each log has up to seven files and directories in `guard`, so check that a small volume has enough inodes.

## Health

| Address | Meaning |
|---|---|
| `GET /livez` | 204 while the process answers, also during maintenance |
| `GET /readyz` | 204 when the witness would sign a valid submission. 503 during maintenance, a fault, a wrong clock or a blocked disk |
| `GET /metrics` | Prometheus text format |

With `KUO_TLS` the public listener only has the second one. The rest are on the monitor address.

A witness with little traffic can be ready and still fail when a submission arrives. A [heartbeat](heartbeat.md) log submits a real one every minute.

These metrics deserve an alert:

| Metric | Alert when |
|---|---|
| `kuorun_ready` | It is 0 outside maintenance |
| `kuorun_fault{kind}` | Any kind is 1. `integrity` needs a person |
| `kuorun_logs_closed` | It is not 0. The evidence of a log does not match or cannot be read |
| `kuorun_log_list_read_seconds` | It is more than an hour old. A list cannot be read |
| `kuorun_public_limited_total` | It keeps growing. Logs from lists are being turned away |
| `kuorun_errors_total` | It grows. A valid submission got no signature because of the witness. The ones it refuses are only in `kuorun_requests_total` |
| `kuorun_signing_seconds` | Its 99th percentile comes close to what you have promised |
| `kuorun_last_success_seconds` | It is older than the usual interval of the log |
| `kuorun_conflict_evidence` | It is not 0 |
| `kuorun_clock_behind_seconds` | It is not 0 |
| `kuorun_counter_behind_seconds` | It is more than 150. The place of the outside counter does not answer, and the witness stops signing at 300 |
| `kuorun_busy_total` | It keeps growing. Clients are being turned away |
| `kuorun_tls_expiry_seconds` | The certificate expires within 30 days |

Counters start again with the process. The time of the last cosignature does not. The log is JSON on standard error and never has tokens, keys or client identifiers.

### Reporting to the Kuorun console

This is optional. `kuorun pulse` sends the status once and `kuorun-pulse@.timer` runs it every minute. Set `KUO_PORTAL` in the environment file and store the token as `/etc/kuorun/atlas-01.token` with permissions `0600`. The report has the status, the load, the version and the checksum of the client limits. The witness does not depend on it to sign.

### Client limits from the Kuorun console

This is also optional. `kuorun sync` asks the console for the reservations of a witness once a minute and keeps its limits like them, so a new client needs nothing from the operator. Add these lines to the environment file. The console shows them with their values:

```sh
KUO_PORTAL=https://app.kuo.run
KUO_CLIENTS=/var/lib/kuorun/atlas-01/limits/current/limits.json
KUO_LOG_LISTS=https://app.kuo.run/api/logs/REFERENCE
KUO_READS=1
```

```sh
sudo systemctl restart kuorun-witness@atlas-01
sudo systemctl enable --now kuorun-pulse@atlas-01.timer kuorun-sync@atlas-01.timer
```

The witness starts without the limits file and applies it within ten seconds of its arrival, and every new version too. It also reads the list of logs again at that moment. Leave `KUO_RPM` and `KUO_PUBLIC_RPM` out to follow the total of your offer, or set them as ceilings of your own.

The console decides which logs the witness serves and how much each client can submit. It cannot make the witness sign anything that the log did not sign or that contradicts what it already signed, and without the console the last limits stay in force.

The tokens are created on the host of the operator. Each version of the limits has a directory with `limits.json` and one file for each reservation with the token of that client. Clients whose logs come in the list submit without it. Give any other client only its own token, over a channel that both sides can authenticate.

To decide each change yourself, leave `kuorun-sync@` disabled and download the reservations from the console. They have no credentials:

```sh
LIMITS=/var/lib/kuorun/atlas-01/limits
run allocate /tmp/reservations-atlas-01.json $LIMITS/first
sudo -u kuorun ln -sfn first $LIMITS/current
```

For every later change, name the directory in use as the last argument to keep its tokens. Without it, all of them are replaced.

```sh
run allocate /tmp/reservations-atlas-01.json $LIMITS/second $LIMITS/current
sudo -u kuorun ln -sfn second $LIMITS/current
```

A witness with a [gateway](gateway.md) needs the same `limits.json` on both hosts, never the tokens. `kuorun check` shows the checksum in force and the host name of the gateway.

While there are no reservations the directory has a `calibration` token for the operator, which is admitted once a minute. Use it to submit a real checkpoint and measure the capacity of the witness. The first reservation ends it.

## Replies to clients

| Status | Meaning | What the client does |
|---|---|---|
| 200 | The body has the cosignatures | Verifies them and adds them to the checkpoint |
| 400 | The submission cannot be read | Fixes it |
| 401 | Unknown client token | Checks its token |
| 403 | The signature of the log is not valid | Investigates |
| 404 | The witness does not follow this log, or not any more | Checks the origin |
| 409 | `old` is not the size the witness has. The body has the current size | Builds the proof from that size and retries |
| 422 | The consistency proof is not valid, or the log signed another tree of this size | Investigates |
| 429 | The client used its limit | Waits for the time in `Retry-After` |
| 503 | Busy, in maintenance or in a fault, or too many submissions of this log at once | Waits for the time in `Retry-After`, with some random delay |

## Maintenance

```sh
run drain $ROOT
# Wait until kuorun_inflight is 0, then do the work
run resume $ROOT
```

These commands need the account and the environment of the service, so use the `run` helper of the [installation](#installation-with-systemd). A file written by root cannot be read by the witness.

The pause survives a restart. On `SIGTERM` the process has 15 seconds to finish active submissions, so give the supervisor more than that.

New client limits apply by themselves when their file changes. To apply new certificates, replace the files and send `SIGHUP`, for example with `systemctl reload kuorun-witness@atlas-01`. Nobody loses a connection.

To update the binary, drain, stop, replace it, run `kuorun doctor`, start and resume. Going back to an earlier version means changing only the binary. Never go back to earlier data.

### Replacing the host

A new host receives the two original volumes. Stop the witness on the old one first, and check that it cannot start again. Then mount both volumes on the new host, with the same owner and permissions.

- With local keys, move the `keys` directory as well, over a protected channel.
- With AWS KMS the `keys` directory has nothing secret, and this command writes it again from the same name, log key and [pins](custody.md#aws-kms):

  ```sh
  run rejoin-kms $ROOT atlas-01 "$LOG_KEY" pins.json
  run doctor $ROOT
  ```

`rejoin-kms` makes one test signature with each key and compares the state with its marker. It refuses a blank volume, a restored one, another stage, name, log or key, and an installation that already has its `keys`. It never writes in `state` or `guard`. The witness continues from its last checkpoint.

Keep the same `KUO_COUNTER`. If the old host is still running with a copy of the volumes, one of the two stops.

Client limits and tokens are not part of the volumes. Copy that directory, or create it again and give the clients their new tokens.

## Faults

A witness in a fault keeps answering probes and stops signing.

| `kuorun_fault` | Usual cause | What to do |
|---|---|---|
| `storage` | The volume is full or returns errors | Free space or repair it. The witness recovers without a restart |
| `custody` | AWS KMS does not answer or a permission was removed | Restore access. The witness recovers without a restart |
| `clock` | The clock and AWS KMS differ by more than a minute | Synchronize the clock. The witness recovers without a restart |
| `counter` | The [outside counter](configuration.md#outside-counter) has not confirmed an advance within the five minutes | Restore its place or the access. The witness recovers without a restart |
| `integrity` | The state and its marker differ, both went back while the witness was running, the outside counter belongs to other volumes, or KMS answered with another key | Keep both volumes as they are and follow [recovery](#recovery) |

### The clock is late

`kuorun_clock_behind_seconds` shows how far the clock is behind the last cosignature. A small correction solves itself. If the last cosignature was dated in the future by mistake, correct the clock, tell the clients and run `run accept-clock $ROOT`, with the account and the environment of the service.

### The log showed two histories

`guard/conflicts` has both checkpoints, signed by the log. Copy the files, send them to the clients, the log and the other witnesses, and do not accept an explanation without comparing it with what other witnesses saw. The witness continues with the history it had accepted.

### A log is closed

The state and the marker of a log from a list differ, or one of its files cannot be read. The other logs continue. A log that failed to read opens again at the next start once its files can be read. `kuorun doctor` names the log. Keep its files as they are and follow [recovery](#recovery) for that log, with its two directories below `state/logs` and `guard/logs`.

## Backup

A witness that has signed after a backup cannot start from it. This is deliberate: it would sign a history that it no longer remembers. An ordinary copy of `state` is therefore only useful for a witness that has been drained, for example before moving it.

What can restore an active witness is the last checkpoint that it cosigned, byte by byte. Save it after each signature, away from the host, from one of these sources:

- The monitor with `KUO_MONITOR=1`, at `/ORIGIN_SHA256/checkpoint`
- The public read with `KUO_READS=1`, without a cache in between
- An [observer](observer.md), which keeps the checkpoints that it verified

Never copy `guard` or the outside counter, and keep the keys out of ordinary backups. A witness that loses `state` and has no exact copy of its last checkpoint has to retire its keys.

## Recovery

A process or a host that stops at any point needs no recovery when both volumes are intact and their disks stored what they confirmed. Follow these steps when the state volume is lost or damaged and the original `guard` and keys are intact.

1. Stop the witness and make sure that no copy of it is running.
2. Keep a copy of the damaged volume.
3. Prepare a clean volume with the same owner, directories with permissions `0700` and files with `0600`. Write the last cosigned checkpoint of the main log as `state/latest`, without changing a byte, and that of each log from a list as `state/logs/ORIGIN_SHA256/latest`.
4. Start it without client traffic against a checkpoint kept elsewhere:

   ```sh
   run serve-recovered $ROOT latest.checkpoint
   ```

   The witness starts only if the state of the main log matches its marker, has every signature and shows the same tree as the independent checkpoint. A log from a list whose state is not the latest stays closed.
5. Compare the result with the log and with other witnesses, stop it and return to the usual service.

### The outside counter does not match

`the outside counter does not belong to these volumes` means that a later number exists. The volumes are not the last ones, or another copy of this witness has run since. Look for the original volumes and for the other copy. Without the original volumes, retire the keys.

`the outside counter is missing` means that its place lost the number or is another place. Check `KUO_COUNTER` first. If the number was really lost, compare the last checkpoint of the witness with the log and with other witnesses, because nothing else shows now that the volumes are the last ones. Then create it again with the witness stopped:

```sh
run renew-counter $ROOT
```

### When recovery is not possible

If it does not start, do not edit the marker and do not create the installation again with the same keys. When the `guard` volume is lost, or the evidence does not match, retire the keys: tell the clients to remove them and create a witness with a new name.
