# Journal

A program that acts for somebody, such as a software agent that buys, answers or changes data, leaves its traces in files that its owner can rewrite. `kuorun-journal` keeps those records in a transparency log on your own host and has its checkpoints cosigned by independent witnesses. Afterwards you can show one action to somebody else, with proof that it was in the log at that moment and has not changed.

It is a separate program without AWS code. The witnesses follow the journal like any other log and need no change.

## What leaves your host

Only the checkpoint: the name of the log, how many records it has, one hash and the signature. The content of the records stays in your files. Each record has a random salt, so nobody can guess its content from the hashes that a proof shows.

The name of the log, its size and its rhythm are visible to the witnesses. Do not put personal data in the name.

## Start

```sh
go build -o kuorun-journal ./cmd/kuorun-journal

export KUO_STAGE=staging
kuorun-journal init ./agents logs.example.org/agents     # Prints the verifier key of the log
```

Give that verifier key to the witnesses that will follow the log. Then write `agents/network.json` with your policy and their addresses:

```json
{
  "Policy": {
    "Stage": "staging",
    "Log": "logs.example.org/agents+a1b2c3d4+...",
    "Threshold": 1,
    "QuorumPostQuantum": 1,
    "QuorumBoth": 1,
    "Organizations": {
      "atlas": ["Ed25519 verifier key", "ML-DSA-44 verifier key"]
    }
  },
  "Witnesses": [
    {"name": "atlas", "url": "https://atlas.example.org", "token": "client token, when the witness asks for one"}
  ]
}
```

`Policy` has the fields of the [policy file](observer.md#policy-file). Use several organizations and require more than one, because a single witness proves little. The addresses need HTTPS, except for a loopback IP address in staging. The file is read again in every round, so replace it atomically. While it is missing the journal stores and signs, and its records wait for their cosignatures.

```sh
kuorun-journal serve ./agents &

export KUO_JOURNAL_TOKEN=$PWD/agents/token
echo '{"action": "refund", "order": "A-1042", "amount": "18.00"}' | kuorun-journal add
```

`add` prints the number of the record and its hash once it is on the disk. Every minute with something new, the journal signs one checkpoint and submits it.

## Recording what a program does

**A server of the Model Context Protocol.** Put `kuorun-journal mcp NAME` in front of the command of the server. This is a common configuration of a client:

```json
{
  "mcpServers": {
    "payments": {
      "command": "kuorun-journal",
      "args": ["mcp", "payments", "/usr/local/bin/payments-server", "--region", "eu"],
      "env": {"KUO_JOURNAL_TOKEN": "/etc/kuorun/journal.token"}
    }
  }
}
```

Each request is recorded before the server sees it. If it cannot be recorded, the program receives an error and the server receives nothing. Results are recorded afterwards, each with the number of its request. A result that cannot be recorded is still delivered, because the action is already done and hiding it could make the program repeat it. Contents over 256 KiB are replaced by their size and SHA-256. A message that two programs could read in different ways does not go through, for example one with a repeated name or with `Method` besides `method`. Pings, progress and log messages are not recorded. Only servers that speak through their standard input and output are supported.

**A hook before each action.** Many programs run a command before they act and stop when it ends with the status 2. `kuorun-journal add` reads one JSON object from its standard input and ends with 2 when it could not store it.

**Your own code.** `POST http://127.0.0.1:8090/records` with the token of the journal as `Authorization: Bearer`, `Content-Type: application/json` and one JSON object. The answer is 201 with `index` and `hash`. Wait for it before you act. There is no way to read records over HTTP.

An event is one JSON object of up to 256 KiB, in UTF-8 and without repeated names. The values of names such as `password`, `token` or `api_key` are stored as `[omitted]`. `Omit` in `journal.json` has the list, and case, hyphens and underscores do not matter. It looks at names, not at values, so a secret inside a sentence is stored.

## Proving an action

```sh
kuorun-journal prove ./agents 1042 > refund.tlog-proof
```

The file has the record, its path in the tree and the checkpoint with its cosignatures, in the format of [C2SP tlog-proof](https://c2sp.org/tlog-proof). Whoever receives it learns the content of that record and of no other.

```sh
kuorun-journal verify policy.json refund.tlog-proof
```

`policy.json` is the policy of whoever verifies, or a copy of your `network.json`. They must obtain it, or at least review its keys, from somebody other than the person who gives them the proof. A proof does not expire. It says when enough witnesses had signed, and the journal's own time of the record.

Whoever has the key of a log can sign any text, so a record is only accepted when it is written as a journal writes it. Nobody can prepare one that shows one action to you and another to somebody else. Characters that a terminal obeys or hides are shown as JSON escapes.

## Reviewing the whole journal

```sh
kuorun-journal check ./agents
kuorun-journal check ./agents checkpoint
```

The first reads every record and compares it with what was signed. Whoever has the key of the log can write another journal that passes, so the second also compares it with a checkpoint that was kept elsewhere, such as the one that a [witness publishes](observer.md#reading-the-checkpoint-of-a-witness). It fails when the history was written again or when this is an old copy.

## Removing old content

```sh
kuorun-journal forget ./agents 2027-01-31
```

It removes the content of the days before that date, which can happen while the journal runs. The hashes stay, 32 bytes for each record, so later records can still be proven and earlier proofs remain valid. The removed records cannot be proven again unless you kept their proof. Decide how long to keep them before you start, above all when they have personal data.

## Files

| File | Content |
|---|---|
| `journal.json` | Stage, name of the log, seconds between checkpoints and names to omit |
| `key` | Private key of the log. Secret |
| `token` | What programs need to add records. Secret |
| `network.json` | Policy and witnesses. Secret when it has client tokens |
| `records/DAY` | One record in each line, by UTC day |
| `hashes` | 32 bytes for each record |
| `signed` | Last signed checkpoint, stored before it is submitted |
| `witnessed/DAY` | Checkpoints with their cosignatures. With three hybrid witnesses, about 10 KB each |

| Variable | Default | Use |
|---|---|---|
| `KUO_STAGE` | | `staging` or `production`, only for `init` |
| `KUO_JOURNAL_LISTEN` | `127.0.0.1:8090` | Address of the journal. Only loopback |
| `KUO_JOURNAL_TOKEN` | | Path of the token file, for `add` and `mcp` |

## Installation

The records are worth more when the program that acts cannot touch them. Run the journal with its own account and give the other one only the token.

```sh
sudo install -m 0755 kuorun-journal /usr/local/bin/
sudo useradd --system --home-dir /var/lib/kuorun-journal --shell /usr/sbin/nologin kuorun-journal
sudo install -d -m 0700 -o kuorun-journal -g kuorun-journal /var/lib/kuorun-journal
sudo -u kuorun-journal env KUO_STAGE=production \
  kuorun-journal init /var/lib/kuorun-journal/agents logs.example.org/agents

sudo install -d -m 0755 /etc/kuorun
sudo install -m 0400 -o ACCOUNT /var/lib/kuorun-journal/agents/token /etc/kuorun/journal.token
sudo install -m 0644 deploy/systemd/kuorun-journal.service /etc/systemd/system/
sudo systemctl enable --now kuorun-journal
```

`ACCOUNT` is the one of the program that acts. Keep the credentials of the real service with the MCP server and not with the program that uses it. Otherwise the program can act without passing through the journal.

## Health

`GET /livez` answers while the process runs. `GET /readyz` fails when the last write failed or when a record has waited more than five minutes for its cosignatures. Records are still accepted while witnesses fail.

| Metric | Meaning |
|---|---|
| `kuorun_journal_records` | Records on the disk |
| `kuorun_journal_witnessed_records` | Records with the cosignatures of the policy |
| `kuorun_journal_waiting_seconds` | How long the first record without them has waited |
| `kuorun_journal_storage_failing` | 1 when the last write failed |
| `kuorun_journal_accepted_total{witness}` | Checkpoints accepted |
| `kuorun_journal_failed_total{witness}` | Submissions without a valid cosignature |
| `kuorun_journal_last_success_seconds{witness}` | When the witness last signed, or 0 |

## Backups

Copy the whole directory. While the journal runs, copy `signed`, `witnessed`, `hashes` and `records` in that order, so that nothing refers to a record that the copy does not have.

Never start an old copy when a newer checkpoint may have been signed. The witnesses would refuse it, and its log would have two histories. Create a journal with another name and keep the old one to prove what it has.

## What it proves

- The record was in the log when the witnesses signed, and has not changed since.
- Everyone who asks those witnesses sees the same history.

## What it does not prove

- That the record is true. The journal stores what the program tells it.
- That everything is there. An action that never passed through the journal leaves no trace in it.
- That the action was right, or who decided it.
- The time of a record before its checkpoint was cosigned. Until then, up to a minute with working witnesses, its owner can still change it.
