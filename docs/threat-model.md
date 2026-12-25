# Threat model

The property to protect is one: a witness must not cosign two histories of a log. This page lists what the program does about each threat and what is left to the operator or to the client.

## Who is involved

| Party | Trusted for |
|---|---|
| Log | Nothing. The witness exists because it may lie |
| Client that submits checkpoints | Nothing |
| Whoever publishes a list of logs | Which logs are worth following. Not for the ones already followed |
| Witness operator | Its own signatures. Not for the signatures of others |
| Host, disks and backups | Assumed to fail, not to be malicious |
| Key service | Keeping the keys. Every signature is checked with a pinned key |
| Client application | Choosing the witnesses it trusts and how many it requires |

## Covered

| Threat | Response |
|---|---|
| The log presents a smaller or inconsistent tree | The witness refuses it |
| The log signs two trees of the same size | The witness refuses the second and stores both as evidence |
| The process or the host stops during an update | The next start finishes the update or keeps the previous state |
| A backup of the state is restored | It does not match the marker and the witness does not start |
| Both volumes go back together while the witness is stopped | With an [outside counter](configuration.md#outside-counter) the witness does not start if the number was confirmed after that moment. Otherwise it starts, and what it no longer remembers is at most the [allowance](configuration.md#outside-counter) |
| A copy of the volumes runs on another host | With an outside counter the first host stops at its next attempt to advance, or when its allowance ends. That is not a time since the move, so stop the first host before |
| Both volumes go back while the witness runs | The process remembers its last checkpoint and stops signing |
| The disk fills up, fails or blocks | No cosignature is released, and the probes say so. The witness recovers when writes succeed again |
| The place of the outside counter stops answering | The witness signs until five minutes after the start of the first update without cover, and continues when an advance is confirmed |
| The key service fails or answers with another key | No cosignature is released. In the second case it stays stopped |
| One of the two signatures of a hybrid witness is missing | No cosignature is released |
| The clock moves back | The witness does not sign with an earlier time |
| The clock moves ahead | With keys in AWS KMS the witness does not sign with a time that the service does not confirm |
| A client floods the witness | Limits per client and in total, limits of size, time and simultaneous work |
| A checkpoint brings signatures of others | They are dropped before anything is signed or stored |
| A list changes the key of a log, removes it or is taken over | The witness continues with the logs it follows. New ones are added up to a limit, and a list that is too long is not read |
| The console that `kuorun sync` asks is taken over | It can change who submits, how much and the logs on its list. It cannot obtain a cosignature that the state does not allow |
| Someone submits to a log from a list without its key, or repeats its checkpoints | Only a signed update uses the allowance of a log. Repetitions have their own |
| One log takes the place of the others | Each log has a part of every minute, few submissions waiting for their turn and little room for evidence |
| Someone asks for signatures and leaves before the answer | They count as the rest |
| Readers flood a public checkpoint | Copies in caches. A read takes none of the places of the submissions, only a connection, so publish it through a cache |
| Two processes use the same installation | The second one does not start |
| Traffic between gateway and witness is intercepted | Mutual TLS with authorities used for nothing else |
| Someone floods a listener without a proxy in front | Limits of connections, also for each address with `KUO_MAX_PER_ADDRESS`, and of size and time. Probes repeat their last answer. Metrics are on another address |
| A new host receives only one of the volumes, or those of another witness | `rejoin-kms` refuses them and writes nothing |

## Not covered

- **Everything restored at once.** Without an outside counter, or when its place goes back too, nothing on the host shows that both volumes are from an earlier moment. The same happens when a KMS witness is created again with keys that it already used. Keep the counter and the last checkpoint under a different administration.
- **Copied keys.** Whoever has the keys can sign anything somewhere else. The writer lock only works on one host, and a copy can run without the counter. AWS KMS avoids the copy but not the misuse of a permission.
- **A malicious administrator of the host.** They can change the program or its memory. An observer elsewhere can show the contradiction later.
- **False entries.** A consistent history can have entries that should not be there. Whoever an entry belongs to has to look for them.
- **Witnesses that are not independent.** Several keys of one organization, or several organizations on one provider, can fail together. The verifier counts organizations and cannot know who is behind each name.
- **Availability.** Below its threshold a client should keep the last verified state. Lowering the threshold to continue removes the protection.
- **Power loss on every disk.** The program syncs files and directories. A disk that confirms writes before storing them can still lose them.

## The journal

`kuorun-journal` runs on the host of whoever has records to protect. That party is the one that a proof has to convince others about, so its own word counts for nothing.

| Threat | Response |
|---|---|
| Whoever runs the journal changes or removes a record after its checkpoint was cosigned | Its proof fails, and the witnesses refuse a history without it |
| The journal stops during a write | A receipt is only given after the write reached the disk. The next start continues with every record that had one |
| A program acts while its records cannot be stored | `add` ends with 2 and `mcp` answers with an error. The server receives nothing |
| A message that two parsers read in different ways | `mcp` refuses repeated names and batches, and forwards the same text that it recorded |
| Another program of the host adds records | It needs the token. Web pages open in a browser of the host cannot send it |
| A program reads what others did | There is no way to read records over HTTP |
| Whoever receives a proof guesses the neighbouring records from their hashes | Each record has 128 random bits |

It does not cover records that are false from the beginning, actions that do not pass through it, or whoever has the key of the log and controls enough witnesses. They can still change a record until its checkpoint is cosigned, which is up to a minute with working witnesses.

## Cryptography

The program defines no algorithms. Ed25519 and SHA-256 come from the Go standard library, ML-DSA-44 from [`filippo.io/mldsa`](https://pkg.go.dev/filippo.io/mldsa), and checkpoints, cosignatures and proofs from the [transparency.dev](https://github.com/transparency-dev) modules. ML-DSA-44 signatures protect against a future quantum computer only when the client requires them.

There has been no external audit.
