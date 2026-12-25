# Architecture

A cosignature states that a checkpoint is the largest tree the witness has seen for a log at a given time. The statement is only useful if the witness does not contradict it, so most of this program deals with keeping that promise when processes, disks and backups fail. It relies on an intact host, on keys that are used nowhere else and on evidence that did not go back unnoticed. The [threat model](threat-model.md) says what is left out.

## The life of a submission

1. The gate receives the whole submission, reserves one of the `KUO_MAX_INFLIGHT` slots and refuses work during maintenance or a fault.
2. The limits authenticate the client and count the submission. One without a token counts when it is signed.
3. The witness verifies the signature of the log and drops any other. The protocol library verifies it again, with the consistency proof against the accepted checkpoint.
4. The witness compares the clock with the time of its last cosignature.
5. Every key signs. The result is verified again as a whole: origin, tree and all signatures.
6. The new state is written to both volumes.
7. The cosignatures are sent to the client.

Steps 3 to 6 run for one submission at a time. If anything fails before step 7, the client receives no signature.

## Two volumes

The accepted checkpoint is in `state`. A marker in `guard` is the SHA-256 of the log key, the witness keys and that checkpoint. `state` can be backed up. `guard` must not be, because its only purpose is to show that `state` is the latest one.

An update has three steps. Each of them writes a temporary file, syncs it, renames it and syncs the directory.

| Step | File | Contents |
|---|---|---|
| 1 | `guard/next` | Marker of the accepted checkpoint, followed by the marker of its replacement |
| 2 | `state/latest` | The replacement |
| 3 | `guard/head` | Marker of the replacement |

When the witness starts it compares both volumes:

| State | Marker | Result |
|---|---|---|
| Matches the marker | | Start |
| Is the replacement in `guard/next` | Is its predecessor in `guard/next` | Finish step 3 and start |
| Anything else | | Refuse to start and change nothing |

An older state never matches, because `guard/next` only authorizes the replacement of the current marker. The witness also verifies the signature of the log and each of its own signatures in the stored checkpoint, so a partial export is not enough to restart a hybrid witness.

While it runs it also remembers the marker of its last checkpoint. If both volumes go back together, for example with a snapshot of a virtual machine that restores only its disks, they match each other but not the process, which stops signing.

Two volumes that went back together while the witness was stopped also match each other. The [outside counter](configuration.md#outside-counter) is for that case. It is a number with a random part, written in `guard` and in another place, and the witness advances both when it starts and once a minute while it signs. Every step goes to `guard` first and outside second, and only replaces the previous number, so an interruption between the two is completed at the next start and two copies of the volumes can never advance the same number. A number that was left halfway is also in the copies made since then, so the witness sends another one after it. Five minutes after the start of the first update that no confirmed number covers, the witness stops signing until an advance is confirmed. An advance that waits for its answer changes nothing, and what is stored meanwhile belongs to the next one. A write that reports an error may have reached the disk all the same, so it counts too, and what a recovery writes again counts from that moment.

A lock file in `guard` admits a single writer. It prevents two processes on the same volumes. It cannot prevent a copy of the keys on another host. A copy of the volumes stops at the counter.

The keys are outside both volumes. With AWS KMS they are only names and public keys, so a new host can write them again when the marker confirms that both volumes belong to them. That is the only thing `kuorun rejoin-kms` does.

## Many logs

One witness can follow many logs with the same keys. Each log has its own state and its own marker, and the marker also covers the key of that log. The main log has them directly below `state` and `guard`, and the rest below `logs`.

All of them share the lock of the installation, and each log has its own turn. A log never has more than one update in progress, so the reasoning of the previous section holds for each of them separately. Updates of different logs run at the same time, and a slow client, disk operation or key only delays its own log. A recovery from a fault waits for the updates in progress and runs alone.

A new log appears in `guard` with a single rename. Before it the log does not exist, and after it the log is complete. A state without a marker is never the start of a log, because that is what a lost `guard` looks like.

The evidence of a log only speaks about that log. When it does not match, the witness closes that log until the next start and continues with the others. In the main log the same finding stops the witness.

## Faults

A fault stops signing without stopping the process. Probes and metrics keep answering.

| Fault | Cause | Recovery |
|---|---|---|
| `storage` | Full disk, I/O errors | Automatic. Retries after 1 to 30 seconds, verifies the state again and completes a write on both volumes |
| `custody` | The key service does not answer | Automatic. The same, and both keys must complete a test signature |
| `counter` | Five minutes since the start of the first update that no confirmed number covers | Automatic, when an advance is confirmed |
| `integrity` | Marker and state of the main log differ or went back, an outside counter of other volumes, an invalid stored signature, or a key service that answers with another key | None. Someone has to investigate and restart the process, which repeats every check |

The answer to a client, the public checkpoint and the end of a recovery depend on one decision, taken together with the faults and the age of the counter. While any fault lasts, no new cosignature leaves, not even that of an update of another log that was in progress. It stays stored, and is public once the witness recovers.

An attempt to recover ends only the fault that it repaired. One that arrives meanwhile stays. An integrity fault is never replaced by a later one or cleared by a recovery. Restoring the original file does not clear it either.

A disk that blocks instead of failing is reported after ten seconds. Probes never wait for the operation in progress, and answer 503 when the disk does not let them read either. The systemd watchdog restarts a process that no longer advances.

## The clock

If the clock moves behind the last cosignature, a new signature would state that the witness saw a larger tree at an earlier time. The witness refuses to sign until the clock catches up. When the last cosignature was dated in the future by mistake, the operator can accept the current clock with `kuorun accept-clock ROOT`. The decision is bound to one checkpoint and stops applying after the next signature.

A clock that is ahead is worse, because the log would stop until that time arrives. With AWS KMS every signature is also a reading of another clock. When both differ by more than a minute the witness discards the signature and stops until they agree. With local keys there is no such reference, so synchronize the clock.

## Conflicting histories

Two checkpoints of the same size with different roots, both signed by the log, prove that it showed two histories. The witness refuses the second one, continues with the history it accepted and stores both notes in `guard/conflicts`. Anyone with the public key of the log can verify them.

## Stricter than the protocol

The witness refuses checkpoints with extension lines. It would be signing text that nobody here reads, and some clients reject it.
