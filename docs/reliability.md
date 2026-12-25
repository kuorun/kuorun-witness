# Reliability

What has been tested, how to repeat it and what it does not show. The figures come from one Linux workstation on 22 to 25 December 2026, with temporary keys. They are not a commitment.

## Failures covered by tests

| Situation | Expected result | Test |
|---|---|---|
| The process is killed at any point of an update | The next start keeps the previous state or completes the new one | `TestWriterInterruption`, `TestKilledWriter` |
| The process ends while a fault is being repaired or a disk operation is blocked | It keeps its lock until nothing more can be written, so the next process never sees an older state appear | `TestCloseWaitsForRecovery`, `TestCloseDuringStall` |
| Old and new files are mixed across both volumes | Of the eight combinations the five consistent ones start. The other three do not, and nothing is changed | `TestUnfinishedUpdateCannotRollBack` |
| The disk is full or a write fails | 503 without cosignatures. Signing resumes when writes succeed | `TestStorageFaultRecovers` |
| A disk operation blocks | Probes answer at once. The witness is not ready after ten seconds | `TestStalledStorage` |
| The marker is altered while the witness runs | Stopped until a restart, even if the file goes back to its original contents | `TestIntegrityFaultStaysClosed` |
| Both volumes are restored to the same earlier moment | With an outside counter the witness does not start. Without one a normal start accepts them, and a start against a later independent checkpoint does not | `TestVolumesRestoredTogether`, `TestIndependentRecoveryCheckpoint` |
| A copy of the volumes takes over on another host | The first one stops at its next advance | `TestSecondCopyIsNoticed`, `TestHandoverIsNoticedAtTheNextAdvance` |
| It takes over while the first host cannot reach the place of the counter | The first one signs until its allowance ends. When it reaches the place again it stops until someone investigates | `TestHandoverDuringAnOutage` |
| Several copies start at the same time | One of them starts | `TestConcurrentHandover` |
| The place of the outside counter refuses, fails or does not answer | The witness signs until five minutes after the start of the first update without cover, and then answers 503. It signs again by itself. It does not start until the place answers | `TestPlaceOutsideDoesNotAnswer`, `TestPlaceOutsideIsSilent`, `TestLongOutageOfThePlaceOutside`, `TestLongOutageOfTheCounter` |
| The five minutes pass while a request has no answer | It stops all the same, and no attempt to recover opens it | `TestLimitPassesDuringARequest` |
| A cosignature is stored while a number travels | The next number covers it, not that one | `TestSignedDuringARequest` |
| Another fault arrives during an attempt to recover | It stays. An integrity fault stays until a restart | `TestFaultDuringARecovery` |
| The witness has to stop while it stores a cosignature | What was stored stays and the cosignature does not leave | `TestStopWhileStoring` |
| A checkpoint whose cosignature did not leave is read at the public address | The previous one is served until the witness may sign again, also after a restart | `TestWithheldCheckpointIsNotServed`, `TestWithheldCheckpointAndALaterFault` |
| A write reports an error after the new checkpoint reached the disk | Nobody receives it. It has the age of its update, so a recovery publishes it only within the five minutes or after a confirmed advance | `TestInterruptedWriteHasAnAge`, `TestInterruptedWriteWithinTheLimit`, `TestRecoveryAfterAnAdvance` |
| A fault arrives between the decision to sign and the publication | It cannot. It comes before, and nothing is published, or after | `TestFaultWhilePublishing` |
| A log is closed while its last checkpoint waits to be published | It is not published when the others recover | `TestClosedLogPublishesNothing` |
| Both volumes are restored to a moment during an outage, after the number advanced again | The witness does not start | `TestCopyMadeDuringAnOutage` |
| The five minutes pass while the keys sign | The cosignature is not stored and does not leave the process | `TestLimitPassesWhileSigning` |
| A hybrid state lacks one of its signatures | Does not start | `TestRestoreRequiresLocalSignatures` |
| The key service is unreachable, or answers with another key | Recovers after a test signature with both keys, or stays stopped | `TestExternalKeyService` |
| The clock moves behind the last cosignature | Does not sign until it catches up or the operator accepts it | `TestClockBehindLastCosignature` |
| The clock differs from AWS KMS by more than a minute | Does not sign, and no cosignature with that time leaves the process. Signing resumes when the clock is right | `TestClockAhead` |
| The guard volume stops answering | Reported as a storage fault, and not as maintenance | `TestLostGuardIsNotMaintenance` |
| Disk, key service, clock, maintenance and restarts fail at random and together | No signature is lost or contradicted, and every log continues without help | `TestRandomFaults` |
| The log signs two trees of the same size | The second is refused and both are stored | `TestConflictEvidence` |
| A client leaves while its submission is being stored | The write is completed | `TestCommitCancellation` |
| Clients submit more than the witness can process | 503 with `Retry-After`. Refused submissions do not use the limits | `TestBackpressure` |
| One client keeps slow submissions open | It holds at most half of the slots | `TestClientShare` |
| Limits or certificates are renewed | No interruption. An invalid file changes nothing | `TestManagedGateway`, `TestReloadKeepsCurrentMinute`, `TestPublicListener` |
| A host with keys in AWS KMS is replaced | The witness continues from both volumes. One of them blank, restored or from another witness is refused, and nothing is changed | `TestRejoinKMS`, `TestRejoinNeedsBothVolumes` |
| More connections arrive than the listener admits | They wait. The ones in use are not affected | `TestBoundedListener` |
| The heartbeat restarts, or runs twice | Every witness sees one history | `TestWitnessFollowsHeartbeat` |
| A witness of the heartbeat is slow, or its list has an error | The others receive their checkpoint. The last valid list continues | `TestFailuresAreSeparate`, `TestListOfWitnesses` |
| The evidence of one log from a list does not match | That log is closed, also after a restart. The others continue | `TestFollowedLogs`, `TestRestoredLogStaysClosed` |
| The process stops while it adds a log | The log exists complete or not at all | `TestInterruptedAddition` |
| A client or the key service is slow with one log | Only that log waits | `TestLogsDoNotWaitForEachOther`, `TestRemoteKeysSignInParallel` |
| The limits of the console change | They apply without the operator, also the first ones | `TestSyncLimits`, `TestLimitsRenewThemselves` |
| A list is unreachable, invalid or has other keys | The logs that the witness follows continue as they were | `TestFollowedLogs`, `TestRefusedList` |
| The process no longer advances | The service manager restarts it | `TestServiceManager`, `TestStalledProcessLosesWatchdog` |

## Measurements

**Random faults, with shortened times.** During five minutes the disk, the key service, the clock, the place of the outside counter and maintenance failed at random moments, alone and together, and the witness was opened again 972 times. Six logs grew at once. Their clients verified 254,657 cosignatures and received 361,998 refusals. No signature was lost or contradicted, and every log continued without help. The times of the counter were not those of the release: an attempt to advance every 2 milliseconds, an allowance of 8 and 20 to wait for an answer. It advanced 92,943 times, and the witness stopped 4,971 times because it had not.

**Killed writer.** A real process was killed with `SIGKILL` 250 times at random moments while five logs grew at once. Their clients verified 6,845 cosignatures. On 51 occasions the state had been stored and the client had not received the reply, and the next submission continued from that size. Every start worked without help and the size never went back.

**Long outage of the counter, with the real times.** A real process with the times of the release lost the place of its counter, a directory, while a log grew every second. It signed for 5 minutes and 0 seconds, answered 503 until the place came back, and signed again 22 seconds later. The client verified 302 cosignatures of one history. A copy of the volumes made during the outage did not start, once the number had advanced again.

**The same on a real network.** One of the four witnesses of Staging, version 0.1.12, lost the access to its counter in Amazon S3 for 9 minutes and 40 seconds. It stopped at 300 seconds, the other three went on, and it signed again 82 seconds after the access returned. S3 answered with a refusal. A network that drops the packets was tested only with a local replacement, and the changes made after that version have not been repeated on Staging.

**Signing time.** Hybrid witnesses on a consumer SATA disk received checkpoints of growing logs over the loopback interface. Every reply was verified.

| Keys | Submissions of 4,000 logs during a minute | p50 | p99 | Maximum |
|---|---|---|---|---|
| Local | 10 per second | 11 ms | 236 ms | 472 ms |
| Local | 25 per second | 11 ms | 607 ms | 841 ms |
| Local | 50 per second | 10 ms | 46 ms | 340 ms |
| 30 ms for each signature | 10 per second | 72 ms | 85 ms | 116 ms |
| 30 ms for each signature | 25 per second | 72 ms | 78 ms | 117 ms |
| 30 ms for each signature | 50 per second | 77 ms | 693 ms | 871 ms |

No submission was refused in this run. Every update syncs six files, so the disk decides these numbers, not the count of logs. With the state in memory instead, the p99 of the same submissions stayed below 10 ms with local keys and below 68 ms with the slow ones, at every rate. Adding the 4,000 logs took 47 and 74 seconds on the disk, and opening them 0.3.

The opposite case was also seen. While other programs saturated the disk and a single sync took up to three seconds, the witness refused part of the 50 submissions per second with 503 and `Retry-After` instead of letting them pile up. `kuorun doctor` measures your disk. Give the witness one that it does not share.

**Rotating outages.** 1,500 checkpoints were sent to five witnesses during five minutes while they were stopped and started 21 times. The client accepted 1,481 with three of five organizations. It withheld the 19 that were sent while three witnesses were down. All five caught up at the end.

**Memory.** With 10,000 hybrid logs the process uses 174 MB, or 127 MB with `GOMEMLIMIT=120MiB`, and starts in 3.1 seconds. The systemd unit sets a limit of 200 MiB for the runtime below the 256 MB of the service, so the memory of the service is not exceeded by garbage that is still to be collected.

Repeat them with the commands in [CONTRIBUTING.md](../CONTRIBUTING.md#working-on-the-code).

## Other implementations

`sh scripts/interop.sh` builds the programs that two other projects publish and puts them in front of three witnesses, each in its own process. Two of them are hybrid and the policy requires two of the three.

| Program | What was checked |
|---|---|
| [Tessera](https://github.com/transparency-dev/tessera) 1.0.4, a log in files | It obtained the cosignatures of each new tree on its own and published it only with the quorum. `kuorun verify` accepted every checkpoint |
| [Sigsum](https://www.sigsum.org) log server 0.17.0 and tools 1.0.0, with the tree in memory | `sigsum-submit` obtained proofs with the quorum and `sigsum-verify` accepted them, and refused them for another message |

With both of them one witness was killed and the log continued. With two of them down it published nothing new. When they returned they caught up with a consistency proof. A second log with the same key and other entries never obtained a cosignature, and the witnesses kept their tree.

Tessera and Sigsum keep the Ed25519 cosignature and leave out the ML-DSA-44 one. A client that requires both reads the checkpoint of the witness with [`KUO_READS`](configuration.md#addresses).

## What this does not show

- A real power loss, or a disk that confirms writes before storing them
- The behaviour of a cloud volume, a region or AWS KMS. The tests use local replacements of KMS and S3
- Availability of a network. The five witnesses shared one computer and one administrator
- Sustained traffic from many clients over the internet

Measure these with your own infrastructure before you commit to a service level.

## Before production

The limits above hold for the faults that the tests produce. Repeat these steps with the volumes, the keys and the place of the counter that the witness will use, and keep the results:

1. Take the access to the place of the counter away for ten minutes while a log submits. Do it twice, once with a refusal and once with a network that drops the packets. The witness must stop within five minutes of the first update without cover, answer 503 with the fault `counter`, and sign again by itself when the access returns.
2. When the number has advanced again, start a copy of both volumes made during that outage. It must not start.
3. Restore both volumes to an earlier moment. It must not start.
4. Start a copy on another host without stopping the first one, with a test log. The first one must stop at its next advance.
5. Take the access to the key service away and give it back, and stop the host at any moment while it signs.
6. Compare the last checkpoint with the log and with another witness after each step.

A witness that has not passed them is not ready for clients.
