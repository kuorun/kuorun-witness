# Observer

An observer keeps its own chain of the checkpoints of a log. It answers a question that a witness cannot answer about itself: which was its latest state? Run it with a different administration from the witness. It needs no private keys.

## The policy

The observer verifies each checkpoint with a [policy](#policy-file) that you write. Verify the first checkpoint through another channel before you start.

```sh
kuorun observe-init policy.json chain first.checkpoint
```

The command creates the directory `chain` and prints the identifier of the first record. Store the identifier outside this host.

## Following the log

```sh
kuorun observe policy.json chain next.checkpoint proof.json
```

`proof.json` is a JSON list with the RFC 6962 consistency hashes in base64. The observer verifies the signatures, their age, the proof and the order. Each record names the one before it.

Copy every record and its identifier to independent storage before continuing. `HEAD` is a local pointer that anyone with access to the directory can replace, so an audit needs the last identifier from somewhere else:

```sh
kuorun audit-observations policy.json chain IDENTIFIER
```

## Reading the checkpoint of a witness

With `KUO_MONITOR=1` a witness serves its last checkpoint on the loopback interface. The path has the SHA-256 of the origin, as in C2SP tlog-witness.

```sh
id=$(printf '%s' "$KUO_LOG_ORIGIN" | sha256sum | cut -d' ' -f1)
curl --fail --silent --show-error "http://127.0.0.1:8081/$id/checkpoint"
```

A 404 means that there is no checkpoint yet. A 503 means that the state cannot be verified. Do not publish this address.

## Recovering a witness

`kuorun export-observation policy.json chain` prints the last checkpoint. A restored witness can be started against it with `kuorun serve-recovered`, see [recovery](operation.md#recovery).

## Immutable archive

`kuorun archive-s3 policy.json chain BUCKET ACCOUNT` copies the last record to Amazon S3 in `eu-central-1` and prints the object key and version.

- The name of the bucket is `kuorun-STAGE-NAME`, and it belongs to the 12-digit account in the command.
- [Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) must be enabled with a default retention in `COMPLIANCE` mode of 90 days or more. The command checks it first.
- The upload is conditional and never replaces an object.
- The identity needs `s3:GetBucketObjectLockConfiguration` on the bucket and `s3:PutObject` on `checkpoints/*`.

Only the last record is copied, so run the command after each observation. Use a different account from the witness.

## Policy file

The same file is used by `kuorun verify`.

| Field | Meaning |
|---|---|
| `Stage` | `staging` or `production`. The observer requires it |
| `Log` | Verifier key of the log |
| `Threshold` | Organizations that must cosign |
| `QuorumPostQuantum` | Of them, how many must sign with ML-DSA-44 |
| `QuorumBoth` | Of them, how many must sign with both keys |
| `Organizations` | Map from an organization to its verifier keys, up to 32 keys in total |

An organization has one vote, whatever the number of its keys. A cosignature counts for 24 hours, and clocks may differ by five minutes. An invalid signature of a known key makes the whole checkpoint invalid, even when there are enough other votes.

The name `enigm` is reserved for the operator of shared infrastructure in the Kuorun network. Its keys are verified but never count as a vote.

[`internal/policy/testdata/vectors.json`](../internal/policy/testdata/vectors.json) has a policy and a set of valid and invalid checkpoints for testing other implementations.
