# Key custody

A witness has either one Ed25519 key or an Ed25519 and an ML-DSA-44 key. The choice is made when it is created and cannot change. A hybrid witness that loses one key stops.

## Local keys

`kuorun init` and `kuorun init-hybrid` create the keys in the `keys` directory with permissions `0600`. Mount it read-only for the service. Whoever can read these files can sign as the witness, so do not include them in ordinary backups.

## AWS KMS

With `kuorun init-kms ROOT NAME LOG_KEY PINS` the private keys never leave [AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/asymmetric-key-specs.html). Create two asymmetric signing keys in the same region of one account, one `ECC_NIST_EDWARDS25519` and one `ML_DSA_44`, and describe them in a JSON file:

```json
{
  "Stage": "staging",
  "EdARN": "arn:aws:kms:eu-central-1:000000000000:key/00000000-0000-0000-0000-000000000001",
  "PQARN": "arn:aws:kms:eu-central-1:000000000000:key/00000000-0000-0000-0000-000000000002",
  "EdPublic": "base64 of the 32 bytes of the Ed25519 public key",
  "PQPublic": "base64 of the 1312 bytes of the ML-DSA-44 public key"
}
```

Run it only once for each pair of keys. KMS does not know what they have signed, so a second installation with the same pins would start without the history of the first one. To move a witness use [`rejoin-kms`](operation.md#replacing-the-host).

Keep this file. It is not secret, and with it a [new host](operation.md#replacing-the-host) continues the same witness from its two volumes. The order and the spacing of its fields do not matter.

Obtain the public keys through a separate channel and remove their DER wrapping. The witness never asks KMS for them, and it verifies every signature with the pinned key before using it.

The identity of the process only needs [`kms:Sign`](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html) on both keys. Restrict it with the conditions `kms:SigningAlgorithm` (`ED25519_SHA_512` and `ML_DSA_SHAKE_256`) and `kms:MessageType` (`RAW`).

Each checkpoint needs two signing requests. Budget also for the test signatures at start, in `kuorun doctor` and after a fault.

- If KMS does not answer, the witness stops signing and retries.
- If KMS answers with another key, another algorithm or an invalid signature, the witness stops until someone restarts it.
- There is no local fallback key. An installation that has both KMS pins and a private key does not start.

### Someone else runs the process

The keys can belong to a different AWS account than the witness. The holder of the keys grants `kms:Sign` across accounts and can withdraw it at any time.

KMS does not interpret what it signs. While the permission is active, whoever controls the process can request a signature on a contradictory checkpoint. The holder of the keys should record the calls in their own account, run an [observer](observer.md) outside the infrastructure of the witness, and compare the number of signatures with the checkpoints observed. Witnesses that share hosting should not count as independent infrastructure.

## Proof of control

A network can ask an operator to prove that they control the keys before it lists a witness. The operator signs a challenge locally:

```text
kuo.run/STAGE/enroll/UUID/UUID
```

`kuorun prove` signs it with Ed25519. `kuorun prove-hybrid` signs the challenge and both public keys with each key, and prints the result as JSON with the name of the witness, which the network has to list as it is because the verifier keys include it. The commands refuse any other text, and the HTTP service does not sign challenges at all.

The proof shows control of the keys at that moment. It says nothing about who the operator is.

## Rotation

Keys are not replaced in place. Create a new installation with another name, start it from a verified checkpoint, coordinate the change of keys with the clients and then retire the old one. The two must not count as two votes. If a key is compromised, stop the witness first and tell the clients to remove its key.
