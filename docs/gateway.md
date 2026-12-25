# Gateway

`kuorun gateway` lets a witness stay in a private network. It receives submissions behind a TLS proxy, applies the client limits and forwards them over mutual TLS. It has no signing keys and no state, so it can be replaced at any time. It listens in plain HTTP for that proxy and does not start with `KUO_TLS` or `KUO_MTLS`.

```text
client ── HTTPS ──> proxy ── HTTP on loopback ──> gateway ── mutual TLS ──> witness
```

## Start

```sh
# On the private network of the operator
LISTEN=10.1.0.4:8443 KUO_MTLS=/etc/kuorun/node-tls KUO_CLIENTS=/etc/kuorun/limits/limits.json \
  kuorun serve /var/lib/kuorun/atlas-01

# On the public side, behind a local TLS proxy
LISTEN=127.0.0.1:8080 KUO_CLIENTS=/etc/kuorun/limits/limits.json \
  kuorun gateway 10.1.0.4:8443 /etc/kuorun/edge-tls
```

The target is a static private IP address and a port. It never comes from a name server, a redirect or a proxy variable.

Use the same limits file on both sides. With the second version of the file, the gateway only accepts submissions for the host name that `kuorun check` prints. The proxy must preserve the original `Host` and only forward `POST /add-checkpoint`.

## Lists of logs and public checkpoints

Set the same `KUO_LOG_LISTS`, `KUO_PUBLIC_MAIN`, `KUO_PUBLIC_RPM` and `KUO_READS` on both sides. The gateway does not read the lists. It forwards submissions without a token and the witness decides whether it follows their log. A gateway that only serves logs from lists, or a main log without client tokens, needs no `KUO_CLIENTS`.

With `KUO_READS=1` the proxy also forwards `GET /*/checkpoint`. Those requests have their own connections to the witness, so readers never take the place of a submission. Put a cache in front of them: the replies say how long a copy is valid, also while the witness does not answer.

## Certificates

Issue one certificate for each side and use them for nothing else. Do not trust a general company authority, because it would admit every certificate that it has signed. To renew them without interrupting the service:

1. Add the new authority to `peer-ca.pem` on the other side, next to the old one, and send `SIGHUP`.
2. Replace `cert.pem` and `key.pem` and send `SIGHUP`.
3. Remove the old authority and send `SIGHUP`.

`kuorun_tls_expiry_seconds` has the expiry date of each side.

## Readiness

`GET /readyz` on the gateway asks the witness over mutual TLS, for two seconds at most. It returns 204 only when the witness is ready and applies the same limits. The probe has its own connections and does not consume client limits. `GET /livez` only describes the gateway.

When the limits change, replace the file of the witness first and then the one of the gateway. The gateway is not ready while the two differ.

## Replies

The gateway relays the replies of the witness and adds its own:

| Status | Meaning |
|---|---|
| 413 | The submission is larger than 64 KiB |
| 421 | The host belongs to another witness |
| 502 | The witness cannot be reached |
| 504 | The witness did not answer in time |

After a 502 or a 504 the update may have been stored. The next attempt receives a 409 with the current size.
