# Security Model

## Trust boundary

The gateway is trusted to handle an OTP briefly. The Android source relay, VM
workers, PostgreSQL, and the networks between them are separate security
boundaries. Production device-to-gateway and worker-to-gateway traffic use
authenticated TLS; device authentication also binds the device token to a
gateway-issued client-certificate fingerprint. The gateway host must protect
its encryption, fingerprint, signing, and certificate-authority keys.

The Android gateway CA is pinned locally. Mailbox TLS uses hostname
verification through the platform TLS stack; the mailbox is not a general
purpose credential store or message-forwarding service.

## Identity and authorization

- Android creates a non-exportable device key in Android Keystore.
- Enrollment uses a short-lived, device-scoped, one-use token. The gateway
  stores a keyed fingerprint, enforces scope/expiry/replay/rate limits, and
  never needs the token in an ordinary state view.
- Gateway-issued source-profile assignments are Ed25519-signed. The Android
  client validates the signature, device binding, profile shape, selectors,
  parser bounds, timing bounds, revision, and expiry both on receipt and when
  loading encrypted state after restart.
- Worker requests use distinct credentials and optional workspace allowlists.
  The authenticated worker ID must match the worker ID in claim, finalization,
  and verification requests.
- A claim belongs to one capability, run, and worker for a short lease. A lost
  or expired claim becomes `delivery_unknown` and requires a fresh challenge;
  it is never silently reassigned.

## Secret lifecycle

1. SMS, email, or notification content is observed and parsed locally.
2. The Android client sends the OTP only in the authenticated candidate
   operation.
3. The gateway encrypts the OTP with AES-GCM in a short-lived buffer and uses
   keyed fingerprints for source identity and idempotency checks.
4. Gateway snapshots and PostgreSQL capability rows retain ciphertext and
   redacted metadata, not plaintext OTPs or complete source bodies.
5. The authorized worker receives the OTP only in its claim response.
6. Consume, reject, expiry, cancellation, invalidation, claim recovery, or
   delivery uncertainty clears the secret material.

Raw OTPs, complete source bodies, mailbox passwords, enrollment tokens,
private keys, and claim tokens must not appear in logs, UI state, crash data,
ordinary event payloads, prompts, or model context. Synthetic values are
allowed only inside deterministic tests and the local demo.

## Local Android storage

`SecureStore` uses Keystore-protected AES-GCM values for configuration,
credentials, cursors, device tokens, certificates, and the bounded pending
source queue. The local SQLite index stores keyed fingerprints, source
metadata, cursor information, uncertainty, and processed flags. It is not an
authorization source and does not contain raw message bodies. Status text and
non-secret operational metadata may be stored separately.

Re-enrollment or a gateway/device identity change removes device credentials,
assignments, mailbox secrets, cursors, queued source bodies, and local
deduplication state before new authorization is accepted. A persisted profile
assignment is never trusted merely because it was present before a restart.

## Source isolation

Every source candidate is checked against the authenticated device, source
profile, physical binding, channel, workspace-associated challenge, selectors,
parser facts, receipt time, source expiry, cursor baseline, ordering facts, and
deduplication status.

Multiple workspaces may use one device. Observable partitioned profiles can run
concurrently; indistinguishable profiles share an exclusive collision slot and
are queued FIFO. A source event that matches multiple active challenges,
changes identity between attempts, has uncertain direct/notification
deduplication, or has unreliable ordering becomes `ambiguous`.

Direct SMS and notification representations are correlated only within the
bounded 60-second window and with the required normalized sender relationship.
Several possible direct messages remain uncertain rather than being silently
collapsed. IMAP cursors include `UIDVALIDITY`; a changed UID namespace cannot
make old mail appear newer.

## Fail-closed rules

- Unknown, mismatched, stale, expired, late, malformed, or multi-code sources
  are rejected, ignored, or made explicitly ambiguous.
- Missing delivery becomes `no_delivery`; a source outside an attempt window
  cannot satisfy it.
- Tied or unreliable candidate ordering becomes `ambiguous`.
- `available` capability state never counts as successful authentication.
- Cross-workspace, cross-run, cross-device, cross-profile, and cross-worker
  operations fail.
- Assignment, source-binding, certificate, permission, or readiness changes
  invalidate affected work or make it unavailable until a fresh authorized
  configuration is supplied.
- Unknown, malformed, oversized, duplicate-hello, cross-device, or
  non-v2 transport envelopes do not mutate authoritative state.
- Notification observation never performs an action on the target service or
  substitutes accessibility/UI automation for a supported source.
- Production startup refuses to serve without PostgreSQL, protected buffer and
  fingerprint keys, scoped worker credentials, assignment-signing material,
  TLS configuration, device CA material, and enrollment configuration.

## Gateway recovery and event delivery

The PostgreSQL adapter restores the encrypted gateway snapshot and rebuilds
its relational projection. In-flight claim tokens are not restored after a
process restart; those claims become `delivery_unknown`. Background candidate
settlement persists terminal `no_delivery` and `ambiguous` transitions before
the in-memory task can disappear.

Capability events are stored in the transactional event outbox and delivered
at least once. Workers deduplicate by event ID and cursor, then query
authoritative status before claiming. A stale cursor produces an explicit
resynchronization response.

## Certificate and proxy handling

Enrollment returns a gateway-issued device certificate chain and assignment
signing key. Rotation replaces the device token/certificate and invalidates
active work. For a bounded 60-second handoff, the gateway retains only the
previous credential fingerprints and accepts them only as a matching
token/certificate pair. It then revokes the previous certificate and clears
the previous token's authentication path; a second rotation supersedes and
revokes the earlier overlap. The Android client commits the replacement
token, certificate, and assignment-signing key in one encrypted transaction.
The gateway validates the certificate fingerprint either from the direct ASGI
TLS peer certificate or, when configured, from exactly one header supplied by
the trusted reverse-proxy network. The same header from an untrusted peer is
ignored and cannot authenticate a device.

## Operational limitations

The local implementation cannot establish that Android permissions, carrier
delivery, mailbox delivery, notification delivery, process survival, Doze,
reboot, or a deployed TLS/PostgreSQL environment behave correctly on a real
device. Those are physical/deployment acceptance gates. The security model
requires them to fail closed when unavailable; it does not treat lack of an
observation as proof that a provider sent nothing.
