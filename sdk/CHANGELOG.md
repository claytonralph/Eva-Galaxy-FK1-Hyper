# Changelog

## CONVERGENCE I (experimental checkpoint 10)

- Fail-closed laboratory append log, durable accepted-record watermark, checksummed metadata. Legacy logs refused.
- Optional external protected snapshot rollback Anchor API; no production provider or CLI integration.
- Preserve independent research branch and application evidence separately; canonical FK-1 unchanged.

## ABSOLUTE IX (experimental)

- Flush captures a fixed outbound barrier and waits for durable local ACK persistence. Fatal/closed empty channels fail closed.
- Close freezes send admission, serialises concurrent Close calls and retains the first outcome. No new wire frame or FK-1 change. Peer final-ACK coordination remains required.
- Added deterministic state-boundary tests and repeated race qualification. See CHECKPOINT-9.md.

## 1.0.0-experimental-construction.1 (ABSOLUTE checkpoint)

- Added native CLI for explicit hybrid identity and dedicated store-key provisioning, pinned peer, connect/listen, send/receive, manual commit, flush/status and close/abort.
- Added authenticated AES-256-GCM single-writer snapshots on Linux/Darwin, explicit Windows refusal, metadata version and identity binding.
- Corrected restored ACK boundary: durable individual attempt reservation, not whole queued batch; wait for persisted ACK before advancing disk window.
- Persist manual commit and responder ordinal; serialize attachment, reserve endpoint signer slots across pre-auth and live sessions; avoid duplicate initial establish.
- Include handed-out/uncommitted bytes in receive window; cancellation and failed store append fail closed.
- Add protected-store and restored-ACK regressions; hardened qualification script; portable builds and CLI crash smoke.
- No FK-1 source changes. PO-IM4 open; no rollback anchor, no formal proof closure.

## v0.2.0-rc1 "TITANIUM" (8 December 2026): experimental release candidate

Incompatible with v0.1 (prototype): the wire format is now version 2.

**Security hardening**

- **Admission.** Rate limit, concurrent-handshake cap and live-session cap, all checked **before** a signer is spawned. Handshake deadline (TCP + TLS + FK-1). HELLO deadline.
- **Flow control.** ACKs advance on application *consumption*, giving end-to-end backpressure. A message window and a byte window (equal on both sides; byte window ≤ 16 MiB) make any over-window peer data a protocol violation.
- **ACK validation.** An ACK beyond the highest sequence ever transmitted is a violation. Stale ACKs are ignored.
- **Strict frame validation.** Version, type, sequence 0, sizes, HELLO body, frames for another channel. Every violation fails the channel closed.
- **Channel identity.** Per-channel incarnation; strictly increasing session ordinal (durable with a Store); ended in-memory channel IDs remembered (bounded). Stale, replayed and colliding attachments are refused.
- **Two-session limit.** At most two live sessions per channel (initiator and responder). Channel cap per Server.

**Durability**

- New `Store` interface and `FileStore`: CRC-protected append-only out-log, atomic metadata, torn-tail recovery, compaction.
- New `ManualCommit` and `Commit(seq)`: at-least-once delivery across crashes, with redelivery limited to messages not yet committed. Resume by calling `Dial` with the same ID and Store; responders restore through `ServerConfig.StoreFor`.

**API**

- `SendContext`, `RecvContext`, `FlushContext`, `Abort`, `Err`, `Wait`.
- `Config.Validate`, `Profile.Apply`, `NewChannelID`.

**Fixes found by the new tests**

- Concurrent metadata saves could race on the temporary file and roll back the on-disk session ordinal. Saves are now serialised and snapshotted inside the lock (durable property test).
- The Server published a channel before setting its end-of-life callback (race detector).
- Memory: empty inbox, sender-buffer and reorder structures are released or compacted, because Go maps and slices never shrink by themselves.

**Tooling**

- `evchannel-auditscan`: detection of LOCK-S equivocation in signer audit journals (PO-IM4, detective only).
- `scripts/regress.sh` and `scripts/qualify_go1273.sh`.

## v0.1 (prototype, 8 December 2026)

- First ACK-based make-before-break channel over FK-1 v0.3.

## ABSOLUTE construction checkpoint 2 (experimental)
Protected snapshot fault-boundary and child-process crash tests, absolute store path, key-material reuse check, native 4,096-signature register test, direct handler fuzz target. FK-1 unchanged. See CHECKPOINT-2.md for exact gate limitations.

## ABSOLUTE construction.3
Native binary and bounded single-file messages, experimental Python subprocess SDK and Tk operator GUI. Explicit peer verification and manual commit. See CHECKPOINT-3.md for actual evidence and open gates. FK-1 untouched.

## ABSOLUTE construction.7 (experimental)
Bounded v2 sender batching, ordered early-event buffering, Linux unnamed-inode final publication, dependency lock and local runtime preflight. Existing transport cryptography, channel Go source and binaries unchanged. See CHECKPOINT-7.md for executed qualification and unresolved gates.

## CONVERGENCE II / checkpoint 11
Opt-in encrypted append-only journal with authenticated high-water manifest, ciphertext-chain verification, optional anchor and strict lifetime capacity. See JOURNAL.md and ../CHECKPOINT-11.md.

## Checkpoint 12 (experimental, untagged)
Two-slot crash-safe journal compaction; retained ciphertext copied verbatim; capacity-pressure rotation; offline compact-store; explicit GUI/Python storage selection and profile v2. See CHECKPOINT-12.md for current evidence and open gates.
