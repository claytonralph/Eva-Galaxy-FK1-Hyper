# Changelog

## 0.2.0 (2026-12-03)

Security and robustness release (research status). Not wire-compatible with 0.1 (record version 2, ALPN `eva-galaxy/0.2`, exporter labels `FK1-v3`).

Security
- Dual-KEM turn: both parties contribute an ML-KEM-768 encapsulation (new TURN-FIN record, no extra round trip).
- Nested FK1-v3 key schedule (one secret per HKDF-Extract), replacing the CONCAT-PRF step.
- Length-prefixed encoding of all signed and hashed messages; exact field lengths checked before signature verification (closes the PO-KS7 encoding ambiguity found while building this release).
- Peer turn-rate limit (token bucket) and local self-limit; `Rekey` returns `ErrRekeyRate` instead of tripping the peer.
- Composite ML-DSA-65 + Ed25519 turn signatures for Go 1.27 builds (`keygen -pq`, `LoadPeerKeys`, `Config.PeerPQ`, ALPN `eva-galaxy/0.2+mldsa65`).

Robustness
- Bounded receive buffer (`MaxPendingBytes`, default 64 MiB; overflow aborts with RecordBound), sender self-limit at half of it, bounded send queue (`MaxQueuedBytes`, default 8 MiB).
- `pack` refuses fields over 65,535 bytes instead of silently truncating the length.

Evidence
- Placebo-controlled detection experiment (16 scenarios × 200 trials): 0 false alarms in 1,600 benign-fault trials; all stolen-key MITM attacks and the signed hijack detected.
- Fuzz targets for wire bytes, authenticated bodies and the decoder.
- Mutants M24–M33; all 33 killed. A vacuous test found by the mutation run was fixed.
- Known-answer vectors for the nested schedule and encodings; v0.1 vs v0.2 benchmarks; CI workflow; `tools/evidence.sh`.

## 0.1.0 (2026-12-02)

First prototype release (research status).

- FK-1 core from the HARDEN candidate: signed hybrid turns, two-sided lock, lifecycle timers, FK1-v2 key schedule.
- Transport: TLS 1.3 with X25519MLKEM768 only, pinned mutual identities, FK-1 epoch 0 from the TLS exporter.
- Commit-on-confirm API: `Recv` returns only confirmed data.
- LC-6 enforced; new test closes the X25519 mutation blind spot (M9).
- Command-line tool: keygen, server, client, demo.
