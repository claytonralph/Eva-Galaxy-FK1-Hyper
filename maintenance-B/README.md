# Eva-Galaxy

> **v0.3 / v1.0 PROTOTYPE readers:** this README describes the historical v0.2 tree. The current application, its LOCK-S profiles (release on identity-signed agreement, implemented), the E-C1 epoch-0 embargo and mandatory dual-KEM are documented in [README-v03.md](README-v03.md), [docs/SECURITY-v03.md](docs/SECURITY-v03.md) and [docs/SPEC-v03.md](docs/SPEC-v03.md). The research position after Notes 25 and 25-A is summarised in docs/RESEARCH.md and the separate research companion. `CANONICAL-SHA256SUMS.txt` is the source manifest of record; `RELEASE-PARENT-SHA256SUMS.txt` is the historical v0.2 parent manifest and is not expected to match this tree.


**An experimental hybrid post-quantum channel prototype investigating continuous rekeying, confirmation integrity and post-compromise recovery.**

Eva-Galaxy runs the FK-1 ("Flying Key") protocol inside a hybrid post-quantum TLS 1.3 connection. It adds no new cipher: all cryptography is standard (ML-KEM-768, X25519, AES-256-GCM, HKDF/HMAC-SHA-256, cSHAKE256, Ed25519, and ML-DSA-65 when built with Go 1.27). What it adds is a protocol layer.

> **Status: v0.2.0 research prototype.** Not independently reviewed. No security goal is established by a checked proof. Do not use it to protect real data. See [SECURITY.md](SECURITY.md).

## What's new in v0.2

| Change | Why |
| --- | --- |
| **Both sides contribute ML-KEM-768 to every rekey** (three-message turn: TURN, TURN-RESP, TURN-FIN) | Intended to protect the new epoch when one KEM secret remains unknown under the stated assumptions; composition proof remains open. |
| **Nested key schedule (FK1-v3)**: one secret per HKDF-Extract, KEM secrets first, X25519 last | With the root key revealed, one uniform KEM secret is enough under a standard-model HMAC assumption, instead of the unproven CONCAT-PRF assumption of v0.1. |
| **Length-prefixed encoding of every signed and hashed message**, exact field sizes checked *before* signature verification | Addresses the encoding issue in proof obligation PO-KS7; closure is not established: v0.1 joined variable-length fields without delimiters (safe only by accident). |
| **Rekey-rate limit** (peer: 50 turns/s, burst 10; local self-limit at 80%) | Bounds peer-initiated rekey rate and throttles eager local applications; not a denial-of-service guarantee. |
| **Resource bounds**: received-data buffer (64 MiB), send queue (8 MiB), sender self-limit | v0.1 could buffer without limit. |
| **Composite ML-DSA-65 + Ed25519 turn signatures** (Go 1.27 builds, `keygen -pq`) | Requires both signatures; quantum authentication and composition claims remain conditional. |
| Placebo-controlled detection experiment, fuzzing, 10 new mutants, test vectors, CI | Historical evidence for the tested cases only. |

v0.2 does **not** interoperate with v0.1: the record version is 2 and the ALPN profile is `eva-galaxy/0.2`.

## What it does

| Layer | What it provides |
| --- | --- |
| **Application API** | `Recv` releases a message only after its epoch is confirmed by both parties (commit-on-confirm). Tentative data is never handed out and is discarded on abort. Buffers and queues are bounded. |
| **FK-1** | Signed hybrid *turns* (ML-KEM-768 from both sides + X25519 per rekey) for post-compromise recovery; a per-record key chain for forward secrecy; a **two-sided lock** that confirms every record of the closed epoch, intended to detect transcript disagreement under stated assumptions; lifecycle timers and explicit abort reasons. |
| **TLS 1.3** | `X25519MLKEM768` key exchange **only** (classical-only peers are refused); mutual authentication by **pinned** identity keys; FK-1's first epoch is derived from the TLS exporter, using a hybrid key exchange; this does not establish post-quantum authentication. |

The threat it is designed for: an attacker who **copies an endpoint's session memory** (but not its long-term identity key) and then tries to read or alter later traffic. Eva-Galaxy investigates forward secrecy, recovery after a clean rekey, signed-turn authentication and retrospective transcript integrity. These are goals, not established guarantees. NEMESIS II (Notes 21/21-A) reports a conditional confirmation-integrity concern under its compromise model. Independent reproduction and remediation remain open. Local confirmation does not by itself establish the peer's actual transcript under every compromise model, and a timeout is not proof of tampering.

## AXIOM II research limits

There is no universal security non-degradation guarantee relative to TLS alone. Note 22's NDP-1 is an unchecked, property-specific argument for confidentiality, authentication, delivered-data integrity and forward secrecy within its baseline network threat model. It assumes TLS exporter independence (not established for the hybrid group), secure TLS records, content-independent lengths and scheduling, and suitable authentication and separate signing domains. Whether this implementation satisfies every assumption remains open. Classical recovery after a clean authenticated turn is conditional; quantum recovery and multi-epoch composition remain unresolved.

Availability can decrease because confirmation delays delivery and can abort a connection. Signed turns create transferable commitments to encrypted transcripts even with optional ECHO-R disabled; this reduces content deniability under the stated evidence conditions, but does not itself disclose plaintext. Identity isolation and confirmation integrity are unresolved. Release-on-Authenticated-Agreement is a research candidate, not an implemented or proven guarantee. See SECURITY.md and SPEC.md.

## Quick start

Requires Go 1.24 or later; no third-party dependencies. Build with **Go 1.27+** to enable ML-DSA-65.

```sh
go build -o evagalaxy ./cmd/evagalaxy
./evagalaxy demo                     # server and client in one process
```

Two machines:

```sh
./evagalaxy keygen -name server      # add -pq for an ML-DSA-65 key too (Go 1.27 build)
./evagalaxy keygen -name client      # both sides must use -pq, or neither
# exchange the .pub files, compare the printed fingerprints out of band

./evagalaxy server -listen :7443 -key server.key -peer client.pub
./evagalaxy client -connect SERVER:7443 -key client.key -peer server.pub
```

The client sends each typed line; the server echoes it back after legacy v0.2 confirmation. The client reports locally queued requests, received replies and an unresolved reply count at exit. These counts do not establish LOCK-S agreement, remote processing or mutual session completion. `/rekey` forces a turn and `/stats` shows epochs.

## Library use

```go
id, _ := evagalaxy.LoadIdentity("client.key")
peer, peerPQ, _ := evagalaxy.LoadPeerKeys("server.pub") // peerPQ is nil for a classical key
conn, err := evagalaxy.Dial("tcp", "server:7443", evagalaxy.Config{Identity: id, Peer: peer, PeerPQ: peerPQ})
if err != nil { /* handshake failed, peer not pinned, or profiles differ */ }
defer conn.Close()

conn.Send([]byte("pay 10 to Alice"))
msg, err := conn.Recv()   // returns only CONFIRMED data
var ae *evagalaxy.AbortError
if errors.As(err, &ae) && ae.Evidence() {
    // protocol-reported anomaly: investigate; attribution is not established
}
```

Defaults: rekey every 30 s, turn timeout 10 s, maximum unconfirmed epoch age 60 s, at most 100,000 unconfirmed records per direction, 64 MiB of received data held, 8 MiB send queue, at most 50 peer-started turns per second. Data waiting longer than 200 ms triggers an early rekey so that it can be confirmed. Configurations violating LC-6 (TurnInterval + LockTimeout ≥ MaxUnconfirmedAge) are rejected. `Rekey` returns `ErrRekeyRate` if called faster than the limit allows.

## Historical evidence (v0.2.0, Go 1.24.7, 2-vCPU Xeon)

| Check | Result |
| --- | --- |
| FK-1 core tests (state theft, injection, truncation, hijack, replay, KEM break, two-sided detection, timers; new: dual KEM, nested schedule, encoding injectivity, rate limit, forged TURN-FIN, simultaneous turns, test vectors) | 43/43 pass (incl. 3 fuzz seed runs), race detector clean |
| Transport tests (new: buffer bound, send-queue bound, sender self-limit, rekey flood, composite signatures, profile mismatch, wrong PQ key, PQ key files) | 16/16 pass, race clean |
| Mutation check: each security mechanism deliberately broken | **33/33 mutants caught** (10 new for v0.2) |
| **Placebo-controlled detection experiment**: 8 benign fault types × 200 trials vs 7 attacks × 200 trials | **0 false alarms in 1,600 benign-fault trials** (95% upper bound 0.19%); every man-in-the-middle attack with stolen keys and the signed hijack detected 200/200 |
| Fuzzing (wire bytes; authenticated bodies at every turn phase; decoder) | no crashes (20–25 s per target; authenticated-body fuzzing is slow, ~4,000 inputs) |
| Rekey cost, same machine | full v0.2 turn 1.14 ms vs 0.74 ms single-KEM; end-to-end rekey latency 1.28 → 1.52 ms; throughput unchanged within noise |
| ML-DSA-65 path | compiled and run end-to-end against a stand-in with the documented Go 1.27 `crypto/mldsa` API (`tools/check_mldsa_shim.sh`); **not yet run with real ML-DSA** (no Go 1.27 here) |
| Formal models (ProVerif) | **Not executed**; see docs/RESEARCH.md |

Negative findings kept on purpose (placebo experiment): an attacker who injects with stolen keys but does *not* keep re-encrypting causes only an **ambiguous** abort (200/200), not tamper evidence; and in **unsigned** mode a hijacked rekey goes **unnoticed** (200/200). This is why Eva-Galaxy always uses signed mode.

Run them yourself:

```sh
go test -race ./...
bash tools/mutate.sh
EVA_PLACEBO=1 EVA_PLACEBO_N=200 go test -run TestPlacebo -v ./fk1/
bash tools/evidence.sh            # regenerates EVIDENCE.txt
```

## Known limitations

- **Opening authentication is profile-dependent.** The ordinary profile uses Ed25519 certificates; optional APEX uses experimental native ML-DSA-65 TLS authentication, not composite opening authentication. Composite turn signatures require Go 1.27 and both identity pins. Neither profile establishes an end-to-end post-quantum security proof.
- **Dual KEM is not an RNG fix:** in ML-KEM the encapsulator's random coin fixes the shared secret, so a party with a broken random number generator leaks both KEM exchanges it takes part in.
- **Confirmation integrity remains conditional:** NEMESIS II reports a concern; no universal detection or forged-data exclusion guarantee is established.
- **Confirmation costs latency:** a message is released only after a rekey confirms its epoch.
- Double encryption (FK-1 inside TLS); ordered transport only; Go cannot guarantee erasure of secrets; no side-channel review.
- **Proof obligations:** the ORACLE review (Note 19) counted 28: 0 satisfied, 1 established, 4 component-level/idealised, 3 sketched, 3 empirical, 17 open. v0.2 addresses PO-KS7 (encoding) and replaces the CONCAT-PRF step, but nothing has been re-graded by a reviewer.

## Repository

| Path | Contents |
| --- | --- |
| `fk1/` | FK-1 protocol core and its research test suite; `testdata/` holds known-answer vectors |
| `evagalaxy/` | Transport: hybrid PQ TLS 1.3, pinned identities, FK-1 driver, bounded commit-on-confirm API; `mldsa_go127.go` (Go 1.27 only) |
| `cmd/evagalaxy/` | Command-line tool |
| `tools/` | `mutate.sh` (mutation check), `evidence.sh` (regenerates EVIDENCE.txt), `check_mldsa_shim.sh` |
| `docs/evidence/` | Placebo CSV, mutation output, benchmark raw data and comparison |
| `SPEC.md` | Protocol specification v0.2 |
| `docs/RESEARCH.md` | Research history (Notes 14–19) and how claims map to evidence |
| `.github/workflows/ci.yml` | CI: Go 1.24 and 1.27, race tests, placebo experiment, fuzzing, weekly mutation check |

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). "Eva-Galaxy" is a name of Umbra Novus Labs; the licence does not grant trademark rights.
