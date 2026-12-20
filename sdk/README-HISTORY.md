# EVA-GALAXY HYPERVELOCITY FK-1 | ABSOLUTE construction checkpoint 1
VTM Labs • Prototype 1.0 target • 1.0.0-experimental-construction.1

Not the final 1.0 release and not production-certified. This is the TITANIUM channel SDK advanced in place; FK-1 maintenance-B is consumed byte-for-byte unchanged. No new transport cryptography, no cryptographic continuity across independent sessions. Read SECURITY.md, SEMANTICS.md and the current gate matrix before use. The prior README and research are preserved in the original HYPERVELOCITY V archive.

## SDK
Module `vtmlabs.local/evachannel`, with `channel/`, native `cmd/hypervelocity`, and detective-only `cmd/evchannel-auditscan`. Run with sibling `maintenance-B/` and Go 1.27.3. API: `Dial`, `Server`, `AcceptContext`, `FK1Endpoint`, `Channel.SendContext`, `RecvContext`, `Commit`, `FlushContext`, `Stats`, `Abort`, `Close`, `ProtectedStore`, profiles P0–P3. `FileStore` remains a plaintext laboratory fixture only. Do not silently migrate legacy metadata. The wire version is 2; the durable metadata schema now requires version 1. A previously existing unversioned store will be refused.

Use a new independent random 32-byte key for each protected endpoint store. `CreateProtectedStore` only creates a new directory; `OpenProtectedStore` only opens authenticated existing state. Use the same channel ID, role, peer and profile on resume. Set `Config.Binding` to a digest of deployment identity pins and role/profile (the CLI does this). Keep the store key separate from the identity unlock key. Explicitly protect the parent directory and keys. Full snapshot rollback is not prevented. No automatic cleartext fallback.

The CLI exchanges bounded text messages; messages are returned as base64 application data on stdout, not a diagnostic log. File transfer, GUI, Python bindings and production deployment are not implemented. See examples/OPERATOR.md. No production private keys ship.

## Checkpoint 11 experimental storage option
See [JOURNAL.md](JOURNAL.md). The default snapshot backend remains unchanged.

## FINALIS RC1 integration
`Server.Close()` stops new attachments and wakes `AcceptContext` (ErrClosed); `Accept` returns nil after closure. It aborts admitted channels but does not close caller-owned stores or listeners. `FK1Endpoint.ServeManaged` is the single-listener application variant: closing the listener closes pending TCP handshakes, waits for workers and aborts admitted channels. The original `Serve` semantics remain available. Neither API proves bilateral acknowledgement or remote application consumption. See FINALIS.md at release root for current scope and gates.

## FINALIS RC3 integration
The integrated `sdk/cmd/eva-signerd` is a derivative of the original canonical command with two narrowly scoped local credential commands. Build it from the SDK module alongside `hypervelocity` and `evchannel-auditscan`; the original canonical `maintenance-B` command and module remain unmodified. The Python GUI and native CLI use the integrated signer for identity provisioning and durable key separation checks. This is process-level separation under a trusted executable and private directory assumption, not isolation from a compromised same-account application. See `FINALIS-RC3.md` for current scope.

Current integrated application adds opt-in automatic finalisation (`AUTO-CLOSE.md`) and a strictly gated Windows native candidate (`WINDOWS-CANDIDATE.md`). The original research and canonical FK-1 source remain separate. No production qualification claim.
