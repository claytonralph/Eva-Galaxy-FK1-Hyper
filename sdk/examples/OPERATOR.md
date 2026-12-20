# Linux laboratory quick start
Use two independent private directories and the portable executables. The example uses loopback only. `HV` is the absolute path to the hypervelocity binary; `SIGNER` is the absolute path to eva-signerd. Never expose a lab listener directly to the Internet. Commands below create disposable lab identities; no automatic provisioning occurs on connect/listen.

```sh
umask 077
mkdir -m 700 a b a/audit b/audit
for n in a b; do
  "$HV" keygen -name "$n/identity" -unlock "$n/identity.unlock" -new-unlock -signer "$SIGNER"
  "$HV" store-keygen -out "$n/channel.unlock"
  "$HV" init-store -store "$n/store" -store-key "$n/channel.unlock"
done
"$HV" channel-id
```

Copy the printed channel ID into `CID` in both terminals. Verify the printed Ed25519 and ML-DSA-65 public fingerprints through a separate trusted channel. For this loopback test each endpoint reads the other's `identity.pub`. On real hosts exchange only public identity files, never private files, unlock keys or channel store keys. Use the same profile at both ends.

Terminal B:
```sh
"$HV" listen -addr 127.0.0.1:48231 -channel "$CID" -profile P0 \
 -pub b/identity.pub -key b/identity.key -unlock b/identity.unlock \
 -peer a/identity.pub -signer "$SIGNER" -audit b/audit \
 -store b/store -store-key b/channel.unlock
```
Terminal A:
```sh
"$HV" connect -addr 127.0.0.1:48231 -channel "$CID" -profile P0 \
 -pub a/identity.pub -key a/identity.key -unlock a/identity.unlock \
 -peer b/identity.pub -signer "$SIGNER" -audit a/audit \
 -store a/store -store-key a/channel.unlock
```

After `ready`, type `send hello` on A. B receives a JSON message with `seq` and base64 `data`. After processing, type `commit 1` on B (use actual sequence, cumulative). Type `flush` on A; wait for `peer_acknowledged`. Repeat in the reverse direction. `status` prints counters. `close` drains outbound data then closes, `abort` ends immediately. Keep both terminals live until both senders have observed ACKs. To resume, rerun identical commands with intact stores and keys; do not generate replacement keys or stores. A message handed out but not committed can appear again. A crash after commit before external effect is the application's responsibility.

Explicit `-memory` in place of both store flags uses non-durable auto-consumption mode; `commit` is not available in memory mode. Windows is cross-built only and protected mode refuses use there; do not treat it as qualified. macOS is cross-built only. For lab use stdout is intentional message content, not a log. The audit utility reads journal directories (no payload logging): `evchannel-auditscan a/audit b/audit`.

No file transfer, GUI or Windows installer is included. Read SECURITY.md and SEMANTICS.md.

Checkpoint 3 update: `send64 BASE64` sends binary bytes and `send-file PATH` sends a single local regular file (max 1,048,550 bytes); the remote receives opaque bytes with no filename. Optional Python SDK and Tk operator are documented in `../python/README.md`. The previous no-file/no-GUI statement above describes earlier checkpoints; no large-file protocol or Windows installer is included.

FINALIS RC3: use the integrated `eva-signerd` shipped with the application. `keygen` defaults to the sibling signer executable and supports `-signer` for explicit paths. Durable CLI startup checks key separation in that process using a private stdin pipe. Legacy signer binaries do not support this command. Same-account OS isolation and Windows private ACL enforcement remain unqualified.

### FINALIS RC4 two-sided shutdown preparation
On both endpoints run `prepare-close` (Python SDK `prepare_close()` or the GUI Prepare close control). Outbound admission freezes immediately, but receive and commit processing stay available. Commit all processed inbound messages at both endpoints. Wait for `close_prepared` separately on each endpoint, then issue `close` on both. `close_prepared` only reports the local durable outbound ACK barrier, not peer readiness or independent consumption. A failed or timed-out preparation does not reopen send admission. The same live channel can retry preparation. This is operator-coordinated shutdown, not an automatic wire protocol.

The ordinary Windows build refuses protected store creation before directory creation and refuses integrated raw storage-key generation. The separately build-tagged `hvwindowsstorage` backend is for native storage qualification only; it requires a fixed local NTFS volume and a strict volume flush. It is not enabled in the distributed application.
