# EVA-GALAXY HYPERVELOCITY FK-1 | ABSOLUTE VIII

**Experimental laboratory qualification only.** Use disposable test identities, local private directories, and a private authorised network. No production keys or real payloads. Do not expose a listener to the public internet. No public repository modifications required.

## Restore and compiler

Extract the full checkpoint archive on Linux x86-64, run `python3 verify_package.py`, and verify `SOURCE-SHA256SUMS.txt` with `sha256sum -c SOURCE-SHA256SUMS.txt`. Extract `toolchain/go1.27.3.linux-amd64.tar.gz` into a fresh private directory and add its `go/bin` directory to PATH. Confirm `go version` is `go version go1.27.3 linux/amd64`. The compiler archive is supplied by the prior handover; upstream authenticity has not been independently established. The system needs sufficient free disk space and a trusted local filesystem. The new qualification harnesses use the Python standard library only.

## Long-duration gates

The full archive includes `run-local-qualification.sh`, which verifies the sealed package, validates and temporarily extracts the pinned compiler, then launches one selected gate into a new output directory outside the package. For example `bash run-local-qualification.sh smoke` or `bash run-local-qualification.sh network`. The default is a short smoke, never a long run. Alternatively, from the checkpoint root with the pinned compiler already installed:

```sh
bash sdk/scripts/qualify_endurance.sh platforms/linux-amd64/eva-signerd "$HOME/hv-raw-smoke" smoke
bash sdk/scripts/qualify_endurance.sh platforms/linux-amd64/eva-signerd "$HOME/hv-network-4096" network
bash sdk/scripts/qualify_endurance.sh platforms/linux-amd64/eva-signerd "$HOME/hv-soak-60" soak
bash sdk/scripts/qualify_endurance.sh platforms/linux-amd64/eva-signerd "$HOME/hv-resource-240" resource
```

Each output directory must be new. Execute sequentially on an otherwise quiet host. The full raw network test enforces the canonical signed profile's minimum turn spacing, uses one signer per role and expects 4,096 authenticated epochs at each endpoint, 8,192 LOCK signatures and at least one capacity refusal. It deliberately tests the raw FK-1 transport rather than bypassing HYPERVELOCITY's normal earlier session replacement. Its smoke mode targets six epochs only. The full mode must run to completion; interruption is incomplete. Neither smoke nor 4,096 standalone signer requests closes network capacity.

The 60-minute and four-hour tests use protected stores, genuine native signers and repeated relay severing and signer process termination. The resource mode records heap, RSS, goroutines, descriptors and signer counts; inspect the full time series against agreed resource limits before accepting resource stability. The script does not claim that a zero test exit establishes a flat resource trend. Disk-full, physical power loss and separate-host evidence are distinct.

## Two physical Linux machines

Run `prepare` on each machine in a fresh directory. Example:

```sh
python3 -B sdk/scripts/qualify_peer.py prepare --bin platforms/linux-amd64 --root "$HOME/hv-lab-A"
```

Use a separate root on host B. Exchange **only** the generated `identity.pub` files and the two public fingerprints; compare fingerprints through a separate authenticated channel. Never transfer either identity unlock key, store unlock key, private identity file or store directory. Generate a fresh common channel ID using `platforms/linux-amd64/hypervelocity channel-id` on one host. Use a private LAN address reachable by both, an authorised port, and firewall rules appropriate to the test network.

On host B run the listener first, then on host A run the connector. Substitute the respective local root, received peer public file, independently verified Ed25519 and ML-DSA-65 fingerprint values, common channel ID and the correct address. Use fresh evidence and release-marker paths. Example listener command:

```sh
python3 -B sdk/scripts/qualify_peer.py run \
 --bin platforms/linux-amd64 --root "$HOME/hv-lab-B" \
 --role listen --addr 192.168.1.20:44333 --channel CHANNEL_HEX \
 --peer "$HOME/peer-A.pub" --peer-ed ED_HEX --peer-pq PQ_HEX \
 --rounds 3 --size 65536 --out "$HOME/B.json" --release "$HOME/B.release"
```

The connector uses `--role connect`, the same listener address and channel ID, its own root and its received B public file and verified B pins. Both endpoints generate and verify deterministic synthetic payloads in sequence, commit individually and wait for native cumulative peer ACK. Only after both `A.json.ready` and `B.json.ready` exist should operators create the respective release files (`touch "$HOME/A.release"` and `touch "$HOME/B.release"`). This is a manual completion barrier, not a network security protocol. It avoids closing before the remote sender's final acknowledgement is confirmed. Do not reuse stale markers. Both native processes must exit cleanly before the final JSON result is emitted. Failure/timeouts are not pass results.

Collect the final reports and copies of both stopped signers' audit directories on a trusted collector. Run:

```sh
python3 -B sdk/scripts/qualify_peer.py compare A.json B.json
platforms/linux-amd64/evchannel-auditscan -strict audit-A audit-B
```

The matching-report check verifies crossed digests and pins, not physical separation, report authenticity or independent proof of peer processing. Record independent evidence of the two machines, network topology and execution timestamps. Use completed, frozen copies of journals in trusted directories: the audit validator checks structure and continuity of supplied records, not tamper-proof storage, omitted logs, or preventive enforcement. PO-IM4 remains open.

## Results to retain

Retain raw logs, JSON reports, tool versions, source/binary hashes, network topology and hardware/filesystem details. Share only synthetic test evidence, never private key material. Native Windows and macOS testing, Windows protected persistence, independent review and trusted rollback prevention remain open. No result here constitutes production security certification.
