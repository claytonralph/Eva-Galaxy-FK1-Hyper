# HYPERVELOCITY experimental Python client and operator GUI
FINALIS RC1: Python 3 with tkinter for GUI; encrypted staging requires the locked cryptography dependencies. Use matching FINALIS RC1 native CLI and signer. Provision keys, stores, audit directories and a shared channel ID using `../examples/OPERATOR.md`. Independently verify the peer's Ed25519 and ML-DSA-65 public pins. Never exchange private identities or unlock keys.

From the full archive root, on Linux:
```
python3 sdk/python/hvoperator.py --binary platforms/linux-amd64/hypervelocity --signer platforms/linux-amd64/eva-signerd
```
Run once per endpoint. Choose one `listen` and one `connect`, matching address/channel/profile; select own public/encrypted identity and unlock key, the verified peer public file, own audit directory, store and independent store key. Start listener before connector. Use Queue text/file, select received bytes, optionally export to a NEW path (plaintext), then explicitly commit all sequences through selected item only after processing. Flush indicates authenticated peer ACK, not independent proof of consumption. Graceful close after both endpoints observe ACK. Do not expose directly to the Internet. Windows binaries are cross-compiled; protected mode refuses use there. Volatile mode explicitly loses durable recovery. GUI is not a standalone executable; native Linux only tested.

`hvclient.Client` accepts the same explicit paths and configuration. `send(bytes)`, `send_file(path)`, `event(timeout)`, `commit(seq)`, `flush()`, `status()`, `close()`, `abort()`. Drain events continuously; commands are not synchronous confirmations. `queued` does not mean delivered. `close` sends a request; continue reading until `exit`. `abort` terminates the local subprocess; uncommitted messages can redeliver. `save_new(path, bytes)` performs explicit local plaintext export with no overwrite; not atomic with channel commit. File export errors can leave a partial new file. No application exactly-once effect is claimed. No remote filename, automatic write or execution; one message maximum 1,048,550 bytes. For larger files no transfer protocol yet. Keep configuration and exported files in trusted private directories. No GUI telemetry. stderr suppressed by the binding; native CLI is available for diagnostics. Keep GUI inbox below 16 outstanding messages; overflow aborts. Native GUI interaction beyond the tested operations remains unqualified.

Linux integration tests (from this directory):
```
python3 test_client.py ../../platforms/linux-amd64
xvfb-run -a python3 test_gui.py
xvfb-run -a python3 test_gui_native.py ../../platforms/linux-amd64
```
Tests use disposable identities and loopback; not separate host, power loss, native Windows/macOS or production certification.

## Checkpoint 4 additions (supersede earlier limitations where stated)
Use `New local identity/store` in the operator GUI to create a fresh private directory and generate independent native keys and store. Share only the public identity. `Inspect peer pins` displays both public fingerprints; compare them independently. `New channel ID` generates a fresh ID that must be agreed between peers. Use new stores for new channels. The native command `hypervelocity fingerprint -pub PATH` performs the same inspection.

Dedicated large-file transfer (Linux tested; separate from chat GUI): `python3 hvtransfer.py --help`. Use matching fresh protected endpoints and channel ID, verified peer pins, no concurrent chat/other messages. One endpoint listens and the other connects. Run the receive command first. Substitute your own paths, role and shared address/channel. Each peer uses its own private files and the OTHER peer's verified public file.
```
python3 hvtransfer.py receive /private/new-output.bin --mode listen --addr 127.0.0.1:48231 --channel SHARED_32_HEX --binary /path/hypervelocity --signer /path/eva-signerd --pub /own/identity.pub --key /own/identity.key --unlock /own/identity.unlock --peer /peer/identity.pub --audit /own/audit --store /own/store --store-key /own/channel.unlock --verified-peer --accept-plaintext-staging
```
Sender uses `send /private/source.bin`, `--mode connect`, its own identity/store paths and verified receiver pin; omit `--accept-plaintext-staging`. Wait for sender digest and successful close before closing receiver. Both sides report SHA-256. Chunk size 512 KiB; configured limit 256 MiB; only 2,621,477 bytes tested. Receiver writes private **plaintext** staging at explicitly chosen destination, commits after synced writes, verifies digest and publishes without overwriting. Use a private trusted POSIX directory and filesystem supporting hard links and directory fsync. No remote filename. A killed process may leave plaintext temporary files, and previously committed chunks cannot be recovered by this application. For a failed transfer inspect output and staging, then use new channels and stores; never blindly delete or overwrite a published file. No resume, transfer cancellation protocol, exactly-once publication or production certification. Ctrl-C aborts locally. GUI still handles only single-message file transmission. Use ordinary CLI/GUI messaging for those smaller transfers. Windows protected mode remains unsupported.

Tests: `python3 test_transfer.py ../../platforms/linux-amd64` and `xvfb-run -a python3 test_provision_gui.py ../../platforms/linux-amd64` from sdk/python.

## Checkpoint 5: graphical resumable transfer v2 (supersedes v1 limitations where stated)
Both endpoints must select the same v2 workflow. Start receiver/listener first, sender/connector second. Independently verify both peer public fingerprints. Create a fresh store using **New store only** (retains identity), agree a fresh channel ID and configure matching role/profile/address. Select **Receive large file**, explicitly authorise plaintext staging and choose a new output path. Sender selects **Send large file** and source. Progress includes a verified resumed prefix. When sender reports successful final digest/ACK, receiver selects **Finish receiver**. Use **Cancel transfer** for local cancellation; it does not remotely cancel or erase staging. Do not mix v2 with chat or v1.

If interrupted, keep the receiver's `<destination>.hv-partial/` directory, which contains plaintext data, a checkpoint and a lock. Retry using the exact same source, destination and peer public file, but new protected stores and a new agreed channel ID. The sender checks the saved prefix against its own source before skipping. Never alter the journal or use sensitive data in this laboratory prototype. On successful publication staging data/state are removed; the empty directory containing a lock file is retained to avoid concurrent lock-inode replacement. Only after all processes exit, the operator may inspect and manually remove unused staging. If the output already exists, transfer refuses, even if a prior publication was interrupted before acknowledgement. Inspect it manually. No exactly-once publication or trusted rollback prevention. Local cancellation and SIGKILL recovery were tested on Linux; physical power loss was not. No remote filename, automatic overwrite, execution or unencrypted network fallback. Configured maximum 256 MiB remains untested. Windows protected storage is still unsupported.

CLI: use the same arguments as `hvtransfer.py` above, but replace script name with `hvresume.py` on BOTH ends. v1 remains available separately. `hvresume.py --help` describes the flags. Receiver `--accept-plaintext-staging` remains mandatory. Peer ACK is not independent proof of consumption.

Save/load profile explicitly exports/imports local path and connection metadata as plaintext JSON, with no key contents and no trust assertion; it never overwrites an existing file. Reverify both peer fingerprints after load. The profile includes prior channel/store paths, which must be replaced for a fresh transfer. GUI remains a Python/Tk application, not a frozen standalone binary.

Current native Linux tests (from sdk/python):
```
python3 test_resume.py ../../platforms/linux-amd64
python3 test_resume_kill.py ../../platforms/linux-amd64
python3 test_resume_negative.py
xvfb-run -a python3 test_gui_transfer.py ../../platforms/linux-amd64
```

## Checkpoint 6: encrypted receiver staging (GUI default)
The v2 wire protocol and canonical FK-1 have not changed. The new POSIX receiver encrypts all in-progress data and its checkpoint with AES-256-GCM using a separately generated local key, random 96-bit nonces and context-bound associated data (destination, peer binding, total length, full digest, record type and chunk offset). Data is synced before journal replacement and durable commit. On retry it authenticates the journal and each saved chunk, verifies the prefix, and discards uncheckpointed tail bytes. No fallback on authentication failure. File sizes, existence, filesystem metadata and the output path are not hidden. Key material is kept in process memory; this is not protection against live local compromise. Keep the dedicated key outside the staging/data directory, with independent access protection. Back it up securely; without it resume is impossible. Do not copy or repurpose native unlock keys. Entire authenticated snapshots may still be rolled back by a local attacker.

Install the qualified dependency in a suitable isolated Python environment using `python -m pip install -r requirements-staging.txt` (requires access to a trusted package source or externally prepared wheelhouse). Tested with Python 3.13.5, cryptography 46.0.4 and Tk 8.6. Runtime installers/wheels are not included. Native Go tools and ordinary GUI chat still require no cryptography wheel. The Linux GUI install script now checks the dependency.

GUI: choose Receive large file, confirm final plaintext export, select a new destination, then generate a fresh independent staging key or choose the ORIGINAL key for recovery. Sender selects Send large file as before. Use fresh stores/channel IDs on every attempt. Keep `<destination>.hv-secure-partial/` and the key on interruption. A final verified plaintext export is explicit and is published with no overwrite; a crash during publication can leave `export.plain` in the private directory or an existing destination. Inspect those manually, do not automatically delete, overwrite or claim exactly-once. Staging key retained after successful transfer. The directory/lock are retained. The final destination is not encrypted at rest by this application. Legacy plaintext staging is refused by the encrypted receiver; no automatic migration. The old CLI path remains explicit and experimental.

CLI receiver: first `python hvsecurestage.py keygen /private/dedicated.hvstagekey`. Then use `hvresume.py receive` with the same v2 arguments as above, replacing `--accept-plaintext-staging` with `--staging-key /private/dedicated.hvstagekey`. The sender uses ordinary `hvresume.py send`; no staging key is shared. Exactly one receiver staging option required. Do not mix modes or use sensitive data in this laboratory build. POSIX only, trusted local filesystem. Windows protected storage remains blocked.

Tests (from sdk/python):
```
python test_secure_negative.py
python test_secure_capacity.py
python test_secure_resume.py ../../platforms/linux-amd64
python test_secure_kill.py ../../platforms/linux-amd64
xvfb-run -a python test_gui_transfer.py ../../platforms/linux-amd64
```
Local capacity test: 256 MiB, 512 chunks, synthetic wire, NOT network qualification. Native transfer 2,621,477 bytes and separate receiver kill/recovery 1,572,901 bytes passed. Optional `HV_TEST_CHUNKS=32` native test did not complete within 120s; investigate before maximum-size network qualification. No production security certification.

## Checkpoint 7: bounded batched sender and Linux unnamed export
The v2 wire and canonical FK-1 remain unchanged. `hvresume.send(..., batch_chunks=1)` preserves the original stop-and-wait API default. `--batch-chunks 8` enables an explicit bounded sender batch on the CLI; the GUI uses eight 512 KiB chunks (plus framing, below the native 8 MiB window). Receiver commits remain per chunk, after encrypted data and journal persistence. Sender reports batch progress only after cumulative peer ACK. A verified resumed prefix may be reported before new data is sent. The adapter holds at most eight early peer events in an ordered FIFO while awaiting a command response. Overflow fails closed. Batching may leave more in-flight data on cancellation; use fresh channels and stores and trust only the authenticated saved prefix after interruption. No independent proof of peer application consumption.

On Linux the explicit final plaintext export uses an unnamed `O_TMPFILE` inode, syncs and verifies it, then links it into the destination with no overwrite and syncs the directory. This avoids a named intermediate plaintext file before publication. Filesystem and procfs link support are required; failure does not fall back to a named file. No promise of forensic erasure, protection from local compromise, or exactly-once publication. A crash after linking but before final acknowledgement may still leave a completed destination. The other POSIX implementation retains the previous named private temporary file and is unqualified natively. Existing legacy named export remnants are refused, not automatically deleted.

On the qualified Linux x86-64 CPython 3.13 environment the tested dependency lock is in `dependencies/requirements-linux-cpython313.txt` at package root (cryptography 46.0.4, cffi 2.0.0, pycparser 3.0). No wheels or runtime installers were available. Run `python3 sdk/python/hvpreflight.py /trusted/destination/parent` from the full kit, or `python3 python/hvpreflight.py /trusted/destination/parent` from the portable kit, to probe the exact local dependency versions, Tk import, AEAD runtime and Linux filesystem capabilities using non-sensitive temporary data. See dependency README for offline installation instructions. This is not upstream authenticity or production security verification.

New tests: `test_batch.py`, `test_publication.py`, `test_batch_kill.py`, `HV_TEST_CHUNKS=32 HV_TEST_BATCH=8 python test_secure_resume.py ../../platforms/linux-amd64`. The full local transfer suite is available through `sdk/scripts/qualify_transfer.sh`; see current CHECKPOINT-7.md for actual recorded results, not just planned tests. Windows protected storage remains blocked; no native Windows/macOS or frozen GUI qualification.

## CP12 storage selection
The GUI storage dropdown selects snapshot (default) or experimental journal. Choose before creating a new dedicated store and retain the same choice on reopen. Profile v2 records the choice; v1 loads as snapshot. No automatic migration or peer trust. Python Client(..., storage='journal') and provision/provision_store(..., storage='journal') use the native journal. Compaction is automatic at capacity pressure or explicit via offline `hypervelocity compact-store`. See ../JOURNAL.md. Do not downgrade compacted stores or treat this as production rollback protection.
