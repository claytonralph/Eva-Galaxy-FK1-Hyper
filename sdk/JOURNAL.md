# Experimental encrypted journal with compaction (CP12)
Read ../CHECKPOINT-12.md (or CHECKPOINT-12.md in portable packages) for current evidence and limitations. Default remains ProtectedStore. Fresh 32-byte random key dedicated to this store and fresh directory required. Do not reuse a key or convert an existing snapshot. Example:

```sh
hypervelocity store-keygen -out journal.unlock
hypervelocity init-store -journal -store journal-directory -store-key journal.unlock
# With no endpoint running and exclusive access:
hypervelocity compact-store -store journal-directory -store-key journal.unlock
```

Use connect/listen with `-journal -store journal-directory -store-key journal.unlock`. Do not select `-memory`. Go SDK: CreateJournalStore/OpenJournalStore, Compact, Close. Python Client and provisioning accept storage='journal'; GUI choose journal before provisioning or opening the matching store. Snapshot default and version-1 profiles preserved. Never downgrade a compacted store to CP11. The authenticated manifest selects one of two log slots; compaction copies live ciphertext and removes only durably ACKed history. The 256 MiB active log limit remains, automatic compaction on capacity pressure, additional temporary disk space needed. No secure erasure, key rotation, or trusted rollback prevention without an external dedicated qualified anchor. No CLI anchor integration. Windows protected persistence remains unsupported. Run `HV_COMPACT_CAPACITY=1 go test -v ./channel -run '^Test(Journal|Compact)'` using pinned Go, and `HV_JOURNAL=1 python scripts/cli_smoke.py ../platforms/linux-amd64` from sdk/ on Linux. No production qualification.
