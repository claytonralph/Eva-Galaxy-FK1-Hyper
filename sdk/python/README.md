# FK1 Hyper 1.0 Python modules

Use `hvclient.Client` with the matching native engine and signer. `hvoperator.py` supplies the graphical interface; `hvprovision.py` creates identities and protected stores; `hvprofiles.py` handles connection profiles; `hvsecurestage.py`, `hvresume.py` and `hvgui_transfer.py` implement the encrypted file workflow. Dependencies are in `requirements-staging.txt`.

Keep keys in trusted private directories and independently verify peer fingerprints. Queue and ACK events have different meanings; see the channel semantics. The historical technical guide in `README-HISTORY.md` documents the API, commands and successive transfer protocols. Use the latest encrypted staging path and do not infer current Windows deployment support from older checkpoints.
