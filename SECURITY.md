# Security

FK1-Hyper 1.0 is a prototype. It is not yet qualified for confidential or production communications. Independent third-party review is welcome.

Verify peer fingerprints through an independent trusted channel, keep private keys and data stores outside the installation, and do not bypass the native durability or signer access controls. Use only disposable keys and test data during qualification.

For detailed assumptions see [SDK security](sdk/SECURITY.md), [channel semantics](sdk/SEMANTICS.md) and [canonical FK-1 security](maintenance-B/SECURITY.md). No exactly-once effect, proof of application consumption or qualified external rollback anchor is claimed.

Report vulnerabilities privately to the maintainers using GitHub private vulnerability reporting if enabled. Do not include live credentials or private keys in any report.
