# Public source baseline record

## Preserved source

- Canonical FK-1 `maintenance-B/` tree and all 514 hash-covered entries.
- Complete Hyper SDK and Python desktop sources, matching the corresponding 663 files in the standalone SDK archive byte-for-byte.
- Existing native and portable build tools, qualification harnesses, source dependencies and branding.
- Latest R3 managed Windows setup sources (source only).
- GUARDIAN-derived Inno desktop-only setup and original reference recipe.
- Prior Linux graphical setup scripts, extracted from the tested package without its runtime or compiled applications.

No cryptographic or native engine source was modified in this assembly. The historical installer pin values have not been treated as pins for new builds. Previously compiled applications, managed.zip, dependency archives, generated resource objects and raw private qualification records are excluded. The standalone SDK is integrated directly in the tree rather than duplicated as a ZIP.

## Local preparation checks

- Original supplied source ZIP: SHA-256 manifest checked.
- Canonical hash verification: 514/514.
- Standalone SDK comparison: 663/663 unchanged.
- Python source syntax: all 66 files parsed successfully.
- Python policy, packaging and distribution unit tests: 21 passed.
- Git staging check: all intended files included; no canonical manifest files excluded by ignore rules.
- Workflow YAML syntax checked. Actual Actions execution, Go compilation and native GUI/installer acceptance have not been performed for this assembled public repository.

The Linux fixture harness and workflows are new qualification tooling, not claims of native results. Review candidate build and test outputs after pushing. The executable releases remain separate.
