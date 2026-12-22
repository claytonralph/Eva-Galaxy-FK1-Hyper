# Native release packaging

The build workflow operates on the exact qualified application commit `bab4f4864618d75e7779b2e6a1f13f0f244570e2`. It does not rerun the previous 4,096-confirmation endurance test. No cryptographic or application code is changed.

Manual workflow: **Build release candidates**. Enable the explicit candidate-scope checkbox only if you are authorised to retain and review the native build outputs and their third-party components. The workflow does not publish a GitHub Release. A public repository's runner artefacts can be accessible to GitHub users; do not enable candidate retention before reviewing the applicable redistribution requirements.

- Linux: builds the current native engines and a relocatable CPython/Tk runtime from the runner's pinned interpreter and wheel versions. Exercises actual installation, first launch, consumer workflow, tamper refusal and removal using the bundled interpreter. Compatibility beyond the Ubuntu 24.04 runner is not established.
- Windows: rebuilds the exact managed desktop, seals the R3 managed setup and launcher with actual component hashes, tests the sealed bundle and inner installation/verification/uninstall. Does not install a system service, create signer accounts or validate actual managed application communication. Do not run that outer candidate on a personal PC until deployment review.
- Assembly: creates source, SDK, modules, developer kit, dependency-input ZIPs and both native candidate archives, with a SHA-256 manifest. The source remains exact; packaging helpers are provided separately.

Native package results must be inspected. Runner build success is not a security review, signing, compatibility or redistribution verdict. See the qualified repository's `CURRENT-RELEASE-GATES.md`. Do not publish unapproved candidates as final installers.
