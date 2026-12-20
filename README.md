<div align="center">
  <img src="docs/images/fk1-hyper-banner.png" alt="EVA-GALAXY FK1-Hyper | Post-quantum communication | 1.0 Prototype" width="100%">
  <br><br>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-3572a5?style=flat-square" alt="Apache 2.0 licence"></a>
  <a href="https://github.com/claytonralph/Eva-Galaxy-FK1-Hyper/actions/workflows/source-checks.yml"><img src="https://github.com/claytonralph/Eva-Galaxy-FK1-Hyper/actions/workflows/source-checks.yml/badge.svg" alt="Source checks"></a>
  <a href="sdk/"><img src="https://img.shields.io/badge/SDK-Go%20%7C%20Python-496aa2?style=flat-square" alt="Go and Python SDK source"></a>
  <a href="#release-availability"><img src="https://img.shields.io/badge/targets-Windows%20%7C%20Linux-496aa2?style=flat-square" alt="Windows and Linux release targets"></a>
  <br><br>
  <a href="#desktop-application"><b>Application</b></a> ·
  <a href="#technology"><b>Technology</b></a> ·
  <a href="#release-availability"><b>Releases</b></a> ·
  <a href="#developer-resources"><b>SDK &amp; development</b></a> ·
  <a href="#support-vtm-labs"><b>Support</b></a>
</div>

---

## Overview

**EVA-GALAXY FK1-Hyper** is the dedicated communications application and channel SDK built upon the EVA-GALAXY Flying Key (FK-1) architecture.

It combines authenticated peer-to-peer communication, continuous cryptographic rekeying, protected message persistence and encrypted file transfer in a native Go engine with a guided graphical desktop interface. The source includes the canonical FK-1 module, application, SDKs and installer engineering for Windows and Linux.

Original architecture and development: **Dr. Ralph Clayton | [VTM Labs](https://vtmlabs.top/)**.

## Desktop application

<div align="center">
  <img src="docs/images/desktop.png" alt="Actual FK1-Hyper 1.0 desktop prototype, showing guided identity creation, contact verification and connection controls" width="780">
</div>

| Workflow | Function |
| --- | --- |
| Identity &amp; connection | Create a protected identity, exchange public identities, verify fingerprints and establish a peer connection. |
| Messages | Send, receive and explicitly acknowledge encrypted messages. |
| Files | Transfer files using encrypted staging, recovery and explicit receipt handling. |
| Settings | Manage connection profiles and applicable storage options. |

The desktop screenshot shows the existing prototype interface. It does not represent a new binary release.

## Technology

<img src="docs/images/fk1-hyper-architecture.png" alt="Two independently verified peers communicate via the native Hyper channel and canonical FK-1 transport, with local protected stores and native signers" width="100%">

| Capability | Architecture |
| --- | --- |
| Hybrid key establishment | X25519 and ML-KEM-768 in the applicable native TLS 1.3 profile |
| Composite identities | Ed25519 and ML-DSA-65 composite authentication |
| Continuous rekeying | Canonical FK-1 signed LOCK epoch confirmation |
| Protected persistence | Authenticated snapshot and journal storage |
| Durable delivery | Explicit receipts and delivery state |
| Encrypted file workflow | Staging, transfer, interruption recovery and publication controls |

Explore the [architecture overview](docs/ARCHITECTURE.md), [canonical FK-1 specification](maintenance-B/SPEC.md) and [channel semantics](sdk/SEMANTICS.md) for precise protocol behaviour.

## Release availability

| Platform | Source | Installable 1.0 prototype |
| --- | --- | --- |
| Windows x64 | [Available](installer-managed/) | Native qualification pending |
| Linux x64 | [Available](installer/linux/) | Native qualification pending |
| macOS | Source retained | Deferred |

**Source is available now under Apache 2.0.** Approved application downloads will be published through [GitHub Releases](https://github.com/claytonralph/Eva-Galaxy-FK1-Hyper/releases) after the [release gates](CURRENT-RELEASE-GATES.md) are met.

[View release status](RELEASE-STATUS.md) · [GitHub Actions](https://github.com/claytonralph/Eva-Galaxy-FK1-Hyper/actions) · [Report an issue](https://github.com/claytonralph/Eva-Galaxy-FK1-Hyper/issues)

## Developer resources

| Resource | Purpose |
| --- | --- |
| [Developer guide](docs/DEVELOPMENT.md) | Build prerequisites, local development and native qualification |
| [Go channel SDK](sdk/README.md) | Hyper channel API, Go engine and native commands |
| [Python modules](sdk/python/README.md) | Native client interface, desktop modules and encrypted file tooling |
| [SDK examples](sdk/examples/SDK.md) | SDK integration and usage |
| [Operator guide](sdk/examples/OPERATOR.md) | Application and native client workflows |
| [Canonical FK-1](maintenance-B/README.md) | Transport specification, implementation and tests |
| [Installer engineering](installer/) | Linux graphical setup and GUARDIAN-derived Inno Setup source |
| [Managed Windows setup](installer-managed/README.md) | Managed launcher, deployment controller and durability components |
| [Native build tools](release-tools/README.md) | Native desktop entry point, packaging and audit utilities |
| [Qualification tools](finalis/) | Native qualification and bundled-runtime engineering |
| [Dependencies](dependencies/) | Pinned dependency versions and requirements |
| [CI workflows](.github/workflows/) | Source and manual native qualification workflows |

The reference native Go toolchain is **1.27.3**. The Hyper SDK is included as source, with existing module identifiers preserved; a separate Hyper registry package has not been published.

Contributions and independent technical review are welcome. See [Contributing](CONTRIBUTING.md) and [Source baseline](docs/SOURCE-BASELINE.md).

## Security

FK1-Hyper 1.0 is a prototype and is not yet qualified for confidential or production communications. Independent third-party review is welcome. See [the security model](SECURITY.md) and [release qualification](CURRENT-RELEASE-GATES.md).

## EVA-GALAXY ecosystem

| Project | Focus |
| --- | --- |
| [EVA-GALAXY](https://github.com/claytonralph/Eva-Galaxy) | Original FK-1 communications ecosystem |
| [FK-1 SDK](https://github.com/claytonralph/Eva-Galaxy-FK01) | Standalone canonical FK-1 developer project |
| [GUARDIAN](https://github.com/claytonralph/Eva-Galaxy/releases/tag/v1.0.1) | Original EVA-GALAXY application |
| [EVA-GALAXY VAULT](https://github.com/claytonralph/Eva-Galaxy-Vault) | Encrypted archiving and file protection |

### Scientific publications

- [EVA-GALAXY technical white paper](https://zenodo.org/records/24844622)
- [EVA-GALAXY consolidated scientific research](https://zenodo.org/records/24853925)

These are publications of the parent EVA-GALAXY programme, not claims of a separate FK1-Hyper paper or security certification.

## Support VTM Labs

VTM Labs develops independent scientific research and open-source cryptographic engineering. Support the continued development of the EVA-GALAXY ecosystem and its laboratory infrastructure.

**[Visit VTM Labs](https://vtmlabs.top/)** · **[Support the EVA-GALAXY project](https://github.com/claytonralph/Eva-Galaxy#support-vtm-labs)**

---

<div align="center">
  <b>Designed and developed by Dr. Ralph Clayton · VTM Labs · 2026</b>
  <br>
  <a href="LICENSE">Apache License 2.0</a> · <a href="NOTICE">Attribution</a> · <a href="THIRD-PARTY.md">Third-party licences</a>
</div>
