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
  <a href="#developer-resources"><b>SDK</b></a> ·
  <a href="#scientific-publications"><b>Research</b></a> ·
  <a href="#eva-galaxy-ecosystem"><b>Ecosystem</b></a> ·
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

### Original FK-1 developer distribution

<div align="center">
  <a href="https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.1"><img src="https://img.shields.io/badge/FK--1-Master%20SDK-496aa2?style=for-the-badge" alt="Original FK-1 Master SDK"></a>
  <a href="https://pypi.org/project/eva-fk1/0.1.2/"><img src="https://img.shields.io/pypi/v/eva-fk1?style=for-the-badge&amp;label=FK-1%20PyPI" alt="Original FK-1 Python adapter on PyPI"></a>
  <a href="https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/fk1"><img src="https://pkg.go.dev/badge/github.com/claytonralph/Eva-Galaxy-FK01/fk1.svg" alt="Original FK-1 Go reference"></a>
</div>

| Distribution | Version | Resources |
| --- | --- | --- |
| Go library | 0.1.2 | [Source release](https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.2) · [FK-1 core reference](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01@v0.1.2/fk1) · [Transport reference](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01@v0.1.2/evagalaxy) |
| Python adapter | 0.1.2 | [PyPI package](https://pypi.org/project/eva-fk1/0.1.2/) · [Developer API](https://github.com/claytonralph/Eva-Galaxy-FK01/blob/main/docs/DEVELOPER-API.md) |
| Master SDK | 0.1.1 | [Go and Python source, native tools and offline assets](https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.1) |

These distributions belong to the standalone FK-1 project, not the new FK1-Hyper channel SDK. Consult the [original developer repository](https://github.com/claytonralph/Eva-Galaxy-FK01) for build, dependency and native runtime requirements.

Contributions and independent technical review are welcome. See [Contributing](CONTRIBUTING.md) and [Source baseline](docs/SOURCE-BASELINE.md).

## Security

FK1-Hyper 1.0 is a prototype and is not yet qualified for confidential or production communications. Independent third-party review is welcome. See [the security model](SECURITY.md) and [release qualification](CURRENT-RELEASE-GATES.md).

## EVA-GALAXY ecosystem

<p align="center">
  <img src="docs/images/fk1-hyper-ecosystem.svg" alt="VTM Labs EVA-GALAXY ecosystem: GUARDIAN, FK-1 SDK, KEYFORGE, VAULT 2.0 and FK1-Hyper, with scientific publications." width="100%">
</p>

| Project | Focus | Public resources |
| --- | --- | --- |
| [EVA-GALAXY](https://github.com/claytonralph/Eva-Galaxy) | Original Flying Key architecture and research | [Architecture](https://github.com/claytonralph/Eva-Galaxy/blob/main/docs/ARCHITECTURE.md) · [Research](https://github.com/claytonralph/Eva-Galaxy/blob/main/docs/RESEARCH.md) |
| [GUARDIAN](https://github.com/claytonralph/Eva-Galaxy/releases/tag/v1.0.1) | Original FK-1 communications application | [Release 1.0.1](https://github.com/claytonralph/Eva-Galaxy/releases/tag/v1.0.1) · [User guide](https://github.com/claytonralph/Eva-Galaxy/blob/main/USER-GUIDE.md) |
| [FK-1 Developer SDK](https://github.com/claytonralph/Eva-Galaxy-FK01) | Native Go library, Python adapter and CLI tools | [Go reference](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/fk1) · [PyPI](https://pypi.org/project/eva-fk1/) |
| [KEYFORGE 1.0](https://github.com/claytonralph/Eva-Galaxy-KEYFORGE) | Cryptographic randomness, extraction and entropy engineering | [Releases](https://github.com/claytonralph/Eva-Galaxy-KEYFORGE/releases/tag/v1.0.0-experimental) · [Go](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-KEYFORGE/sdk/go/keyforge) · [PyPI](https://pypi.org/project/eva-genesis-keyforge/1.0.0rc2/) |
| [VAULT 2.0](https://github.com/claytonralph/EVA-Galaxy--VAULT) | Encrypted archiving and authenticated archive exchange | [Releases](https://github.com/claytonralph/EVA-Galaxy--VAULT/releases/tag/v2.0.0) · [Go](https://pkg.go.dev/github.com/claytonralph/EVA-Galaxy--VAULT/sdk/go@v0.2.0) · [PyPI](https://pypi.org/project/eva-vault/2.0.0/) |
| **FK1-Hyper** | Dedicated Hyper channel SDK and encrypted communications | [Source](https://github.com/claytonralph/Eva-Galaxy-FK1-Hyper) · [Release qualification](CURRENT-RELEASE-GATES.md) |

## Scientific publications

**EVA-GALAXY: Flying Key (FK-1)**  
*A post-quantum cryptographic architecture for continuous hybrid key renewal and authenticated application agreement*  
Dr. Ralph Clayton, VTM Labs.

| Publication | Access |
| --- | --- |
| FK-1 technical white paper | [PDF](https://github.com/claytonralph/Eva-Galaxy/blob/main/publications/EVA-GALAXY-White-Paper-v1.0.pdf) · [Zenodo](https://zenodo.org/records/24844622) |
| EVA-GALAXY consolidated research | [Zenodo](https://zenodo.org/records/24853925) |
| FK-1 publication details | [Bibliography](https://github.com/claytonralph/Eva-Galaxy/blob/main/docs/REFERENCES.md) · [Citation metadata](https://github.com/claytonralph/Eva-Galaxy/blob/main/CITATION.cff) · [Publication rights](https://github.com/claytonralph/Eva-Galaxy/blob/main/publications/RIGHTS.md) |
| KEYFORGE scientific white paper | [PDF](https://github.com/claytonralph/Eva-Galaxy-KEYFORGE/blob/main/docs/EVA-GALAXY-KEYFORGE-1.0-White-Paper%20FINAL.pdf) |
| VAULT 2.0 scientific paper and software archive | [Zenodo deposit](https://doi.org/10.5281/zenodo.25102761) |

These are publications of the wider EVA-GALAXY programme, not claims of a separate FK1-Hyper paper or independent security certification. The publications retain their respective licences.

## Support VTM Labs

VTM Labs develops independent scientific research and open-source cryptographic engineering. Voluntary contributions support open-source development, laboratory hardware acquisition and further research.

<p align="center">
  <a href="https://vtmlabs.top/"><img src="https://img.shields.io/badge/Visit-VTM%20Labs-496aa2?style=for-the-badge" alt="VTM Labs website"></a>
  <a href="https://github.com/claytonralph/Eva-Galaxy#support-vtm-labs"><img src="https://img.shields.io/badge/Support-EVA--GALAXY-6755a4?style=for-the-badge" alt="Support the EVA-GALAXY project"></a>
</p>

### Cryptocurrency donations

| Cryptocurrency | Donation address |
| --- | --- |
| Zcash (ZEC) | `t1g4FKjmc4jxvVKZVRYesgHjzryFJx7SwPE` |
| Bitcoin (BTC) | `bc1qtwyqjs53ea3hfhnwer49zag5w6wnqezf3rljxp` |
| Litecoin (LTC) | `ltc1qhsjqh3lt6uvg6h7upx959rkml070yk7ul99f9m` |

Use the corresponding native cryptocurrency network and verify the address against the [original EVA-GALAXY donation information](https://github.com/claytonralph/Eva-Galaxy#support-vtm-labs) before sending. Contributions are entirely voluntary.

---

<div align="center">
  <b>Designed and developed by Dr. Ralph Clayton · VTM Labs · 2026</b>
  <br>
  <a href="LICENSE">Apache License 2.0</a> · <a href="NOTICE">Attribution</a> · <a href="THIRD-PARTY.md">Third-party licences</a>
</div>

