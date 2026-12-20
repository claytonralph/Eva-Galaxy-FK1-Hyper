<div align="center">

<img src="sdk/python/branding/fk1-hyper.png" width="180" alt="Eva-Galaxy Fk1-Hyper emblem">

# EVA-GALAXY FK1-Hyper

**1.0 Prototype · VTM Labs · Dr. Ralph Clayton**

Encrypted peer-to-peer communication built on the EVA-GALAXY FK-1 architecture.

[Apache License 2.0](LICENSE) · [Architecture](docs/ARCHITECTURE.md) · [Developer guide](docs/DEVELOPMENT.md) · [Qualification](CURRENT-RELEASE-GATES.md) · [VTM Labs](https://vtmlabs.top/)

</div>

## About

FK1-Hyper extends the EVA-GALAXY communications ecosystem with a dedicated channel SDK, native cryptographic engine, graphical desktop client, durable protected message storage and encrypted file-transfer workflows.

The application guides users through identity creation, public identity exchange, independent fingerprint verification and an authenticated peer connection. Messages, files and connection settings have separate views.

<p align="center"><img src="docs/images/desktop.png" width="850" alt="FK1-Hyper desktop prototype, Connect view"></p>

## Architecture and features

- Hybrid post-quantum authenticated transport, using the canonical FK-1 module and its signed rekey confirmation protocol.
- X25519 / ML-KEM-768 key establishment and Ed25519 / ML-DSA-65 composite identities in the applicable native profile.
- Continuous rekeying, explicit peer verification, protected snapshot and journal storage, and durable delivery.
- Encrypted file staging, transfer, recovery and explicit receipt handling.
- Native Go engine, Go channel SDK, Python client interface and branded desktop UI.
- Windows x64 and Linux x64 build and graphical setup engineering.

See [the architecture overview](docs/ARCHITECTURE.md) and [the canonical specification](maintenance-B/SPEC.md) for precise behaviour and limitations.

## Source and platform availability

| Component | Availability |
| --- | --- |
| Canonical FK-1 and Hyper source | Included |
| Go channel SDK and Python modules | Included as source |
| Desktop application and graphical installer source | Included |
| Windows x64 downloadable application | Qualification pending |
| Linux x64 downloadable application | Qualification pending |
| macOS | Deferred for this release |

This repository contains source code, not downloadable release builds. The first public binary release will be published through [GitHub Releases](https://github.com/claytonralph/Eva-Galaxy-FK1-Hyper/releases) after native qualification. Existing SDK module identifiers are preserved; Hyper is not yet a separately published PyPI or Go package.

## Repository

| Directory | Contents |
| --- | --- |
| [maintenance-B](maintenance-B/) | Canonical FK-1 module, specification, fixtures and tests |
| [sdk](sdk/) | Hyper Go channel SDK, native commands, Python modules, GUI, examples and regression tests |
| [release-tools](release-tools/) | Desktop entry point, native build, packaging and audit utilities |
| [installer](installer/) | Linux graphical setup and GUARDIAN-derived Inno Setup source |
| [installer-managed](installer-managed/) | Windows managed launcher, deployment controller and setup source |
| [finalis](finalis/) | Native qualification and bundled-runtime engineering tools |
| [dependencies](dependencies/) | Dependency versions and source-build requirements |
| [.github/workflows](.github/workflows/) | Source checks and manual native qualification workflows |

## Develop and contribute

Start with [DEVELOPMENT.md](docs/DEVELOPMENT.md), [SDK documentation](sdk/README.md) and [CONTRIBUTING.md](CONTRIBUTING.md). The reference Go toolchain is 1.27.3. Python and native build prerequisites are documented in the developer guide.

Security: FK1-Hyper 1.0 is a prototype. Use disposable test data until the documented release gates close. Independent third-party review is welcome; see [SECURITY.md](SECURITY.md).

## EVA-GALAXY ecosystem

- [EVA-GALAXY](https://github.com/claytonralph/Eva-Galaxy): parent communications ecosystem.
- [EVA-GALAXY FK-1 SDK](https://github.com/claytonralph/Eva-Galaxy-FK01): original standalone FK-1 project.
- [VTM Labs](https://vtmlabs.top/): project information and support.

## Licence

Apache License, Version 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [THIRD-PARTY.md](THIRD-PARTY.md). The canonical FK-1 module retains its original attribution and licence. Third-party dependencies retain their respective licences.
