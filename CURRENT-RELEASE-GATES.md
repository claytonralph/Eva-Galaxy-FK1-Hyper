# 1.0 Prototype: release qualification

This document distinguishes the public source tree from a qualified binary release. Source availability does not establish release readiness.

| Gate | State |
| --- | --- |
| Canonical module integrity | Historical baseline retained; recheck every build |
| Linux native communication, GUI and graphical setup | Previous candidate passed scoped local tests; repeat against the public source build |
| Windows native engine and positive managed fixtures | Historical scoped results exist; exact shipping revision not accepted |
| Windows ordinary-user durability and distinct signer | Real service/principal integration and deployment lifecycle require native review |
| Windows graphical install, first launch and uninstall | Open; R3 and the GUARDIAN/Inno candidate are not accepted installs |
| Linux bundled-runtime provenance and redistribution | Open |
| Native regression, race/fuzz, reproducibility, endurance | Repeat/review against exact shipping bytes |
| Independent physical hosts, disk failure and power loss | Open |
| Independent security review and external rollback anchor (PO-IM4) | Open |
| Binary signing, dependency provenance, attribution and distribution clearance | Open |

The R3 source retains the same project-managed security requirements. Its local historical tests and cross-build do not establish native installation. The GUARDIAN-style Inno source installs only the frozen desktop, not the broker or signer. No security property is weakened to obtain an installer pass.

The planned release platforms are Windows and Linux x64. macOS source is retained but its binary release is deferred. This is a source-only publication milestone; no final binary release or production certification is claimed.
