# Eva-Galaxy Fk1-Hyper 1.0 SDK

Apache-2.0 | VTM Labs

Go module: `vtmlabs.local/evachannel`. Build locally with the sibling `maintenance-B/` canonical module (module path `github.com/umbra-novus-labs/eva-galaxy`). Use the included local module replacement; no remote package publication is asserted. Go 1.27.3 is the recorded build toolchain.

`channel/` provides the communication and durable-storage APIs. `cmd/` contains the integrated engine, signer, audit scanner and Windows managed components. `python/` contains the subprocess API, desktop GUI, encrypted staging and transfer modules. The Python interface is provided as source modules, not a new published PyPI package.

See BUILD.md, SEMANTICS.md, SECURITY.md, examples/OPERATOR.md, and the Python README for usage. The historical README and checkpoint documents describe earlier implementations; consult the current release status for supported platforms. Windows managed operation requires the deployed signer and broker.
