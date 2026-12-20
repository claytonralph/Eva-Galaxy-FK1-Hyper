# Native desktop build and qualification

Run on actual Windows x64, macOS Intel or macOS Apple Silicon using independently authenticated native Go 1.27.3, Python 3.13.17, Tk and PyInstaller dependencies pinned in `build_native_desktop.py`. Supply provenance evidence for the native compiler and wheels. No dependency downloads are performed by the script.

```
python release-tools/build_native_desktop.py NEW_OUTPUT --go PATH_TO_GO --dependency-provenance VERIFIED_DEPENDENCY_RECORD --qualify
```

This is a developer command, not an ordinary-user install command. Windows native protected-operation tests require an elevated test context; never interpret that as normal-user acceptance. The script rebuilds the native executables, freezes the actual updated GUI, pins the freshly created Windows payload, compiles graphical Setup.exe, runs the packaged Setup.exe in explicit test mode, executes installed frozen startup and consumer checks and removes the exact installation. macOS builds the native .app and runs frozen startup and consumer checks before packaging via ditto. Native execution of this script remains unverified; signed and notarised distribution, independent source/provenance assessment, direct graphical installation tests and other release gates remain mandatory. Run controlled native qualification using the manual GitHub Actions workflow or an appropriately prepared disposable host. Do not publish unqualified build artifacts. Preserve evidence even if a test fails. Do not replace the new UI with the old payload or publish a package merely because it builds.

## Consolidated native release build

`acquire_native_inputs.py` is the private qualification input-acquisition tool. It uses the three historical Go 1.27.3 native distribution hashes and the exact prior wheel package versions, checks official HTTPS wheel digests, installs offline with hashes in an isolated venv, and saves evidence. It has not yet been executed on the three native targets. This is not independent upstream authentication or legal clearance. `build_native_desktop.py` now generates and checks the actual Explorer icon resource, exercises install/verify/idempotence/unlisted-file refusal and both Windows staging settings in native test mode, records the packaged consumer test and removes the installation. All Windows protected-operation tests remain elevated strict tests only; default end-user security gates are unchanged. A native build is not publication authorisation.
