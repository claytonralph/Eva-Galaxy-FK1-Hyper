# Native desktop packaging

The desktop entry point is `desktop.py`. With the source tree and native
executables available, use the existing locked Python/Tk environment:

```
PYTHONPATH=sdk/python python -B release-tools/desktop.py --binary bin/hypervelocity --signer bin/eva-signerd
```

Use `.exe` executable names on Windows. The Windows strict test-only build
requires the `hvwindowsstorage` tag and privileged NTFS volume flushing. Do not
substitute it for the default fail-closed Windows build. No auto-elevation.
Windows large-file staging is refused by default. The separately qualified strict elevated candidate permits explicit HV_WINDOWS_STAGING_CANDIDATE=1 for disposable native tests only; see the current release status.

The native Windows/macOS candidates were bundled with Python 3.13.17, Tcl/Tk,
PyInstaller 6.16.0, cryptography 46.0.4, CFFI 2.0.0 and pycparser 3.0. The
qualified CI job also retains exact resolved dependency inventories and wheel
hashes. Packaging is native per architecture; a cross-compiled executable is
not a substitute. Before recreating a build, verify all dependency distributions
and assess licensing/provenance. Example native build command, executed from the
repository root with verified native binaries in `bin`:

```
python -m PyInstaller --noconfirm --clean --onedir --windowed --name EVA-HYPERVELOCITY --paths sdk/python --add-binary bin/hypervelocity:bin --add-binary bin/eva-signerd:bin --add-binary bin/evchannel-auditscan:bin --collect-all cryptography --copy-metadata cffi --copy-metadata pycparser release-tools/desktop.py
```

On Windows use `.exe` in all three `--add-binary` source names. The native
application bundles have a separate packaged startup probe `--startup-evidence
NEW_JSON_PATH`; it checks the actual window, protected defaults and executable
version. The source GUI regression scripts `test_gui_platform.py` and
`test_provision_gui_platform.py` use real disposable endpoints, both protected
store types and opt-in automatic shutdown. On POSIX, `test_gui_transfer.py`
exercises the existing encrypted staging workflow. Set `HV_GUI_STORAGE` to
`snapshot` or `journal`, and `HV_AUTO_CLOSE=1` for the messaging test. Use a
native graphical session. Do not interpret the test environment as a qualified
physical host, a complete packaged end-to-end test, or production certification.

Linux uses the existing bundled-runtime construction scripts under
`finalis/bundled-linux/`; the delivered portable candidate needs compatible Linux
system libraries, but no separate Python/Tk install on the tested environment.

The exact native build workflows are retained in the private compute repository
(runs 48371818490 and 48372207835). Do not redistribute third-party runtimes or
publish a final release until the acceptance and licence gates in
`RELEASE-STATUS.md` and `THIRD-PARTY.md` are satisfied.
