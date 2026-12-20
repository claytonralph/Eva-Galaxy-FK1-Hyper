# Linux graphical setup source

These are the scripts from the prior tested graphical setup. The setup installs per-user, verifies its payload, creates a desktop-menu shortcut, launches the application and removes the verified installation. It will not overwrite a changed installation.

The final bundle must contain the current native engine binaries, Python GUI modules and branding, compatible reviewed bundled runtime and notices, and a freshly generated SHA-256 inventory. The included shell scripts expect the complete package root; running them directly from this source directory is not an installation.

`ci/test_linux_installer.py` constructs a disposable qualification fixture using the runner's installed Python runtime; it exercises the GUI and native engine but is intentionally not a distributable bundled runtime. Native shipping-package construction and dependency clearance remain separate.
