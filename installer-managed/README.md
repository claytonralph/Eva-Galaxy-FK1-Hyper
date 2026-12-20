# Windows managed setup engineering

The managed setup directory contains the latest R3 installer source, the deployment controller and icon-generation code. It targets a managed desktop, durability service and distinct signer principal. The historical pins in the managed setup, launcher and PowerShell controller refer to the earlier exact native payload. They are retained for review, not silently updated or bypassed.

The generated `managed.zip` and compiled resource object are not committed. Rebuild the managed desktop and components using the native builder, then regenerate the managed launcher and controller pins against those exact bytes, seal the verified payload, and create the icon resource before compiling R3. See [native managed integration](../finalis/windows-managed/README.md). Keep generated files outside tracked source.

The Inno desktop-only candidate is separate, under `installer/inno`. Both approaches require native qualification; the privileged deployment must be reviewed in a disposable Windows VM, not on a personal PC. Never lower ACL or durability checks to make the installation succeed.
