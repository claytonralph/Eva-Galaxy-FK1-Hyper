# Windows graphical installer: GUARDIAN-style Inno Setup

`Setup.iss` adapts the original EVA-GALAXY GUARDIAN wizard, with branded icon, standard shortcuts and uninstall registration. `GUARDIAN-reference.iss` is the original reference source. This candidate installs the **desktop component only**, not the Windows managed service or signer.

Build only after the native managed application has been frozen from the source in this repository. The Bundle directory must contain the complete reviewed application payload including LICENSE; the Output directory must be outside committed source.

```powershell
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" "/DBundle=C:\path\to\candidate-payload" "/DOutput=C:\path\to\output" "installer\inno\Setup.iss"
```

The Inno candidate has not completed native install, managed integration or uninstall acceptance. It is included to carry forward the parent application's graphical setup approach. Do not present this desktop-only wizard as a working standalone installer.
