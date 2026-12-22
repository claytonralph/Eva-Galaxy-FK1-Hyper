#!/usr/bin/env python3
"""Runner-only test of the actual Linux setup UI using the packaged runtime.

Uses the built, sealed package and its own interpreter; no runner Python substitution.
"""
import argparse, hashlib, importlib.util, json, os, shlex, shutil, subprocess
import sys, tempfile, time, tkinter as tk
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle", type=Path)
    p.add_argument("evidence", type=Path)
    a = p.parse_args()
    bundle = a.bundle.resolve(strict=True)
    evidence = a.evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    if os.getuid() == 0:
        raise RuntimeError("Installer qualification requires an ordinary user")
    with tempfile.TemporaryDirectory(prefix="fk1-hyper-setup-") as work:
        work = Path(work)
        home = work / "test-home"
        home.mkdir(mode=0o700)
        os.environ["HOME"] = str(home)
        assert Path(sys.prefix).resolve() == (bundle / "runtime").resolve(), "Not running the packaged interpreter"
        subprocess.run([str(bundle/"runtime/python"), str(bundle/"verify_package.py")], check=True, timeout=120)
        sys.path.insert(0, str(bundle / "python"))
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location("setup_linux", bundle / "python/setup_linux.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        root = tk.Tk()
        installer = mod.Installer(root, home=home)
        def until(predicate, seconds=200):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                root.update()
                if predicate():
                    return
                time.sleep(.05)
            raise TimeoutError(installer.details.get())
        def operation(button):
            installer.buttons[button].invoke()
            until(lambda: installer.last is not None and not installer.busy)
            if not installer.last[0]:
                raise RuntimeError(str(installer.last))
        try:
            root.update()
            operation("Install")
            assert installer.target.is_dir() and installer.shortcut.is_file()
            # Actual generated shortcut points to installed launcher.
            assert str(installer.target / "launch-operator.sh") in installer.shortcut.read_text()
            installer.buttons["Open application"].invoke()
            until(lambda: installer.process is not None)
            child = installer.process
            time.sleep(2)
            assert child.poll() is None, "Application exited early"
            child.terminate()
            child.wait(timeout=20)
            until(lambda: installer.process is None)
            # Exercise the installed application, not only the source GUI.
            subprocess.run(["bash", str(installer.target / "launch-operator.sh"), "--startup-evidence", str(evidence / "installed-startup.json")], check=True, timeout=120)
            subprocess.run(["bash", str(installer.target / "launch-operator.sh"), "--consumer-evidence", str(evidence / "installed-consumer.json")], check=True, timeout=600)
            extra = installer.target / "unlisted-file"
            extra.write_text("test corruption")
            installer.buttons["Open application"].invoke()
            assert installer.process is None and "could not open" in installer.status.get()
            extra.unlink()
            with patch.object(mod.messagebox, "askyesno", return_value=True):
                operation("Uninstall")
            assert not installer.target.exists() and not installer.shortcut.exists()
            (evidence / "linux-packaged-setup.json").write_text(json.dumps({
                "scope": "Native Linux ordinary-user GUI qualification with the candidate bundled runtime",
                "install": "PASS", "shortcut": "PASS", "launch": "PASS",
                "installed_consumer": "PASS", "tamper_refusal": "PASS", "uninstall": "PASS"
            }, indent=2))
            print("PASS: exact bundled Linux graphical setup, installed application, tamper refusal and uninstall")
        finally:
            if installer.process is not None and installer.process.poll() is None:
                installer.process.terminate()
                installer.process.wait(timeout=20)
            root.destroy()

if __name__ == "__main__":
    main()
