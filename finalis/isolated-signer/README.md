# Linux/macOS separate-principal signer deployment (experimental)

Administrator creates a dedicated locked, non-login, non-administrative account for each signer and a distinct non-administrative application account. Neither may have broad sudo privileges, shared privileged groups, debugging capabilities or access to the other's secrets. The deployment checks distinct UIDs, non-login signer shell, recognised administrative groups, root-owned deployment and sudoers directories, and an actual restricted key-check invocation. These checks do not substitute for an administrator's audit of all local privileges. The administrator must verify the native integrated signer binary and use a trusted local filesystem. The macOS deployment uses `/private/var/db` and `/private/etc/sudoers.d`; Linux uses `/var/lib` and `/etc/sudoers.d`. Existing instances or policies are refused. If the macOS sudoers include directory is missing or its policy is not active, installation refuses; do not grant broad sudo privileges as a workaround.

Run as root from a verified, trusted source directory:

```
python3 install.py --name endpointa --app hvapp --signer hvsign --binary /absolute/path/eva-signerd
```

This creates a root-owned broker and signer-client wrapper, signer-owned private identity and audit directories (0700), a public pin, and a narrowly scoped sudoers entry. It does not modify existing identities. Never run the application as root. Provision channel storage credentials separately as the application user; enter the printed public, key, unlock, audit and signer paths in the client. Verify peer pins independently. Do not use ordinary GUI identity provisioning with this wrapper. The administrator exports audit logs for verification; the application account cannot modify signer logs. Remove the specific sudoers entry first to revoke new signer launches; stop endpoints and retain private data according to local policy.

`test_native.py` is a disposable root-only qualification fixture, not an account provisioning utility for a real deployment. It creates three uniquely named non-administrative accounts and removes its own fixture accounts, policies and files. Use only on a disposable Linux/macOS test environment. Native tests must pass on the relevant OS before claiming qualification. See the latest release status for scope.

This is opt-in deployment, not resistance to root or persistent signer-oracle abuse, not preventive PO-IM4 closure, and not production security certification. Windows isolation is not implemented by these scripts. Administrator must assess sudo configuration, process limits, lifecycle, and independent review before use. No broad sudo grant is installed by this tool.
