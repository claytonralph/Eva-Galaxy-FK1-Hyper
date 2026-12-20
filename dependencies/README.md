# ABSOLUTE VII Python runtime lock

The included lock records the versions installed and tested locally on Linux x86-64, CPython 3.13.5. No Python wheels are included: local pip download returned no matching distribution. No upstream provenance/security review was performed. This is a version lock, not a cryptographically authenticated upstream dependency lock. Do not treat it as a production recommendation.

On an authorised connected Linux x86-64 CPython 3.13 machine with a trusted package source, download compatible wheels (no source builds):

    python -m pip download --only-binary=:all: -r requirements-linux-cpython313.txt -d wheelhouse

Verify the wheels against independently trusted upstream hashes before transferring them. On the offline target, create a fresh virtual environment and use:

    python -m venv .venv
    .venv/bin/python -m pip install --no-index --only-binary=:all: --find-links wheelhouse -r requirements-linux-cpython313.txt

Tk and CPython are OS-provided prerequisites, not packaged here. In the full kit run `.venv/bin/python sdk/python/hvpreflight.py /trusted/destination/parent` to check the local runtime and filesystem support. The probe creates and deletes an isolated private directory containing only non-sensitive test data. No production keys or network required. Other OS/Python targets need their own verified wheelhouse and native qualification. Existing Go dependencies are in `toolchain/` and `maintenance-B/`.
