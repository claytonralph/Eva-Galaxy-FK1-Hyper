# Third-party and canonical attribution

* Canonical FK-1 maintenance-B: Apache-2.0. Original LICENSE and NOTICE remain
  verbatim in that directory. No changes to its files.
* Go compiler and standard library: not included in this source-only archive;
  use the trusted upstream distribution and retain its applicable notices when
  redistributing compiled binaries or compiler materials.
* CPython and Tcl/Tk: external prerequisites, not included here. Retain their
  original licences and notices in any bundled runtime distribution.
* cryptography, CFFI, pycparser: external Python dependencies pinned in
  dependencies/requirements-linux-cpython313.txt. Verify actual installed
  distribution metadata, licences, source obligations and hashes before
  redistributing any wheels or bundled runtime (including linked libraries).

Apache-2.0 is not asserted over unrelated third-party components. The bundled
Linux runtime previously tested is deliberately excluded from this source-only
candidate until redistribution and upstream provenance checks are completed.
