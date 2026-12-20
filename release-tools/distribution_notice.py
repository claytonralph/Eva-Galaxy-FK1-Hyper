"""Accurate scope notice; does not determine legal clearance."""
def render_notice(target, python, versions):
    if target not in ('windows/amd64','darwin/amd64','darwin/arm64'):
        raise ValueError('unsupported native target')
    required=('pyinstaller','cryptography','cffi','pycparser')
    if any(not isinstance(versions.get(k),str) or not versions[k] for k in required):
        raise ValueError('missing build version')
    return (f'# Third-party attribution — bundled {target} candidate\n\n'
            f'Native Python {python} and Tcl/Tk are bundled by the native builder. '
            f'Build inputs: '+', '.join(f'{k} {versions[k]}' for k in required)+'. '
            'Some inputs are build-only; consult actual payload inventory and dependency records. '
            'The canonical FK-1 components retain Apache-2.0. All third-party components retain their own licences. '
            'Include the collected compiler, Python, wheel and applicable linked-library notices with the actual distribution. '
            'Upstream provenance, linked native library/source obligations and redistribution clearance require review.\n')
