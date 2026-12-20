"""Native administrator operations for isolated signer deployment (Linux/macOS)."""
import os, pathlib, pwd, grp, re, subprocess, sys, time

DARWIN = sys.platform == 'darwin'
BASE = pathlib.Path('/private/var/db' if DARWIN else '/var/lib')
POLICY = pathlib.Path('/private/etc/sudoers.d' if DARWIN else '/etc/sudoers.d')
SUDO = '/usr/bin/sudo'
VISUDO = '/usr/sbin/visudo'
PGREP = '/usr/bin/pgrep'
PKILL = '/usr/bin/pkill'
NOLOGIN = ('/usr/sbin/nologin', '/sbin/nologin', '/bin/false', '/usr/bin/false')

def require_root():
    if sys.platform not in ('linux','darwin') or os.geteuid() != 0:
        raise RuntimeError('native Linux/macOS administrator required')
    for p in (BASE, POLICY):
        s=p.lstat()
        if not p.is_dir() or p.is_symlink() or s.st_uid != 0 or s.st_mode & 0o022:
            raise RuntimeError('unsafe or missing administrator directory: '+str(p))
    for p in (SUDO, VISUDO, PGREP, PKILL):
        if not os.path.isfile(p): raise RuntimeError('missing prerequisite: '+p)

def run_as(user, *args, **kwargs):
    return subprocess.run([SUDO,'-n','-u',user,'--',*map(str,args)],check=True,**kwargs)

def require_distinct(app, signer):
    a, s = pwd.getpwnam(app), pwd.getpwnam(signer)
    if min(a.pw_uid,s.pw_uid)<=0 or a.pw_uid==s.pw_uid or s.pw_shell not in NOLOGIN:
        raise RuntimeError('distinct non-root application and non-login signer accounts required')
    # Reject recognised administrator groups. This is not an exhaustive policy audit.
    for u in (a,s):
        names={grp.getgrgid(g).gr_name for g in os.getgrouplist(u.pw_name,u.pw_gid)}
        if names.intersection({'admin','wheel','sudo','root'}):
            raise RuntimeError('administrator group membership not permitted: '+u.pw_name)
    return a,s

def create_fixture_account(name):
    """Disposable test account only. Never adopt or alter an existing record."""
    if not re.fullmatch(r'hv(?:app|sig[ab])[0-9a-f]{7}',name): raise ValueError('fixture name')
    try: pwd.getpwnam(name)
    except KeyError: pass
    else: raise RuntimeError('account already exists')
    if not DARWIN:
        subprocess.run(['/usr/sbin/useradd','--system','--no-create-home','--shell','/usr/sbin/nologin',name],check=True)
        return
    ds='/usr/bin/dscl'; path='/Users/'+name
    used={p.pw_uid for p in pwd.getpwall()}
    listing=subprocess.check_output([ds,'.','-list','/Users','UniqueID'],text=True)
    used.update(int(line.split()[-1]) for line in listing.splitlines() if line.split()[-1].isdigit())
    uid=next(x for x in range(600,1000) if x not in used)
    # A non-login, password-disabled local test user. No administrative membership.
    subprocess.run([ds,'.','-create',path],check=True)
    try:
        for key,val in [('UniqueID',str(uid)),('PrimaryGroupID','20'),('UserShell','/usr/bin/false'),('NFSHomeDirectory','/var/empty'),('RealName',name),('Password','*'),('IsHidden','1')]:
            subprocess.run([ds,'.','-create',path,key,val],check=True)
        for _ in range(30):
            try:
                u=pwd.getpwnam(name)
                if u.pw_uid==uid and u.pw_shell=='/usr/bin/false':return
            except KeyError:pass
            time.sleep(.1)
        raise RuntimeError('new account not visible through native passwd lookup')
    except BaseException:
        subprocess.run([ds,'.','-delete',path],check=False)
        raise

def remove_fixture_account(name):
    if DARWIN:
        subprocess.run(['/usr/bin/dscl','.','-delete','/Users/'+name],check=True)
    else:
        subprocess.run(['/usr/sbin/userdel',name],check=True)
