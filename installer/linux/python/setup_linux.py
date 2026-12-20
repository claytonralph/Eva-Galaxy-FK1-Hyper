# SPDX-License-Identifier: Apache-2.0
"""Graphical per-user Linux setup. Uses the existing verified installer core."""
from pathlib import Path
import os, sys, subprocess, threading, queue, tkinter as tk
from tkinter import ttk, messagebox
import evastyle

SOURCE = Path(__file__).resolve().parent.parent
NAME = 'Eva-Galaxy-Fk1-Hyper-1.0'
LABEL = 'Eva-Galaxy Fk1-Hyper 1.0'


def safe_parent(home, parts, create=False):
    """Use only the user's own real directories. Never follow a substituted symlink."""
    current = Path(home).absolute()
    for part in ('', *parts):
        if part:
            current /= part
        if create:
            current.mkdir(mode=0o700, exist_ok=True)
        if current.is_symlink() or not current.is_dir() or current.stat().st_uid != os.getuid() or current.stat().st_mode & 0o022:
            raise RuntimeError('Unsafe or unwritable user directory: ' + str(current))
    return current


def desktop_quote(path):
    # Desktop Entry Exec quoting (not shell syntax). Reject unusual names rather than
    # generate ambiguous command lines. Normal paths including spaces work.
    s = str(path)
    if any(c in s for c in '\n\r\t\\"`$%'):
        raise RuntimeError('This home path is unsuitable for a desktop shortcut.')
    return '"' + s + '"'


class Installer:
    def __init__(self, window, home=None):
        self.window = window
        self.home = Path(home or Path.home()).absolute()
        self.target = self.home / '.local' / 'opt' / NAME
        self.shortcut = self.home / '.local' / 'share' / 'applications' / 'vtm-labs-fk1-hyper-1.0.desktop'
        self.busy = False
        self.events = queue.Queue()
        self.last = None
        self.process = None
        window.title(LABEL + ' | Setup')
        window.minsize(540, 340)
        evastyle.apply_theme(window)
        frame = ttk.Frame(window, style='Shell.TFrame', padding=22)
        frame.pack(fill='both', expand=True)
        header = ttk.Frame(frame, style='Shell.TFrame'); header.pack(fill='x')
        self.icon = tk.PhotoImage(file=str(SOURCE/'python/branding/fk1-hyper.png'))
        window.iconphoto(True, self.icon)
        # Fit the existing square icon, without stretching or clipping it.
        scale = max(1, (max(self.icon.width(), self.icon.height()) + 63)//64)
        self.small = self.icon.subsample(scale, scale)
        ttk.Label(header, image=self.small, style='Header.TLabel').pack(side='left', padx=(0,14))
        title = ttk.Frame(header, style='Shell.TFrame'); title.pack(side='left', fill='x', expand=True)
        ttk.Label(title, text=LABEL, style='Header.TLabel', font=('TkDefaultFont',16,'bold')).pack(anchor='w')
        ttk.Label(title, text='Open source  |  Apache 2.0', style='Muted.TLabel').pack(anchor='w', pady=(4,0))
        ttk.Label(frame, text='Install for the current Linux user. No administrator access required.', style='Header.TLabel', wraplength=500).pack(anchor='w', pady=(18,8))
        ttk.Label(frame, text=str(self.target), style='Muted.TLabel', wraplength=500).pack(anchor='w')
        self.status = tk.StringVar(value='Ready to install.')
        ttk.Label(frame, textvariable=self.status, style='Status.TLabel', wraplength=500).pack(fill='x', pady=(18,8))
        self.progress = ttk.Progressbar(frame, mode='indeterminate'); self.progress.pack(fill='x')
        controls = ttk.Frame(frame, style='Shell.TFrame'); controls.pack(fill='x', pady=(20,0))
        self.buttons = {}
        for name, fn in [('Install',lambda:self.start('install')),('Open application',self.launch),('Uninstall',self.confirm_remove),('Close',self.close)]:
            b=ttk.Button(controls,text=name,command=fn,style='Primary.TButton' if name=='Install' else 'TButton');b.pack(side='left',padx=(0,8));self.buttons[name]=b
        self.details = tk.StringVar(value='')
        ttk.Label(frame,textvariable=self.details,style='Muted.TLabel',wraplength=500).pack(anchor='w',pady=(12,0))
        window.protocol('WM_DELETE_WINDOW',self.close)
        self.refresh();window.after(80,self.poll)

    def refresh(self):
        exists=self.target.exists() or self.target.is_symlink()
        installed=(self.target/'SHA256SUMS.txt').is_file() and not self.target.is_symlink()
        running=self.process is not None and self.process.poll() is None
        for name,allowed in [('Install',not exists),('Open application',installed and not running),('Uninstall',installed and not running),('Close',True)]:
            self.buttons[name].configure(state='normal' if allowed and not self.busy else 'disabled')

    def close(self):
        if not self.busy:self.window.destroy()

    def shortcut_text(self):
        return ('[Desktop Entry]\nType=Application\nName='+LABEL+'\nExec=/bin/bash '+desktop_quote(self.target/'launch-operator.sh')+'\nIcon='+str(self.target/'python/branding/fk1-hyper.png')+'\nTerminal=false\nCategories=Network;InstantMessaging;\n')

    def run_core(self, script, *args):
        return subprocess.run(['/bin/bash',str(script),*map(str,args)], cwd=str(script.parent),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=180,check=True).stdout

    def install(self):
        safe_parent(self.home, ('.local','opt'),create=True)
        safe_parent(self.home, ('.local','share','applications'),create=True)
        shortcut_text=self.shortcut_text()
        if self.shortcut.exists() or self.shortcut.is_symlink():
            raise RuntimeError('An existing application shortcut was found. No files were overwritten.')
        output=self.run_core(SOURCE/'install-portable-linux.sh',self.target)
        # Never overwrite a shortcut, even if created concurrently.
        try:
            with self.shortcut.open('x',encoding='utf-8') as f:f.write(shortcut_text)
        except OSError as e:
            return 'Application installed. Menu shortcut not created: '+str(e)
        return output.strip()

    def remove(self):
        safe_parent(self.home,('.local','opt'))
        safe_parent(self.home,('.local','share','applications'))
        if self.target.is_symlink() or not self.target.is_dir():raise RuntimeError('Installation directory not found.')
        output=self.run_core(self.target/'uninstall-portable-linux.sh','--confirm')
        if self.shortcut.is_file() and not self.shortcut.is_symlink() and self.shortcut.read_text(encoding='utf-8')==self.shortcut_text():self.shortcut.unlink()
        return 'Application removed. Private keys and channel data outside the installation were retained.\n'+output.strip()

    def start(self, action):
        if self.busy:return
        self.busy=True;self.last=None;self.refresh();self.progress.start(12);self.status.set('Installing…' if action=='install' else 'Removing application…');self.details.set('')
        def work():
            try:result=(True,action,self.install() if action=='install' else self.remove())
            except subprocess.CalledProcessError as e:result=(False,action,(e.stdout or str(e)).strip())
            except Exception as e:result=(False,action,str(e))
            self.events.put(result)
        threading.Thread(target=work,daemon=True).start()

    def confirm_remove(self):
        if messagebox.askyesno(LABEL,'Remove the installed application? Keys and user data stored elsewhere will be preserved.',parent=self.window):self.start('remove')

    def launch(self):
        try:
            safe_parent(self.home,('.local','opt'))
            if self.target.is_symlink():raise RuntimeError('Unsafe installation path.')
            # Verify the actual installed copy, before launching it.
            subprocess.run([str(self.target/'runtime/python'),str(self.target/'verify_package.py')],cwd=self.target,check=True,timeout=45,capture_output=True)
            self.process=subprocess.Popen(['/bin/bash',str(self.target/'launch-operator.sh')],cwd=self.target)
            self.status.set('Application opened.');self.details.set('');self.refresh()
        except Exception as e:self.status.set('Application could not open.');self.details.set(str(e));self.refresh()

    def poll(self):
        try:result=self.events.get_nowait()
        except queue.Empty:result=None
        if result:
            self.last=result;self.busy=False;self.progress.stop();ok,action,detail=result
            self.status.set(('Installation completed.' if action=='install' else 'Uninstallation completed.') if ok else 'Operation stopped. See details below.')
            self.details.set(detail[-1000:]);self.refresh()
        if self.process is not None and self.process.poll() is not None:
            code=self.process.returncode;self.process=None
            self.status.set('Application closed.' if code==0 else f'Application exited with code {code}.');self.refresh()
        self.window.after(80,self.poll)


def main():
    if os.getuid()==0:raise SystemExit('Run Setup as your ordinary Linux user, not root.')
    root=tk.Tk();Installer(root);root.mainloop()

if __name__=='__main__':main()
