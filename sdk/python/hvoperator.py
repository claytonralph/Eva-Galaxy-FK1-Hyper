"""Consumer desktop for direct encrypted peer communication. No automatic peer trust or receipt."""
import argparse
import hashlib
import os
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from pathlib import Path
from hvclient import Client, save_new
from hvprovision import provision, provision_store, channel_id, fingerprints
from hvgui_transfer import TransferJob
import hvprofiles
import hvmanaged
from hvsecurestage import generate_key,load_key
import evastyle as eva

class Operator:
    def __init__(self, root, binary, signer, managed=None, managed_stage=False):
        self.root=root; self.binary=binary; self.signer=signer; self.client=None; self.managed=managed; self.managed_stage=bool(managed and managed_stage)
        self.inbox={}; self.pending_commit=None; self.commands=None; self.generation=0; self.ready=False; self.provisioning=False;self.transfer=None;self.checked_identity=None;self.closing=False;self.prepared=False
        root.title('Eva-Galaxy Fk1-Hyper 1.0');root.geometry('960x900' if os.name=='nt' else '960x840');root.minsize(900,880 if os.name=='nt' else 810)
        eva.apply_theme(root)
        paper=eva.CHAT;ink=eva.FG;accent='#365679';line=eva.OUTLINE
        panel=ttk.Frame(root,padding=(10,8),style='Shell.TFrame');panel.pack(fill='both',expand=True)
        header=ttk.Frame(panel,style='Shell.TFrame');header.pack(fill='x',pady=(0,6))
        self.brand_artwork=eva.logo(header);self.brand_artwork.pack(side='left',padx=(0,12))
        brand=ttk.Frame(header,style='Shell.TFrame');brand.pack(side='left')
        ttk.Label(brand,text='Eva-Galaxy Fk1-Hyper',style='Header.TLabel',font=('TkDefaultFont',22,'bold')).pack(anchor='w')
        ttk.Label(brand,text='1.0 | Apache 2.0',style='Header.TLabel').pack(anchor='w')
        ttk.Button(header,text='Settings',command=lambda:self.tabs.select(self.settings_tab)).pack(side='right',padx=(6,0))
        ttk.Button(header,text='Help',command=lambda:messagebox.showinfo('Getting started','Create or load an identity. Exchange public identities and compare fingerprints through a trusted separate channel. One person listens and the other connects using the same code. Use Messages or Files after verification. Keep private keys separate. See SECURITY.md for operational limits.',parent=root)).pack(side='right')
        warning='Verify the other person’s identity before connecting.'
        if managed:warning+=' Managed Windows signer deployment: use the configured identity and protected store.'
        elif os.name=='nt':warning+=' Windows protected operations require administrator privileges.'
        ttk.Label(panel,text=warning,style='Muted.TLabel',wraplength=850).pack(anchor='w',pady=(0,8))
        tabs=ttk.Notebook(panel)
        connect=ttk.Frame(tabs,padding=8,style='Shell.TFrame');messages=ttk.Frame(tabs,padding=12);files=ttk.Frame(tabs,padding=12);settings=ttk.Frame(tabs,padding=12)
        for tab,name in ((connect,'Connect'),(messages,'Messages'),(files,'Files'),(settings,'Settings')):tabs.add(tab,text=name);tab.columnconfigure(1,weight=1)
        connect.columnconfigure(0,weight=1);connect.columnconfigure(1,weight=0)
        self.tabs=tabs;self.messages_tab=messages;self.files_tab=files;self.connect_tab=connect;self.settings_tab=settings;self.locked_controls=[];self.setup_locked=False
        self.values={}
        fields=[('mode','Connection role','connect'),('addr','Address and port','127.0.0.1:48231'),('channel','Shared connection code',''),('profile','Protocol profile','P0'),('pub','Your public identity',''),('key','Private identity file',''),('unlock','Identity unlock key',''),('peer','Other person’s public identity',''),('audit','Private activity log',''),('store','Encrypted storage folder',''),('store_key','Storage unlock key','')]
        for name,label,default in fields:self.values[name]=tk.StringVar(value=managed.get(name,default) if managed else default)
        self.verified=tk.BooleanVar();self.memory=tk.BooleanVar();self.peer_close=tk.BooleanVar();self.auto_close=tk.BooleanVar();self.final_result=None
        self.values['storage']=tk.StringVar(value='snapshot')
        self.values['storage'].trace_add('write',self.invalidate_trust)
        for k in ('peer','pub','channel','key','unlock','mode','addr','profile','audit','store','store_key'):self.values[k].trace_add('write',self.invalidate_trust)
        def label(parent,row,text):ttk.Label(parent,text=text,style='Section.TLabel').grid(row=row,column=0,columnspan=3,sticky='w',pady=(8,3))
        def field(parent,row,key,title,browse=False):
            ttk.Label(parent,text=title).grid(row=row,column=0,sticky='w',padx=(0,10),pady=4)
            ttk.Entry(parent,textvariable=self.values[key],state='readonly' if managed and key in hvmanaged.FIXED_FIELDS else 'normal').grid(row=row,column=1,sticky='ew',pady=4)
            if browse and not (managed and key in hvmanaged.FIXED_FIELDS):ttk.Button(parent,text='Browse…',command=lambda:self.browse(key)).grid(row=row,column=2,padx=(6,0))
        identity=eva.guided(connect,0,1,'Set up your identity','Create a new identity or load a saved connection. Keep private keys separate.')
        bar=ttk.Frame(identity);bar.grid(row=0,column=0,columnspan=3,sticky='w')
        ttk.Button(bar,text='New store' if managed else 'Create identity',command=self.new_store if managed else self.provision_local,style='Primary.TButton').pack(side='left')
        ttk.Button(bar,text='Load connection',command=self.load_profile).pack(side='left',padx=6)
        bar=ttk.Frame(identity);bar.grid(row=1,column=0,columnspan=3,sticky='w',pady=(6,0))
        ttk.Button(bar,text='Share public identity…',command=self.share_identity).pack(side='left');ttk.Button(bar,text='Save connection…',command=self.save_profile).pack(side='left',padx=6)
        trust=eva.guided(connect,1,2,'Verify your contact','Agree on one connection code. Compare both public identity fingerprints independently.')
        field(trust,0,'channel','Connection code')
        ttk.Button(trust,text='Generate code',command=self.new_channel).grid(row=0,column=2,padx=(6,0))
        field(trust,1,'peer','Contact identity',True)
        bar=ttk.Frame(trust);bar.grid(row=2,column=0,columnspan=3,sticky='w')
        ttk.Button(bar,text='Check fingerprints',command=self.inspect_peer).pack(side='left');ttk.Button(bar,text='Copy connection code',command=self.copy_code).pack(side='left',padx=6)
        self.verify_button=ttk.Checkbutton(trust,text='I compared both identities through a trusted separate channel',variable=self.verified,state='disabled');self.verify_button.grid(row=3,column=0,columnspan=3,sticky='w',pady=(7,0))
        network=eva.guided(connect,2,3,'Connect with someone','One computer listens; the other connects to its address. Verify first.')
        ttk.Label(network,text='Connection role').grid(row=0,column=0,sticky='w')
        ttk.Combobox(network,textvariable=self.values['mode'],values=('connect','listen'),state='readonly').grid(row=0,column=1,sticky='ew')
        field(network,1,'addr','Address and port')
        bar=ttk.Frame(network);bar.grid(row=2,column=0,columnspan=3,sticky='w',pady=(5,4))
        self.start_button=ttk.Button(bar,text='Connect / Listen',command=self.start,style='Primary.TButton');self.start_button.pack(side='left')
        ttk.Button(bar,text='Disconnect',command=self.close_prepared).pack(side='left',padx=6);ttk.Button(bar,text='Force disconnect',command=self.confirm_abort).pack(side='left')
        ttk.Label(network,text='First test: use two fresh identities and 127.0.0.1 on the same computer. Never share private keys.',style='PanelMuted.TLabel',wraplength=565).grid(row=3,column=0,columnspan=3,sticky='w')
        messages.columnconfigure(0,weight=1);messages.rowconfigure(2,weight=1)
        ttk.Label(messages,text='Messages').grid(row=0,column=0,columnspan=3,sticky='w')
        self.text=tk.StringVar();entry=ttk.Entry(messages,textvariable=self.text);entry.grid(row=1,column=0,sticky='ew',pady=8);entry.bind('<Return>',lambda _:self.send_text())
        ttk.Button(messages,text='Send',command=self.send_text,style='Primary.TButton').grid(row=1,column=1,padx=5);ttk.Button(messages,text='Attach small file',command=self.send_file).grid(row=1,column=2)
        history=ttk.Panedwindow(messages,orient='vertical');history.grid(row=2,column=0,columnspan=3,sticky='nsew');sent=ttk.Labelframe(history,text='Outgoing (local queue only, not a delivery receipt)',padding=5);received=ttk.Labelframe(history,text='Received (select to read or save)',padding=5);history.add(sent,weight=1);history.add(received,weight=2)
        self.outgoing=tk.Listbox(sent,height=4,exportselection=False,background=paper,foreground=ink,selectbackground=accent,selectforeground=ink,highlightcolor=eva.ACCENT,relief='flat',highlightthickness=1,highlightbackground=line);self.outgoing.pack(fill='both',expand=True)
        self.list=tk.Listbox(received,height=6,exportselection=False,background=paper,foreground=ink,selectbackground=accent,selectforeground=ink,highlightcolor=eva.ACCENT,relief='flat',highlightthickness=1,highlightbackground=line);self.list.pack(fill='both',expand=True);self.list.bind('<<ListboxSelect>>',self.preview)
        self.detail=tk.StringVar(value='Select a received message to preview it. Confirm receipt after processing it.');ttk.Label(messages,textvariable=self.detail,wraplength=700).grid(row=3,column=0,columnspan=3,sticky='w',pady=8)
        buttons=ttk.Frame(messages);buttons.grid(row=4,column=0,columnspan=3,sticky='w');ttk.Button(buttons,text='Save selected item…',command=self.export).pack(side='left');ttk.Button(buttons,text='Confirm receipt',command=self.commit).pack(side='left',padx=6)
        label(files,0,'Encrypted file transfer')
        ttk.Label(files,text='Use a fresh connection code and new storage for each transfer. Both computers must verify each other first. Files are encrypted during transfer and staging; saved output is plaintext.',wraplength=680).grid(row=1,column=0,columnspan=3,sticky='w',pady=8)
        buttons=ttk.Frame(files);buttons.grid(row=2,column=0,columnspan=3,sticky='w')
        for title,cmd in [('Send file…',lambda:self.start_transfer('send')),('Receive file…',lambda:self.start_transfer('receive')),('Cancel',self.cancel_transfer),('Finish receiving',self.finish_transfer)]:ttk.Button(buttons,text=title,command=cmd).pack(side='left',padx=(0,6))
        self.transfer_progress=ttk.Progressbar(files,maximum=100);self.transfer_progress.grid(row=3,column=0,columnspan=3,sticky='ew',pady=16)
        self.transfer_detail=tk.StringVar(value='No active transfer');ttk.Label(files,textvariable=self.transfer_detail,wraplength=700).grid(row=6,column=0,columnspan=3,sticky='w',pady=8)
        ttk.Label(files,text='Resume: keep the original encrypted staging and staging key, use a fresh connection and store on both computers, then select Receive and choose the original destination and key.',wraplength=700).grid(row=7,column=0,columnspan=3,sticky='w',pady=8)
        ttk.Button(files,text='Create new storage',command=self.new_store).grid(row=4,column=0,sticky='w')
        if managed:ttk.Label(files,text='Managed encrypted staging uses the deployed durability service. Only use a supported local NTFS volume.' if self.managed_stage else 'Managed Windows large-file staging is not yet qualified.',wraplength=680).grid(row=5,column=0,columnspan=3,sticky='w',pady=8)
        elif os.name=='nt':ttk.Label(files,text='Windows: enable strict encrypted file staging in Settings. Administrator privileges are required.',wraplength=680).grid(row=5,column=0,columnspan=3,sticky='w',pady=8)
        label(settings,0,'Local identity and storage (advanced)')
        for row,key in enumerate(('pub','key','unlock','audit','store','store_key'),1):field(settings,row,key,next(l for n,l,d in fields if n==key),True)
        ttk.Label(settings,text='Storage type').grid(row=7,column=0,sticky='w');ttk.Combobox(settings,textvariable=self.values['storage'],values=('snapshot','journal'),state='readonly').grid(row=7,column=1,sticky='ew')
        ttk.Label(settings,text='Protocol profile').grid(row=8,column=0,sticky='w');ttk.Combobox(settings,textvariable=self.values['profile'],values=('P0','P1','P2','P3'),state='readonly').grid(row=8,column=1,sticky='ew')
        ttk.Checkbutton(settings,text='Test without durable recovery (volatile; no recovery after interruption)',variable=self.memory,state='disabled' if managed else 'normal').grid(row=9,column=0,columnspan=3,sticky='w')
        ttk.Checkbutton(settings,text='Coordinate disconnection with the other computer',variable=self.peer_close).grid(row=10,column=0,columnspan=3,sticky='w')
        ttk.Checkbutton(settings,text='Automatically finish disconnection (both computers must enable)',variable=self.auto_close).grid(row=11,column=0,columnspan=3,sticky='w')
        bar=ttk.Frame(settings);bar.grid(row=12,column=0,columnspan=3,sticky='w',pady=8)
        for title,cmd in [('Save connection',self.save_profile),('Status',lambda:self.submit('status')),('Flush',lambda:self.submit('flush')),('Prepare disconnect',lambda:self.submit('prepare_close')),('Force disconnect',self.confirm_abort)]:ttk.Button(bar,text=title,command=cmd).pack(side='left',padx=(0,5))
        self.windows_stage=tk.BooleanVar(value=os.name=='nt' and os.environ.get('HV_WINDOWS_STAGING_CANDIDATE')=='1')
        if os.name=='nt' and not managed:
            ttk.Checkbutton(settings,text='Enable strict encrypted file staging (administrator, test data only)',variable=self.windows_stage,command=self.confirm_windows_stage).grid(row=13,column=0,columnspan=3,sticky='w')
        footer=ttk.Frame(panel,padding=(0,8,0,0),style='Shell.TFrame');footer.pack(side='bottom',fill='x')
        self.connection=tk.StringVar(value='Disconnected');ttk.Label(footer,textvariable=self.connection,style='Status.TLabel').pack(anchor='w')
        self.status=tk.StringVar(value='Create protected storage or load a matching connection.' if managed else 'Create or load your identity to begin.');ttk.Label(footer,textvariable=self.status,style='Muted.TLabel',wraplength=850).pack(anchor='w',pady=(4,0))
        tabs.pack(fill='both',expand=True)
        root.protocol('WM_DELETE_WINDOW',self.shutdown);root.after(50,self.poll)
    def share_identity(self):
        if self.client or self.provisioning or self.transfer:return
        try:
            source=Path(self.values['pub'].get())
            if not source.is_file():raise ValueError('Create or load your public identity first.')
            with source.open('rb') as f:raw=f.read(65537)
            if not raw or len(raw)>65536:raise ValueError('Invalid public identity size')
            pins=fingerprints(self.binary,source)
            target=filedialog.asksaveasfilename(title='Save a copy of your public identity',defaultextension='.pub')
            if not target:return
            with source.open('rb') as f:current=f.read(65537)
            if current!=raw:raise ValueError('Public identity changed; inspect it again.')
            save_new(target,raw)
            messagebox.showinfo('Your public identity',pins+'\nShare this public file only. Compare fingerprints separately.')
            self.status.set('Public identity copied. Never share private identity or unlock files.')
        except Exception as e:self.status.set('Public identity could not be shared: '+str(e))
    def browse(self,n):
        p=filedialog.askdirectory() if n in ('audit','store') else filedialog.askopenfilename()
        if p:self.values[n].set(p)
    def copy_code(self):
        code=self.values['channel'].get()
        if code:self.root.clipboard_clear();self.root.clipboard_append(code);self.status.set('Public connection code copied.')
    def confirm_windows_stage(self):
        if self.managed:self.windows_stage.set(False);return
        if self.windows_stage.get() and not messagebox.askyesno('Strict encrypted staging','This requires administrator privileges and supported NTFS storage. It does not enable an insecure fallback. Use only disposable test data. Enable for this session?'):
            self.windows_stage.set(False)
        if os.name=='nt' and not self.windows_stage.get():os.environ.pop('HV_WINDOWS_STAGING_CANDIDATE',None)
    def lock_setup(self,locked):
        if locked==self.setup_locked:return
        self.setup_locked=locked
        if locked:
            self.locked_controls=[]
            def visit(widget):
                for child in widget.winfo_children():
                    if isinstance(child,(ttk.Entry,ttk.Combobox,ttk.Checkbutton)):
                        self.locked_controls.append((child,str(child.cget('state'))));child.configure(state='disabled')
                    visit(child)
            visit(self.connect_tab);visit(self.settings_tab)
        else:
            for child,state in self.locked_controls:child.configure(state=state)
            self.locked_controls=[]
            self.verify_button.configure(state='normal' if self.checked_identity is not None else 'disabled')
    def invalidate_trust(self,*_):
        self.checked_identity=None;self.verified.set(False)
        if hasattr(self,'verify_button'):self.verify_button.configure(state='disabled')
    def identity_snapshot(self):
        result=[]
        for k in ('pub','peer'):
            p=Path(self.values[k].get()).resolve(strict=True)
            with p.open('rb') as f:raw=f.read(65537)
            if not raw or len(raw)>65536:raise ValueError('Invalid public identity size')
            result.append((str(p),hashlib.sha256(raw).hexdigest()))
        return tuple(result)
    def trust_valid(self):
        if not self.verified.get() or self.checked_identity is None:return False
        try:ok=self.identity_snapshot()==self.checked_identity
        except (OSError,ValueError):ok=False
        if not ok:self.invalidate_trust()
        return ok
    def inspect_peer(self):
        if self.client or self.provisioning or self.transfer:return
        self.invalidate_trust()
        try:
            before=self.identity_snapshot()
            peer=fingerprints(self.binary,self.values['peer'].get())
            local=fingerprints(self.binary,self.values['pub'].get())
            if self.identity_snapshot()!=before:raise ValueError('Public identity changed during inspection')
        except Exception as e:self.status.set('Identity inspection failed: '+str(e));return
        messagebox.showinfo('Compare public fingerprints','\n'.join([peer,'','YOUR PUBLIC IDENTITY',local,'','Compare both identities with the other person using a trusted separate channel. Tick the verification box only if all fingerprints match.']))
        try:
            if self.identity_snapshot()!=before:raise ValueError('Public identity changed')
        except (OSError,ValueError) as e:self.status.set(str(e));return
        self.checked_identity=before;self.verify_button.configure(state='normal')
    def new_channel(self):
        if self.client or self.provisioning or self.transfer:return
        if self.values['channel'].get() and not messagebox.askyesno('New channel','Replace the displayed channel ID? Use a new store for a new channel.'):return
        try:self.values['channel'].set(channel_id(self.binary));self.verified.set(False)
        except Exception as e:self.status.set('Channel ID generation failed: '+str(e))
    def provision_local(self):
        if self.managed:self.status.set('Identity provisioning belongs to the separate signer account.');return
        if self.client or self.provisioning or self.transfer:return
        parent=filedialog.askdirectory(title='Choose private parent directory for new credentials')
        if not parent:return
        name=simpledialog.askstring('New local identity','New directory name (must not exist):',parent=self.root)
        if not name:return
        if name in ('.','..') or Path(name).name!=name or '/' in name or '\\' in name:
            self.status.set('Use one new directory name.');return
        if not messagebox.askyesno('Provision local identity','Create independent unlock keys and protected store? Only the public identity may be shared.'):return
        self.provisioning=True;self.start_button.configure(state='disabled');self.status.set('Provisioning private local identity and store...')
        result=queue.Queue(maxsize=1);storage=self.values['storage'].get()
        def worker():
            try:result.put((True,provision(self.binary,Path(parent)/name,storage,signer=self.signer)))
            except Exception as e:result.put((False,str(e)))
        def check():
            try:ok,value=result.get_nowait()
            except queue.Empty:self.root.after(100,check);return
            self.provisioning=False;self.start_button.configure(state='normal')
            if not ok:self.status.set('Provisioning failed; inspect private partial directory: '+value);return
            fields,pins=value
            for k,v in fields.items():self.values[k].set(v)
            self.values['storage'].set(storage);self.invalidate_trust();self.memory.set(False)
            self.status.set('Local identity created. Verify both peer pins independently.')
            messagebox.showinfo('Local public fingerprints',pins+'\nShare only identity.pub and these public fingerprints.')
        threading.Thread(target=worker,daemon=True).start();self.root.after(100,check)
    def new_store(self):
        if self.client or self.provisioning or self.transfer:return
        parent=filedialog.askdirectory(title='Private parent directory for new channel store')
        if not parent:return
        name=simpledialog.askstring('New channel store','New directory name (must not exist):',parent=self.root)
        if not name or name in ('.','..') or Path(name).name!=name or '/' in name or '\\' in name:return
        if not messagebox.askyesno('New store','Create independent protected storage? Existing signer identity and its audit directory will be preserved.' if self.managed else 'Create independent storage key, store and audit directory? Existing identity will be preserved.'):return
        self.provisioning=True;self.start_button.configure(state='disabled');result=queue.Queue(maxsize=1);storage=self.values['storage'].get()
        def worker():
            try:result.put((True,provision_store(self.binary,Path(parent)/name,storage,managed=bool(self.managed))))
            except Exception as e:result.put((False,str(e)))
        def check_result():
            try:ok,value=result.get_nowait()
            except queue.Empty:self.root.after(100,check_result);return
            self.provisioning=False;self.start_button.configure(state='normal')
            if ok:
                for k,v in value.items():self.values[k].set(v)
                self.values['storage'].set(storage);self.values['channel'].set('');self.verified.set(False);self.memory.set(False);self.status.set('Fresh store created. Agree a fresh channel ID and verify peer pins.')
            else:self.status.set('Store creation failed: '+value)
        threading.Thread(target=worker,daemon=True).start();self.root.after(100,check_result)
    def save_profile(self):
        if self.client or self.provisioning or self.transfer:return
        if not messagebox.askyesno('Save local profile','Save local paths and connection metadata as plaintext? No key contents or peer trust assertion will be saved.'):return
        p=filedialog.asksaveasfilename(defaultextension='.json')
        if p:
            try:hvprofiles.save(p,{k:v.get() for k,v in self.values.items()});self.status.set('Profile saved; protect its local metadata.')
            except Exception as e:self.status.set('Profile save failed: '+str(e))
    def load_profile(self):
        if self.client or self.provisioning or self.transfer:return
        p=filedialog.askopenfilename()
        if p:
            try:
                fields=hvprofiles.load(p)
                if self.managed:hvmanaged.check(fields,self.managed)
            except Exception as e:self.status.set('Profile load failed: '+str(e));return
            for k,v in fields.items():self.values[k].set(v)
            self.invalidate_trust();self.memory.set(False);self.status.set('Profile loaded. Independently verify both peer fingerprints again.')
    def start_transfer(self,action):
        if self.managed and not self.managed_stage:self.status.set('Managed Windows large-file staging is not yet qualified; no weaker fallback.');return
        if self.managed:
            try:hvmanaged.check({k:v.get() for k,v in self.values.items()},self.managed)
            except ValueError as e:self.status.set(str(e));return
        if self.client or self.provisioning or self.transfer:return
        if os.name != 'posix' and not (os.name == 'nt' and (self.managed_stage or self.windows_stage.get())):self.status.set('Large-file staging is unavailable on this platform; no insecure fallback.');return
        if self.memory.get() or not self.trust_valid():self.status.set('Transfer requires protected mode and independently verified peer pins.');return
        if not messagebox.askyesno('Dedicated transfer','Use a fresh dedicated channel ID and new protected store for this attempt; not a chat channel. Confirm both endpoints use resumable transfer v2?'):return
        if os.name=='nt' and not self.managed:os.environ['HV_WINDOWS_STAGING_CANDIDATE']='1'
        staging_key=None
        if action=='receive':
            if not messagebox.askyesno('Encrypted staging / plaintext export','Interrupted data is encrypted locally. Final output is plaintext; a crash during publication may leave private plaintext temporary data. Continue?'):return
            p=filedialog.asksaveasfilename(title='Choose new plaintext destination')
            if not p:return
            new=messagebox.askyesnocancel('Staging key','Generate a NEW independent staging key? Choose No to select the original key for resumption. Keep this key private and separate from the data.')
            if new is None:return
            staging_key=(filedialog.asksaveasfilename(title='New private staging key',defaultextension='.hvstagekey') if new else filedialog.askopenfilename(title='Existing private staging key'))
            if not staging_key:return
            try:
                if new:generate_key(staging_key)
                load_key(staging_key)
            except Exception as e:self.status.set('Staging key failed: '+str(e));return
        else:p=filedialog.askopenfilename()
        if not p:return
        if not self.trust_valid():self.status.set('Public identity changed. Verify again.');return
        self.tabs.select(self.files_tab);self.transfer_detail.set('Preparing transfer');self.transfer_progress.configure(value=0);self.start_button.configure(state='disabled');self.status.set('Starting dedicated transfer...')
        self.lock_setup(True);self.connection.set('Dedicated file transfer');self.transfer=TransferJob(self.binary,self.signer,{k:v.get() for k,v in self.values.items()},action,p,staging_key)
    def cancel_transfer(self):
        if self.transfer:self.transfer.cancel.set();self.status.set('Cancelling locally; staging may remain.')
    def finish_transfer(self):
        if self.transfer and self.transfer.action=='receive' and self.transfer.published and messagebox.askyesno('Finish receiver','Has the sender confirmed the final digest and acknowledgement?'):self.transfer.finish.set()
    def poll_transfer(self):
        if not self.transfer:return
        for _ in range(32):
            try:kind,value=self.transfer.events.get_nowait()
            except queue.Empty:break
            if kind=='progress':
                n,total=value;self.transfer_progress.configure(value=100*n/total if total else 100);self.status.set(f'Transfer: {n:,}/{total:,} bytes');self.transfer_detail.set(f'{n:,} of {total:,} bytes ({100*n/total if total else 100:.1f}%)')
            elif kind=='published':self.transfer.published=True;self.status.set('Published SHA-256 '+value+'. Confirm sender result, then Finish receiver.')
            elif kind=='sent':self.status.set('Peer acknowledged final digest '+value)
            elif kind in ('success','failure','cancelled'):
                self.status.set(kind.upper()+': '+value);self.transfer_detail.set(kind.capitalize()+': '+value);self.transfer=None;self.start_button.configure(state='normal');self.connection.set('Disconnected');self.invalidate_trust();self.lock_setup(False);break
            else:self.status.set(value)
    def start(self):
        if self.client or self.provisioning or self.transfer:return
        if not self.trust_valid():messagebox.showerror('Peer verification','Verify the public pins before opening a channel.');return
        args={k:v.get() for k,v in self.values.items()};self.volatile=self.memory.get()
        if self.managed:
            try:
                hvmanaged.check(args,self.managed)
                if self.volatile:raise ValueError('Managed Windows requires protected storage')
            except ValueError as e:self.status.set(str(e));return
        if self.volatile:args['store']=args['store_key']=None
        try:self.client=Client(self.binary,signer=self.signer,memory=self.volatile,peer_close=self.peer_close.get(),auto_close=self.auto_close.get(),**args)
        except (ValueError,OSError) as e:self.status.set(str(e));return
        self.final_result=None;self.closing=False;self.prepared=False;self.inbox.clear();self.list.delete(0,'end');self.outgoing.delete(0,'end');self.pending_commit=None;self.ready=False;self.start_button.configure(state='disabled');self.connection.set('Connecting / listening');self.status.set('Starting native endpoint...')
        self.lock_setup(True);self.commands=queue.Queue(maxsize=4);self.errors=queue.Queue(maxsize=4);self.generation+=1
        client=self.client;commands=self.commands;errors=self.errors
        def worker():
            while True:
                item=commands.get()
                if item is None:return
                try:getattr(client,item[0])(*item[1:])
                except (ValueError,OSError,RuntimeError) as e:
                    try:errors.put_nowait(str(e))
                    except queue.Full:pass
        threading.Thread(target=worker,daemon=True).start()
    def submit(self,name,*args):
        if not self.client or not self.ready:self.status.set('Endpoint not ready');return False
        try:self.commands.put_nowait((name,*args));return True
        except queue.Full:self.status.set('Local command queue full');return False
    def close_prepared(self):
        if not self.client:return
        if not self.ready:
            self.confirm_abort();return
        if self.prepared and not self.auto_close.get():
            if messagebox.askyesno('Disconnect','Have both computers completed preparation? Closing early can interrupt the other computer.'):
                self.submit('close')
        elif not self.closing:
            if self.submit('prepare_close'):self.closing=True;self.status.set('Preparing to disconnect. Continue confirming received items.')
        else:self.status.set('Still preparing. Continue processing received items.')
    def confirm_abort(self):
        if self.client and messagebox.askyesno('Force disconnect','Disconnect immediately? Unconfirmed messages may be delivered again.'):
            self.abort()
    def send_text(self):
        text=self.text.get();data=text.encode('utf-8')
        if len(data)>65536:self.status.set('Text exceeds 64 KiB; select a file instead');return
        if self.closing:self.status.set('Disconnect in progress; sending is disabled.');return
        if data and self.submit('send',data):
            if self.outgoing.size()>=100:self.outgoing.delete(0)
            self.outgoing.insert('end','Queued locally: '+text[:240]);self.outgoing.see('end');self.text.set('')
    def send_file(self):
        p=filedialog.askopenfilename()
        if p and not self.closing:self.submit('send_file',p)
    def selected(self):
        s=self.list.curselection();return list(self.inbox)[s[0]] if s else None
    def preview(self,_=None):
        seq=self.selected()
        if seq is not None:
            data=self.inbox[seq]
            try:preview=data[:512].decode('utf-8')
            except UnicodeError:preview='Binary item. Save to view.'
            self.detail.set(f'Sequence {seq}, {len(data)} bytes. Preview: '+preview)
    def export(self):
        seq=self.selected()
        if seq is None:return
        p=filedialog.asksaveasfilename()
        if p:
            try:save_new(p,self.inbox[seq]);self.status.set('Plaintext exported. Not automatically committed.')
            except OSError as e:self.status.set(str(e))
    def commit(self):
        seq=self.selected()
        if seq is None or self.pending_commit is not None:return
        if self.volatile:
            # Native volatile delivery already consumed; this only removes the UI copy.
            for n in list(self.inbox):
                if n<=seq:del self.inbox[n]
            self.list.delete(0,'end')
            for n,data in self.inbox.items():self.list.insert('end',f'Sequence {n} | {len(data)} bytes')
            self.status.set('Volatile mode: cleared already consumed items.');return
        if messagebox.askyesno('Confirm receipt',f'Confirm you have processed all received messages up to and including item {seq}?') and self.submit('commit',seq):self.pending_commit=seq
    def poll(self):
        self.poll_transfer()
        if self.client:
            try:
                while True:self.status.set(self.errors.get_nowait());self.pending_commit=None
            except queue.Empty:pass
            for _ in range(8):
                try:e=self.client.event(timeout=0)
                except queue.Empty:break
                kind=e['event']
                if kind=='ready':self.ready=True;self.connection.set('Connected (authenticated)');self.status.set('Connected. Peer identity verified locally.');self.tabs.select(self.messages_tab)
                elif kind=='close_preparing':self.closing=True;self.status.set('Sends frozen. Continue processing and committing inbound messages.')
                elif kind=='close_prepared':self.prepared=True;self.status.set('Peer-coordinated barriers complete. Verify BOTH endpoints prepared before Close.' if e.get('peer_coordinated') else 'Local outbound barrier complete. Verify BOTH endpoints prepared before Close.')
                elif kind=='close_final':
                    self.final_result=e.get('result') or 'uncertain';self.status.set('Automatic close: '+self.final_result)
                elif kind=='message':
                    if len(self.inbox)>=16:self.status.set('Inbox limit reached; endpoint aborted. Uncommitted durable items may redeliver.');self.abort(preserve=True);break
                    self.inbox[e['seq']]=e['data'];self.list.insert('end',f"Sequence {e['seq']} | {len(e['data'])} bytes")
                elif kind=='committed':
                    for seq in list(self.inbox):
                        if seq<=e['seq']:del self.inbox[seq]
                    self.list.delete(0,'end')
                    for seq,data in self.inbox.items():self.list.insert('end',f'Sequence {seq} | {len(data)} bytes')
                    self.pending_commit=None;self.status.set(f"Committed through {e['seq']}")
                elif kind=='exit':self.status.set(f"Native exit {e['code']}" if self.final_result is None else f"Automatic close: {self.final_result}; exit {e['code']}");self.abort(preserve=True);break
                elif kind in ('error','client_error'):self.pending_commit=None;self.status.set(e.get('error',kind))
                elif kind=='status':self.status.set('Connection status: '+str(e))
                else:self.status.set(str(e))
        self.root.after(50,self.poll)
    def abort(self,preserve=False):
        if self.client:
            c=self.client;self.client=None;self.ready=False;self.closing=False;self.prepared=False;self.connection.set('Disconnected');self.invalidate_trust();self.lock_setup(False)
            while True:
                try:self.commands.get_nowait()
                except queue.Empty:break
            self.commands.put_nowait(None);c.abort();self.start_button.configure(state='normal')
        if not preserve:self.status.set('Disconnected. Uncommitted durable messages may redeliver.')
    def shutdown(self):
        if self.transfer:self.cancel_transfer();self.status.set('Transfer cancellation requested; close after local endpoint exits.');return
        if self.provisioning:self.status.set('Provisioning in progress; wait for its result before closing.');return
        self.abort();self.root.destroy()

def main():
    p=argparse.ArgumentParser();p.add_argument('--binary',required=True);p.add_argument('--signer',required=True);a=p.parse_args()
    r=tk.Tk();Operator(r,a.binary,a.signer);r.mainloop()
if __name__=='__main__':main()
