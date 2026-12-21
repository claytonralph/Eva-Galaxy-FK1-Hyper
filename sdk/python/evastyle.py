# SPDX-License-Identifier: Apache-2.0
"""EVA-GALAXY family UI, adapted from FK-1 assembled-desktop/chat_desktop.py
and ascendant_ui.py at 1adb759ae0fbdbe2569395c1e1ab8c804d294f21.
Visual helpers only: no FK-1 connection or credential code imported.
"""
from pathlib import Path
import tkinter as tk
from tkinter import ttk
BG='#09182e'; PANEL='#112847'; FIELD='#1c3a60'; FG='#e5eaf3'; MUTED='#a6b5cc'; ACCENT='#6cbaff'; OUTLINE='#5179a8'; CHAT='#0b203d'

def install_rounded_elements(root,style):
    owner=root._root()
    if hasattr(owner,'_eva_rounded_images'):return
    images=[]
    def surface(top,bottom,edge,r=7):
        size=20;im=tk.PhotoImage(master=owner,width=size,height=size)
        def rgb(s):return tuple(int(s[i:i+2],16) for i in (1,3,5))
        a,b=rgb(top),rgb(bottom)
        for y in range(size):
            for x in range(size):
                cx=min(max(x,r),size-1-r);cy=min(max(y,r),size-1-r)
                distance=((x-cx)**2+(y-cy)**2)**.5
                if distance>r:continue
                boundary=distance>=r-1 or x==0 or x==size-1 or y==0 or y==size-1
                shade=edge if boundary else '#'+''.join(f'{round(v+(w-v)*y/(size-1)):02x}' for v,w in zip(a,b))
                im.put(shade,to=(x,y))
        images.append(im);return im
    for name,palette in (('EvaOutline',('#203c60','#152d4c','#7d9dbf')),('EvaPrimary',('#248dff','#0d56ce','#79bcff'))):
        normal=surface(*palette)
        hover=surface('#31577e','#1c416a','#a6d0ff') if name=='EvaOutline' else surface('#45a4ff','#1d70e4','#b5e2ff')
        pressed=surface('#123058','#122948','#78b0ea');disabled=surface('#1c314e','#172b45','#4b6583')
        element=name+'.border'
        style.element_create(element,'image',normal,('disabled',disabled),('pressed',pressed),('active',hover),border=7,sticky='nsew')
        style.layout('TButton' if name=='EvaOutline' else 'Primary.TButton',[(element,{'sticky':'nsew','children':[('Button.padding',{'sticky':'nsew','children':[('Button.focus',{'sticky':'nsew','children':[('Button.label',{'sticky':'nsew'})]})]})]})])
    owner._eva_rounded_images=images

def apply_theme(root):
    root.configure(background=BG);style=ttk.Style(root);style.theme_use('clam')
    style.configure('.',background=BG,foreground=FG,font=('TkDefaultFont',10))
    style.configure('TFrame',background=PANEL);style.configure('Shell.TFrame',background=BG)
    style.configure('TLabel',background=PANEL,foreground=FG)
    style.configure('Header.TLabel',background=BG,foreground=FG,font=('TkDefaultFont',11))
    style.configure('Muted.TLabel',background=BG,foreground=MUTED,font=('TkDefaultFont',9))
    style.configure('PanelMuted.TLabel',background=PANEL,foreground=MUTED,font=('TkDefaultFont',9))
    style.configure('Section.TLabel',background=PANEL,foreground=FG,font=('TkDefaultFont',11,'bold'))
    style.configure('Status.TLabel',background=FIELD,foreground=FG,padding=(8,4))
    style.configure('TButton',background=PANEL,foreground=FG,padding=(6,1),width=0,bordercolor=FIELD)
    style.map('TButton',background=[('active',FIELD),('disabled',BG)],foreground=[('disabled','#8597b0')])
    style.configure('Primary.TButton',background='#1769cf',foreground='#ffffff',bordercolor='#4499ff')
    style.map('Primary.TButton',background=[('disabled',PANEL),('active','#227ee6')],foreground=[('disabled','#8495ad')])
    style.configure('TEntry',fieldbackground=FIELD,foreground=FG,insertcolor=FG,padding=4,bordercolor=OUTLINE,lightcolor=FIELD,darkcolor=FIELD)
    style.map('TEntry',fieldbackground=[('disabled',PANEL)],foreground=[('disabled',MUTED)],bordercolor=[('focus',ACCENT)])
    style.configure('TCombobox',fieldbackground=FIELD,background=PANEL,foreground=FG,arrowcolor=ACCENT,padding=4,bordercolor=OUTLINE,lightcolor=FIELD,darkcolor=FIELD)
    style.map('TCombobox',fieldbackground=[('readonly',FIELD),('disabled',PANEL)],foreground=[('disabled',MUTED),('readonly',FG)])
    style.configure('TCheckbutton',background=PANEL,foreground=FG,indicatorcolor=FIELD,indicatormargin=4)
    style.map('TCheckbutton',background=[('active',PANEL)],foreground=[('disabled',MUTED)],indicatorcolor=[('selected','#2179e9'),('disabled',FIELD)])
    style.configure('TNotebook',background=BG,bordercolor=OUTLINE,padding=0)
    style.configure('TNotebook.Tab',background=FIELD,foreground=MUTED,padding=(18,5),bordercolor=OUTLINE)
    style.map('TNotebook.Tab',background=[('selected',PANEL),('active','#31577e')],foreground=[('selected',FG)])
    style.configure('TLabelframe',background=PANEL,bordercolor=OUTLINE,lightcolor=PANEL,darkcolor=PANEL)
    style.configure('TLabelframe.Label',background=PANEL,foreground=FG)
    style.configure('TPanedwindow',background=PANEL)
    style.configure('Horizontal.TProgressbar',background='#338ff4',troughcolor=FIELD,bordercolor=PANEL,lightcolor='#338ff4',darkcolor='#1769cf')
    style.configure('Vertical.TScrollbar',background='#385577',troughcolor=CHAT,bordercolor=CHAT,arrowcolor='#9bb6d8',width=13)
    install_rounded_elements(root,style)
    for key,val in (('background',FIELD),('foreground',FG),('selectBackground','#365679'),('selectForeground',FG)):
        root.option_add('*TCombobox*Listbox.'+key,val)
    return style

def logo(parent):
    assets=Path(__file__).resolve().parent/'branding'
    root=parent.winfo_toplevel()
    root._eva_product_icon=tk.PhotoImage(master=root,file=str(assets/'fk1-hyper.png'))
    root.iconphoto(False,root._eva_product_icon)
    root._eva_header_icon=tk.PhotoImage(master=root,file=str(assets/'fk1-hyper-header.png'))
    return ttk.Label(parent,image=root._eva_header_icon,style='Header.TLabel')

def rounded_panel(parent):
    card=tk.Frame(parent,bg=BG,bd=0,highlightthickness=0)
    art=tk.Canvas(card,bg=BG,bd=0,highlightthickness=0)
    art.place(x=0,y=0,relwidth=1,relheight=1);art.tk.call('lower',art._w)
    def paint(event):
        w,h=event.width-1,event.height-1;r=min(11,w//2,h//2);art.delete('all')
        if r<1:return
        art.create_polygon(r,1,w-r,1,w,1,w,r,w,h-r,w,h,w-r,h,r,h,1,h,1,h-r,1,r,1,1,fill=PANEL,outline=OUTLINE,width=1,smooth=True,splinesteps=18)
    art.bind('<Configure>',paint);return card

def guided(parent,row,number,title,description):
    card=rounded_panel(parent);card.grid(row=row,column=0,sticky='nsew',pady=(0,7));card.columnconfigure(0,minsize=221);card.columnconfigure(2,weight=1);card.rowconfigure(0,weight=1)
    # Keep the guide column aligned across cards, but let wrapped labels request their full height.
    rail=tk.Frame(card,bg=PANEL);rail.grid(row=0,column=0,sticky='nsew',padx=(10,6),pady=8);rail.columnconfigure(1,weight=1)
    badge=tk.Canvas(rail,width=26,height=26,bg=PANEL,highlightthickness=0);badge.grid(row=0,column=0,sticky='nw',padx=(0,7));badge.create_oval(1,1,25,25,fill='#2179e9',outline='');badge.create_text(13,13,text=str(number),fill='white',font=('TkDefaultFont',11,'bold'))
    ttk.Label(rail,text=title,style='Section.TLabel',wraplength=165).grid(row=0,column=1,sticky='nw')
    ttk.Label(rail,text=description,style='PanelMuted.TLabel',wraplength=190).grid(row=1,column=0,columnspan=2,sticky='nw',pady=(6,0))
    tk.Frame(card,width=1,bg='#35577e').grid(row=0,column=1,sticky='ns',pady=8)
    panel=ttk.Frame(card,padding=(8,7));panel.grid(row=0,column=2,sticky='nsew',padx=(2,8),pady=5);panel.columnconfigure(1,weight=1)
    return panel
