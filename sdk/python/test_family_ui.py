# SPDX-License-Identifier: Apache-2.0
"""Display-dependent family-theme regression; no network or secret data."""
import argparse, tkinter as tk
from tkinter import ttk
from pathlib import Path
from hvoperator import Operator
import evastyle as eva

def main():
    p=argparse.ArgumentParser();p.add_argument('binary',type=Path);p.add_argument('signer',type=Path);a=p.parse_args()
    root=tk.Tk();op=Operator(root,a.binary.resolve(),a.signer.resolve())
    try:
        style=ttk.Style(root)
        assert root.cget('background')==eva.BG and style.lookup('TEntry','fieldbackground')==eva.FIELD
        assert root.title()=='Eva-Galaxy Fk1-Hyper 1.0'
        assert not op.verified.get() and not op.memory.get() and not op.trust_valid()
        assert str(op.verify_button.cget('state'))=='disabled'
        def walk(w):
            for c in w.winfo_children():yield c;yield from walk(c)
        for dimensions in ('900x810','960x840','1100x900') if __import__('os').name!='nt' else ('900x880','960x900','1100x960'):
            root.geometry(dimensions);root.update()
            for tab in (op.connect_tab,op.messages_tab,op.files_tab,op.settings_tab):
                op.tabs.select(tab);root.update()
                assert op.brand_artwork.winfo_ismapped()
                assert root._eva_header_icon.width()==186 and root._eva_header_icon.height()==123
                assert op.brand_artwork.winfo_width()>=186 and op.brand_artwork.winfo_height()>=123
                for w in walk(tab):
                    if w.winfo_ismapped() and isinstance(w,(ttk.Button,ttk.Entry,ttk.Combobox,ttk.Checkbutton,ttk.Label)):
                        x,y=w.winfo_rootx(),w.winfo_rooty(); parent=w.master
                        assert x>=parent.winfo_rootx()-1 and y>=parent.winfo_rooty()-1 and x+w.winfo_width()<=parent.winfo_rootx()+parent.winfo_width()+1 and y+w.winfo_height()<=parent.winfo_rooty()+parent.winfo_height()+1,(dimensions,str(w),str(w.cget('text')) if 'text' in w.keys() else '',w.winfo_geometry(),parent.winfo_geometry())
                        assert w.winfo_width()>=w.winfo_reqwidth()-1 or isinstance(w,(ttk.Entry,ttk.Combobox)),(dimensions,str(w),'width',w.winfo_width(),w.winfo_reqwidth())
                        assert w.winfo_height()>=w.winfo_reqheight()-1,(dimensions,str(w),'height',w.winfo_height(),w.winfo_reqheight())
        print('PASS: family palette, protected defaults, 4 tabs at 3 window sizes; no clipped mapped controls')
    finally:root.destroy()
if __name__=='__main__':main()
