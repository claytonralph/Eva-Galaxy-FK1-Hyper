import tkinter as tk
from hvoperator import Operator
r=tk.Tk();o=Operator(r,'/nonexistent/hypervelocity','/nonexistent/eva-signerd');r.update();assert o.values['profile'].get()=='P0';assert not o.memory.get();assert not o.verified.get();assert o.client is None
r.after(100,o.shutdown);r.mainloop();print('PASS: actual Tk window creation, widget layout, protected defaults and shutdown; no GUI network interaction')
