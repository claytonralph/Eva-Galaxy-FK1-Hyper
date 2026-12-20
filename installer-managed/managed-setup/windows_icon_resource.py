#!/usr/bin/env python3
"""Create a deterministic AMD64 COFF resource object from an existing ICO.
No artwork edits, external compiler or network dependency. Windows Explorer
reads RT_GROUP_ICON and RT_ICON from the executable's PE resource directory.
"""
import argparse
import struct
from pathlib import Path


def icon_entries(data):
    if len(data)<6: raise ValueError('truncated ICO')
    reserved,kind,n=struct.unpack_from('<HHH',data)
    if reserved or kind!=1 or not 1<=n<=64 or 6+16*n>len(data):
        raise ValueError('invalid ICO directory')
    out=[]; ranges=[]
    for i in range(n):
        w,h,colors,r,planes,bits,size,off=struct.unpack_from('<BBBBHHII',data,6+16*i)
        if r or not size or off<6+16*n or off+size>len(data): raise ValueError('invalid ICO image')
        if any(off<b and a<off+size for a,b in ranges): raise ValueError('overlapping ICO images')
        ranges.append((off,off+size));out.append((w,h,colors,r,planes,bits,data[off:off+size]))
    return out


def resource_object(ico):
    entries=icon_entries(ico)
    group=struct.pack('<HHH',0,1,len(entries))+b''.join(struct.pack('<BBBBHHIH',*e[:6],len(e[6]),i) for i,e in enumerate(entries,1))
    # Three directory levels: numeric type, numeric resource id, language.
    manifest=b'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity name="VTMLabs.EvaGalaxy.Fk1Hyper.Setup" version="1.0.0.0" processorArchitecture="amd64" type="win32"/><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>'''
    resources={3:{i:e[6] for i,e in enumerate(entries,1)},14:{1:group},24:{1:manifest}}
    data=bytearray(); fix=[]
    def alloc(n):
        o=len(data);data.extend(b'\0'*n);return o
    def directory(ids):
        off=alloc(16+8*len(ids));struct.pack_into('<HH',data,off+12,0,len(ids));return off
    def entry(off,i,id,child,sub):struct.pack_into('<II',data,off+16+8*i,id,child|(0x80000000 if sub else 0))
    root=directory(sorted(resources));leaves=[]
    for ti,(typeid,items) in enumerate(sorted(resources.items())):
        td=directory(sorted(items));entry(root,ti,typeid,td,True)
        for i,(rid,body) in enumerate(sorted(items.items())):
            lang=directory([1033]);entry(td,i,rid,lang,True)
            leaf=alloc(16);entry(lang,0,1033,leaf,False);leaves.append((leaf,body))
    for leaf,body in leaves:
        while len(data)%4:data.append(0)
        offset=len(data);data.extend(body);struct.pack_into('<IIII',data,leaf,offset,len(body),0,0);fix.append(leaf)
    while len(data)%4:data.append(0)
    # One .rsrc section; each leaf RVA has an ADDR32NB relocation against
    # the section symbol. Go's internal PE linker consumes these relocations.
    raw=60; reloc=raw+len(data); sym=reloc+10*len(fix)
    header=struct.pack('<HHIIIHH',0x8664,1,0,sym,1,0,0)
    section=struct.pack('<8sIIIIIIHHI',b'.rsrc',0,0,len(data),raw,reloc,0,len(fix),0,0x40300040)
    relocs=b''.join(struct.pack('<IIH',o,0,3) for o in fix)
    symbol=struct.pack('<8sIhHBB',b'.rsrc',0,1,0,3,0)
    return header+section+data+relocs+symbol+struct.pack('<I',4)


def verify_pe_icon(executable, ico):
    """Read the actual linked PE resource directory; compare all ICO bytes."""
    pe=executable
    def u16(o):return struct.unpack_from('<H',pe,o)[0]
    def u32(o):return struct.unpack_from('<I',pe,o)[0]
    if pe[:2]!=b'MZ':raise ValueError('missing DOS header')
    off=u32(60)
    if pe[off:off+4]!=b'PE\0\0' or u16(off+4)!=0x8664:raise ValueError('not AMD64 PE')
    optional=off+24
    if u16(optional)!=0x20b or u32(optional+108)<3:raise ValueError('not PE32+ resource directory')
    resource_rva,resource_size=struct.unpack_from('<II',pe,optional+112+16)
    table=optional+u16(off+20);sections=[]
    for i in range(u16(off+6)):
        q=table+40*i;vsize,va,rawsize,rawptr=struct.unpack_from('<IIII',pe,q+8)
        sections.append((va,rawsize,rawptr))
    def read_rva(rva,n):
        for va,size,p in sections:
            if va<=rva and n<=size-(rva-va) and p+(rva-va)+n<=len(pe):return pe[p+rva-va:p+rva-va+n]
        raise ValueError('resource outside file')
    resources=read_rva(resource_rva,resource_size)
    def directory(o):
        named,n=struct.unpack_from('<HH',resources,o+12)
        if named or n>64:raise ValueError('unexpected resource directory')
        items={}
        for i in range(n):
            key,value=struct.unpack_from('<II',resources,o+16+i*8)
            if key in items:raise ValueError('duplicate resource')
            items[key]=value
        return items
    def sub(o):
        if not o&0x80000000:raise ValueError('missing resource subdirectory')
        return directory(o&0x7fffffff)
    def body(o):
        langs=sub(o)
        if set(langs)!={1033}:raise ValueError('unexpected resource language')
        leaf=langs[1033]
        if leaf&0x80000000:raise ValueError('unexpected resource child')
        rva,n,_,_=struct.unpack_from('<IIII',resources,leaf)
        return read_rva(rva,n)
    expected=icon_entries(ico);root=directory(0);images=sub(root[3]);group=sub(root[14])
    if set(images)!=set(range(1,len(expected)+1)) or set(group)!={1}:raise ValueError('incorrect icon inventory')
    for i,e in enumerate(expected,1):
        if body(images[i])!=e[6]:raise ValueError('linked icon bytes changed')
    want=struct.pack('<HHH',0,1,len(expected))+b''.join(struct.pack('<BBBBHHIH',*e[:6],len(e[6]),i) for i,e in enumerate(expected,1))
    if body(group[1])!=want:raise ValueError('linked group icon changed')
    return len(expected)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('ico',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    with a.output.open('xb') as f:f.write(resource_object(a.ico.read_bytes()))
if __name__=='__main__':main()
