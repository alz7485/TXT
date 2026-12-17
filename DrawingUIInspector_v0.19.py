# -*- coding: utf-8 -*-
"""Authorized PDF Save As and sequential Edge navigation trial. Windows only. No direct HTTP client."""
import os, sys, time, ctypes as c
import multiprocessing as mp
import hashlib, secrets, json, argparse, re
from collections import Counter
from ctypes import wintypes as w
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

VERSION = '0.19'
ALLOWED = {'msedge.exe','iexplore.exe','acrord32.exe','acrobat.exe'}
FOREGROUND_GRACE = 15.0
KEYS = [(0x11,False),(0x10,False),(0x53,False),(0x53,True),(0x10,True),(0x11,True)]

def key_lparam(scan, up):
    return 1 | ((scan & 255) << 16) | (0xC0000000 if up else 0)

def save_title(title):
    t=title.strip().casefold()
    return t.startswith(('名前を付けて保存','名前をつけて保存','別名で保存','別名保存','save as','save a copy','コピーを保存'))

class API:
    def __init__(self):
        self.u=c.WinDLL('user32',use_last_error=True); self.k=c.WinDLL('kernel32',use_last_error=True)
        self.cb=c.WINFUNCTYPE(w.BOOL,w.HWND,w.LPARAM)
        class GUI(c.Structure):
            _fields_=[('cbSize',w.DWORD),('flags',w.DWORD)]+[(x,w.HWND) for x in ('hwndActive','hwndFocus','hwndCapture','hwndMenuOwner','hwndMoveSize','hwndCaret')]+[('rcCaret',w.RECT)]
        self.GUI=GUI
        def bind(d,n,r,*a):
            f=getattr(d,n); f.restype=r; f.argtypes=a
        for n in ('IsWindow','IsWindowVisible','IsIconic'):
            bind(self.u,n,w.BOOL,w.HWND)
        bind(self.u,'GetForegroundWindow',w.HWND)
        bind(self.u,'GetAncestor',w.HWND,w.HWND,w.UINT)
        bind(self.u,'GetWindow',w.HWND,w.HWND,w.UINT)
        bind(self.u,'GetWindowThreadProcessId',w.DWORD,w.HWND,c.POINTER(w.DWORD))
        bind(self.u,'GetGUIThreadInfo',w.BOOL,w.DWORD,c.POINTER(GUI))
        bind(self.u,'GetClassNameW',c.c_int,w.HWND,w.LPWSTR,c.c_int)
        bind(self.u,'GetWindowTextW',c.c_int,w.HWND,w.LPWSTR,c.c_int)
        bind(self.u,'EnumWindows',w.BOOL,self.cb,w.LPARAM)
        bind(self.u,'GetCursorPos',w.BOOL,c.POINTER(w.POINT))
        bind(self.u,'WindowFromPoint',w.HWND,w.POINT)
        bind(self.u,'IsChild',w.BOOL,w.HWND,w.HWND)
        bind(self.u,'PostMessageW',w.BOOL,w.HWND,w.UINT,w.WPARAM,w.LPARAM)
        bind(self.u,'MapVirtualKeyW',w.UINT,w.UINT,w.UINT)
        bind(self.u,'GetAsyncKeyState',c.c_short,c.c_int)
        bind(self.k,'OpenProcess',w.HANDLE,w.DWORD,w.BOOL,w.DWORD)
        bind(self.k,'QueryFullProcessImageNameW',w.BOOL,w.HANDLE,w.DWORD,w.LPWSTR,c.POINTER(w.DWORD))
        bind(self.k,'CloseHandle',w.BOOL,w.HANDLE)
    def tidpid(self,h):
        p=w.DWORD(); t=self.u.GetWindowThreadProcessId(h,c.byref(p)); return t,p.value
    def exe(self,h):
        _,pid=self.tidpid(h); handle=self.k.OpenProcess(0x1000,False,pid)
        if not handle:return ''
        try:
            b=c.create_unicode_buffer(32768); n=w.DWORD(len(b))
            return os.path.basename(b.value).casefold() if self.k.QueryFullProcessImageNameW(handle,0,b,c.byref(n)) else ''
        finally:self.k.CloseHandle(handle)
    def string(self,h,name):
        b=c.create_unicode_buffer(2048); getattr(self.u,name)(h,b,len(b)); return b.value
    def title(self,h):return self.string(h,'GetWindowTextW')
    def cls(self,h):return self.string(h,'GetClassNameW')
    def ident(self,h):return (int(h),self.tidpid(h),self.cls(h),self.exe(h)) if h and self.u.IsWindow(h) else None
    def belongs(self,root,h):return bool(h and (h==root or self.u.IsChild(root,h)))
    def state(self,h):
        if self.u.IsIconic(h):return 'MIN'
        return 'FRONT' if self.u.GetForegroundWindow()==h else 'BACK'
    def windows(self):
        out=[]
        @self.cb
        def cb(h,_):
            if self.u.IsWindowVisible(h):out.append(int(h))
            return True
        self.u.EnumWindows(cb,0); return out
    def focused(self,root):
        info=self.GUI(); info.cbSize=c.sizeof(info)
        if self.u.GetGUIThreadInfo(0,c.byref(info)) and self.belongs(root,info.hwndFocus):return info.hwndFocus
        return None
    def hit(self,root):
        pt=w.POINT()
        if not self.u.GetCursorPos(c.byref(pt)):return None
        h=self.u.WindowFromPoint(pt)
        return h if self.belongs(root,h) else None
    def related(self,h,root):
        seen=set(); owner=self.u.GetWindow(h,4)
        while owner and owner not in seen:
            if owner==root:return True
            seen.add(owner); owner=self.u.GetWindow(owner,4)
        return False
    def dialogs(self,root):
        out={}
        for h in self.windows():
            if h==root:continue
            cls=self.cls(h); title_match=save_title(self.title(h)); owned=self.related(h,root)
            if title_match or cls=='#32770':
                if owned or self.exe(h) in ALLOWED:
                    out[h]=(title_match,owned)
        return out
    def init_input(self):
        # Windows INPUT union must include MOUSEINPUT for correct alignment/size.
        ptr = c.c_size_t
        class Keyboard(c.Structure):
            _fields_=[('wVk',w.WORD),('wScan',w.WORD),('dwFlags',w.DWORD),('time',w.DWORD),('dwExtraInfo',ptr)]
        class Mouse(c.Structure):
            _fields_=[('dx',w.LONG),('dy',w.LONG),('mouseData',w.DWORD),('dwFlags',w.DWORD),('time',w.DWORD),('dwExtraInfo',ptr)]
        class Hardware(c.Structure):
            _fields_=[('uMsg',w.DWORD),('wParamL',w.WORD),('wParamH',w.WORD)]
        class Union(c.Union):
            _fields_=[('ki',Keyboard),('mi',Mouse),('hi',Hardware)]
        class Input(c.Structure):
            _fields_=[('type',w.DWORD),('data',Union)]
        self.Input=Input; self.Keyboard=Keyboard
        self.u.SendInput.argtypes=[w.UINT,c.POINTER(Input),c.c_int];self.u.SendInput.restype=w.UINT
        expected=40 if c.sizeof(c.c_void_p)==8 else 28
        if c.sizeof(Input)!=expected:raise RuntimeError('INPUT layout mismatch')
    def inject(self,keys):
        array=(self.Input*len(keys))()
        for i,(vk,up) in enumerate(keys):
            array[i].type=1
            array[i].data.ki=self.Keyboard(vk,0,2 if up else 0,0,0)
        c.set_last_error(0)
        n=int(self.u.SendInput(len(keys),array,c.sizeof(self.Input)))
        return n,c.get_last_error() if n!=len(keys) else 0
    def inject_text(self,text):
        # UTF-16 keyboard packets; no clipboard access or network requests.
        raw=text.encode('utf-16-le'); units=[int.from_bytes(raw[i:i+2],'little') for i in range(0,len(raw),2)]
        arr=(self.Input*(2*len(units)))()
        for i,u in enumerate(units):
            for j in (0,1):
                arr[2*i+j].type=1;arr[2*i+j].data.ki=self.Keyboard(0,u,4|(2 if j else 0),0,0)
        return int(self.u.SendInput(len(arr),arr,c.sizeof(self.Input)))==len(arr)
    def held(self):
        return any(self.u.GetAsyncKeyState(k)&0x8000 for k in (0x10,0x11,0x12,0x5b,0x5c,0x53))
    def snapshot(self,root):
        # Titles are inspected only in memory; never exported.
        out={}
        for h in self.windows():
            if h==root or self.tidpid(h)[1]==os.getpid():continue
            match=save_title(self.title(h));owned=self.related(h,root)
            out[h]=(match,owned,self.cls(h)=='#32770',self.exe(h) in ALLOWED)
        return out


import uuid
from pathlib import Path
from urllib.parse import urlsplit

# dlg IDs from dlgs.h: edt1=0x480, cmb13=0x47c; IDOK=1.
FILE_IDS={0x480,0x47c}

def select_controls(rows):
    # rows: (handle, class, id, ancestor_ids, visible, enabled)
    edits=[r[0] for r in rows if r[1].casefold()=='edit' and r[4] and r[5] and (r[2] in FILE_IDS or FILE_IDS.intersection(r[3]))]
    buttons=[r[0] for r in rows if r[1].casefold()=='button' and r[2]==1 and r[4] and r[5]]
    return edits,buttons

def native_edit_class(cls):
    return cls.casefold() == 'edit' or cls.casefold().startswith('richedit')

def manual_edit(rows, focused):
    # Only accept the explicitly focused native edit within the verified dialog.
    return next((r[0] for r in rows if r[0] == focused and native_edit_class(r[1]) and r[4] and r[5]), None)

def safe_class(cls):
    # Report control classes, never window titles or field contents.
    k=cls.casefold()
    if native_edit_class(cls):return 'EDIT' if k=='edit' else 'RICHEDIT'
    return {'directuihwnd':'DIRECTUI','duiviewwndclassname':'DUIVIEW','combobox':'COMBOBOX','comboboxex32':'COMBOBOXEX','button':'BUTTON','#32770':'DIALOG','shelldll_defview':'SHELLVIEW','ctrlnotifysink':'NOTIFY','syslistview32':'LISTVIEW'}.get(k,'OTHER')

def pdf_state(path):
    try:
        with open(path,'rb') as f:
            head=f.read(1024);f.seek(0,2);size=f.tell();f.seek(max(0,size-4096));tail=f.read()
        return size,head.startswith(b'%PDF-'),tail.rstrip().endswith(b'%%EOF')
    except OSError:return None

class SaveAPI(API):
    def __init__(self):
        super().__init__()
        def bind(n,r,*a):
            f=getattr(self.u,n);f.restype=r;f.argtypes=a
        bind('EnumChildWindows',w.BOOL,w.HWND,self.cb,w.LPARAM)
        bind('GetDlgCtrlID',c.c_int,w.HWND)
        bind('GetParent',w.HWND,w.HWND)
        bind('IsWindowEnabled',w.BOOL,w.HWND)
        bind('SendMessageTimeoutW',c.c_ssize_t,w.HWND,w.UINT,w.WPARAM,w.LPARAM,w.UINT,w.UINT,c.POINTER(c.c_size_t))
    def rows(self,root):
        out=[]
        @self.cb
        def cb(h,_):
            ids=[];p=self.u.GetParent(h);seen=set()
            while p and p!=root and p not in seen:
                seen.add(p);ids.append(self.u.GetDlgCtrlID(p));p=self.u.GetParent(p)
            out.append((int(h),self.cls(h),self.u.GetDlgCtrlID(h),tuple(ids),bool(self.u.IsWindowVisible(h)),bool(self.u.IsWindowEnabled(h))))
            return True
        self.u.EnumChildWindows(root,cb,0);return out
    def msg(self,h,msg,wp=0,lp=0):
        result=c.c_size_t();c.set_last_error(0)
        ok=self.u.SendMessageTimeoutW(h,msg,wp,lp,0x23,900,c.byref(result))
        return bool(ok),result.value,c.get_last_error() if not ok else 0
    def set_text(self,h,value):
        b=c.create_unicode_buffer(value)
        return self.msg(h,0x000C,0,c.addressof(b))
    def read_text(self,h):
        b=c.create_unicode_buffer(32768)
        ok,n,e=self.msg(h,0x000D,len(b),c.addressof(b))
        return b.value if ok else None
    def known_dialog(self,h):
        if not h or not self.u.IsWindow(h) or not self.u.IsWindowVisible(h) or not save_title(self.title(h)):return False
        if self.exe(h) in ALLOWED:return True
        seen=set();p=self.u.GetWindow(h,4)
        while p and p not in seen:
            if self.exe(p) in ALLOWED:return True
            seen.add(p);p=self.u.GetWindow(p,4)
        return False


# One-shot integration; automatic candidate-based save only after explicit arming.
def signature(row):
    return row[1].casefold(), row[2], tuple(row[3])

def learned_fields(rows, sig):
    return [r[0] for r in rows if native_edit_class(r[1]) and r[4] and r[5] and signature(r)==sig]

def pressed_after(keys,n):
    held=[]
    for k,up in keys[:n]:
        if up:
            if k in held:held.remove(k)
        elif k not in held:held.append(k)
    return [(k,True) for k in reversed(held)]

class TabProbe:
    def __init__(self):
        import ctypes as c
        from ctypes import wintypes as w
        import uuid
        self.c,self.w=c,w; self.uuid=uuid; self.p=c.c_void_p; self.i=c.c_int32
        self.u=c.WinDLL('user32'); self.k=c.WinDLL('kernel32'); self.o=c.WinDLL('ole32'); self.a=c.WinDLL('oleaut32')
        self.cb=c.WINFUNCTYPE(w.BOOL,w.HWND,w.LPARAM)
        def bind(d,n,r,*a):
            f=getattr(d,n); f.restype=r; f.argtypes=list(a); return f
        bind(self.u,'EnumWindows',w.BOOL,self.cb,w.LPARAM)
        bind(self.u,'EnumChildWindows',w.BOOL,w.HWND,self.cb,w.LPARAM)
        bind(self.u,'IsWindow',w.BOOL,w.HWND)
        bind(self.k,'ProcessIdToSessionId',w.BOOL,w.DWORD,c.POINTER(w.DWORD))
        bind(self.u,'IsWindowVisible',w.BOOL,w.HWND); bind(self.u,'IsIconic',w.BOOL,w.HWND)
        bind(self.u,'GetForegroundWindow',w.HWND); bind(self.u,'GetWindow',w.HWND,w.HWND,w.UINT)
        bind(self.u,'GetWindowThreadProcessId',w.DWORD,w.HWND,c.POINTER(w.DWORD))
        bind(self.u,'GetClassNameW',c.c_int,w.HWND,w.LPWSTR,c.c_int)
        bind(self.u,'GetWindowTextW',c.c_int,w.HWND,w.LPWSTR,c.c_int)
        bind(self.u,'GetCursorPos',w.BOOL,c.POINTER(w.POINT))
        bind(self.u,'WindowFromPoint',w.HWND,w.POINT)
        bind(self.u,'GetAncestor',w.HWND,w.HWND,w.UINT)
        bind(self.k,'OpenProcess',w.HANDLE,w.DWORD,w.BOOL,w.DWORD)
        bind(self.k,'QueryFullProcessImageNameW',w.BOOL,w.HANDLE,w.DWORD,w.LPWSTR,c.POINTER(w.DWORD))
        bind(self.k,'CloseHandle',w.BOOL,w.HANDLE)
        bind(self.a,'SysFreeString',None,self.p)
        bind(self.a,'SafeArrayDestroy',self.i,self.p)
        for n in ('SafeArrayGetLBound','SafeArrayGetUBound'): bind(self.a,n,self.i,self.p,w.UINT,c.POINTER(c.c_long))
        bind(self.a,'SafeArrayGetElement',self.i,self.p,c.POINTER(c.c_long),self.p)
        bind(self.o,'CoInitializeEx',self.i,self.p,w.DWORD)
        bind(self.o,'CoCreateInstance',self.i,self.p,self.p,w.DWORD,self.p,c.POINTER(self.p))
        self.o.CoInitializeEx(None,0)
        cls=(c.c_ubyte*16).from_buffer_copy(uuid.UUID('ff48dba4-60ef-4201-aa87-54103eef594e').bytes_le)
        iid=(c.c_ubyte*16).from_buffer_copy(uuid.UUID('30cbe57d-d9d0-452a-ab13-7ac5ac4825ee').bytes_le)
        self.auto=self.p(); self.o.CoCreateInstance(c.byref(cls),None,1,c.byref(iid),c.byref(self.auto))
        if not self.auto: raise RuntimeError('UIA_INIT')
        # VARIANT: union is 16 bytes on x64 (BRECORD) and 8 on x86.
        class Record(c.Structure): _fields_=[('a',c.c_void_p),('b',c.c_void_p)]
        class Data(c.Union): _fields_=[('lVal',c.c_int32),('llVal',c.c_int64),('record',Record)]
        class Variant(c.Structure): _fields_=[('vt',c.c_ushort),('r1',c.c_ushort),('r2',c.c_ushort),('r3',c.c_ushort),('data',Data)]
        self.Variant=Variant
        self.conditions={}
        for typ in (50019,50030,50012):
            v=Variant(); v.vt=3; v.data.lVal=typ
            self.conditions[typ]=self.out(self.auto,23,(self.i,Variant),(30003,v))
            if not self.conditions[typ]: raise RuntimeError('UIA_CONDITION')
    def call(self,obj,index,types,args,restype=None):
        c=self.c; p=self.p
        if not obj: raise RuntimeError('NULL')
        v=c.cast(obj,c.POINTER(c.POINTER(p))).contents
        return c.WINFUNCTYPE(restype or self.i,p,*types)(v[index])(obj,*args)
    def out(self,obj,index,types=(),args=()):
        v=self.p(); hr=self.call(obj,index,types+(self.c.POINTER(self.p),),args+(self.c.byref(v),))
        return v if hr>=0 else self.p()
    def release(self,obj):
        if obj: self.call(obj,2,(),(),self.c.c_uint32)
    def number(self,obj,index):
        v=self.i(); hr=self.call(obj,index,(self.c.POINTER(self.i),),(self.c.byref(v),)); return v.value if hr>=0 else None
    def string(self,obj,index):
        v=self.out(obj,index)
        try: return self.c.wstring_at(v) if v else ''
        finally:
            if v: self.a.SysFreeString(v)
    def runtime(self,obj):
        sa=self.out(obj,4)
        if not sa: return None
        try:
            lo=self.c.c_long(); hi=self.c.c_long()
            if self.a.SafeArrayGetLBound(sa,1,self.c.byref(lo))<0 or self.a.SafeArrayGetUBound(sa,1,self.c.byref(hi))<0: return None
            if not 0<=hi.value-lo.value<64: return None
            result=[]
            for i in range(lo.value,hi.value+1):
                idx=self.c.c_long(i); val=self.i()
                if self.a.SafeArrayGetElement(sa,self.c.byref(idx),self.c.byref(val))<0: return None
                result.append(val.value)
            return tuple(result)
        finally: self.a.SafeArrayDestroy(sa)
    def pattern(self,obj,pid):
        p=self.out(obj,16,(self.i,),(pid,))
        try: return bool(p)
        finally: self.release(p)

    def scan(self,h,key,address=False):
        root=self.out(self.auto,6,(self.w.HWND,),(h,))
        if not root: raise RuntimeError('NO_ROOT')
        def token(obj):
            return hashlib.blake2b(repr(obj).encode('utf-8','replace'),key=key,digest_size=8).hexdigest()
        result={'tabs':[], 'docs':0, 'progress':0, 'visible_docs':0, 'complete':True, 'shape':(), 'pdf_class':0}
        try:
            for typ in (50019,50030,50012):
                arr=self.out(root,6,(self.i,self.p),(4,self.conditions[typ]))
                if not arr:
                    result['complete']=False;continue
                try:
                    count=self.number(arr,3)
                    if count is None or count>100 or count<0:
                        result['complete']=False;continue
                    for i in range(count):
                        e=self.out(arr,4,(self.i,),(i,))
                        if not e:
                            result['complete']=False;continue
                        try:
                            off=self.number(e,38)
                            if typ==50019:
                                rt=self.runtime(e); name=self.string(e,23)
                                pattern=self.out(e,16,(self.i,),(10010,))
                                try: sel=self.number(pattern,6) if pattern else None
                                finally:self.release(pattern)
                                result['tabs'].append((token(rt) if rt is not None else None,token(name),sel,off))
                            elif typ==50030:
                                result['docs']+=1
                                if off==0:result['visible_docs']+=1
                            elif off==0:result['progress']+=1
                        finally:self.release(e)
                finally:self.release(arr)
        finally:self.release(root)
        classes=Counter();pdf=0
        @self.cb
        def visit(ch,_):
            nonlocal pdf
            if not self.u.IsWindowVisible(ch):return True
            buf=self.c.create_unicode_buffer(256);self.u.GetClassNameW(ch,buf,len(buf))
            cl=buf.value.casefold()
            classes[token(cl)]+=1
            if cl.startswith(('acro','avpageview','avwindow','avtoolbar')):pdf+=1
            return True
        self.u.EnumChildWindows(h,visit,0)
        result['shape']=tuple(sorted(classes.items()));result['pdf_class']=pdf
        result['address_focus']=False;result['address_value']=None
        e=self.out(self.auto,8) if address else None
        if e:
            try:
                aid=self.string(e,29).casefold();name=self.string(e,23).casefold()
                # Strict allowlist for a focused browser address bar, not a web form.
                if self.number(e,21)==50004 and self.number(e,26)==1 and self.number(e,20)==self.window_pid(h) and (aid=='addresseditbox' or name in ('address and search bar','アドレスと検索バー','アドレス バー','アドレスバー')):
                    v=self.out(e,16,(self.i,),(10002,))
                    try:
                        if v and self.number(v,5)==0:
                            result['address_focus']=True;result['address_value']=token(self.string(v,4))
                    finally:self.release(v)
            finally:self.release(e)
        return result
    def select_anchor(self,h,key,anchor,saved,expected):
        # Do not inject keyboard events into the PDF viewer. Only select the
        # identified browser TabItem through its documented SelectionItem API.
        if self.u.GetForegroundWindow()!=h or self.u.IsIconic(h):return 'NOT_FRONT'
        root=self.out(self.auto,6,(self.w.HWND,),(h,))
        if not root:return 'NO_ROOT'
        arr=None;chosen=None
        def token(obj):return hashlib.blake2b(repr(obj).encode('utf-8','replace'),key=key,digest_size=8).hexdigest()
        try:
            arr=self.out(root,6,(self.i,self.p),(4,self.conditions[50019]))
            if not arr:return 'NO_TABS'
            count=self.number(arr,3)
            if count is None or not 1<=count<=100:return 'COUNT'
            rows=[];pid=self.window_pid(h)
            for i in range(count):
                e=self.out(arr,4,(self.i,),(i,))
                if not e:return 'TAB_MISSING'
                pat=None
                try:
                    rt=self.runtime(e)
                    if rt is None or self.number(e,20)!=pid:return 'TAB_ID_OR_PID'
                    pair=(token(rt),token(self.string(e,23)))
                    pat=self.out(e,16,(self.i,),(10010,))
                    if not pat:return 'NO_SELECTION_PATTERN'
                    selected=self.number(pat,6)
                    if selected not in (0,1):return 'SELECTION_UNKNOWN'
                    rows.append((pair,selected))
                    if pair==anchor:
                        if chosen:return 'DUPLICATE_ANCHOR'
                        if self.number(e,28)!=1:return 'ANCHOR_DISABLED'
                        chosen=pat;pat=None
                finally:self.release(pat);self.release(e)
            if len(rows)!=len(expected) or {r[0][0] for r in rows}!=set(expected):return 'TAB_SET_CHANGED'
            if tuple(r[0] for r in rows if r[1]==1)!=(saved,):return 'SAVED_SELECTION_CHANGED'
            if not chosen:return 'ANCHOR_MISSING'
            if self.u.GetForegroundWindow()!=h or self.u.IsIconic(h):return 'NOT_FRONT'
            hr=self.call(chosen,3,(),())  # IUIAutomationSelectionItemPattern::Select
            return 'OK' if hr>=0 else 'SELECT_HRESULT_FAILED'
        finally:self.release(chosen);self.release(arr);self.release(root)

    def window_pid(self,h):
        p=self.w.DWORD();self.u.GetWindowThreadProcessId(h,self.c.byref(p));return p.value

def probe_worker(conn,key):
    try:
        probe=TabProbe()
        while True:
            h=conn.recv()
            if h is None:break
            try:
                if isinstance(h,tuple) and len(h)==5 and h[0]=='select_anchor':
                    _,handle,anchor,saved,expected=h
                    conn.send(('selection',probe.select_anchor(handle,key,anchor,saved,expected)))
                else:
                    handle,address=h if isinstance(h,tuple) else (h,False)
                    conn.send(('ok',probe.scan(handle,key,address)))
            except Exception as e:conn.send(('error',type(e).__name__))
    except (EOFError,OSError):pass
    except Exception as e:
        try:conn.send(('error',type(e).__name__))
        except Exception:pass
    finally:conn.close()

def selected_tabs(snap):
    return tuple(sorted((r[0] or '',r[1]) for r in snap['tabs'] if r[2]==1))

def fingerprint(snap):
    return (snap['docs'],snap['visible_docs'],snap['pdf_class'],tuple(snap['shape']))

def eligible(snap,reference,baseline):
    return bool(reference and baseline and snap['complete'] and snap['visible_docs']>0
                and not snap['progress'] and len(selected_tabs(snap))==1
                and selected_tabs(snap)!=baseline and fingerprint(snap)==reference)

def auto_gate(snap, reference, baseline, stable_count, stable_seconds, focus_ok, front):
    # Readiness heuristic, not proof of full download or drawing identity.
    return bool(eligible(snap, reference, baseline) and stable_count >= 4
                and stable_seconds >= 3.0 and focus_ok and front)

def parse_links(text):
    lines=[x.strip() for x in text.splitlines() if x.strip()]
    if not 1<=len(lines)<=5:raise ValueError('1～5件のURLを1行ずつ指定してください。')
    for line in lines:
        if len(line)>2048 or any(ch.isspace() or ord(ch)<32 or ord(ch)==127 for ch in line):raise ValueError('URLに空白・制御文字があるか、長すぎます。')
        try:
            u=urlsplit(line)
            if u.scheme.lower() not in ('http','https') or not u.hostname or u.username is not None or u.password is not None or '\\' in line:raise ValueError
            _=u.port
        except ValueError:raise ValueError('HTTP(S)の通常の図面URLのみ指定できます。') from None
    if len(set(lines))!=len(lines):raise ValueError('重複したURLがあります。')
    return lines

def normalize_filename(value):
    # Explicit basename only. Never interpret a drawing number as a path.
    value=value.strip(' ')
    if not value or value.endswith(('.', ' ')) or any(ch in '<>:"/\\|?*' or ord(ch)<32 or ord(ch)==127 for ch in value):
        raise ValueError('図番・ファイル名に使用できない文字があります。')
    name=value if value.lower().endswith('.pdf') else value+'.pdf'
    stem=name[:-4]
    reserved={'CON','PRN','AUX','NUL','CONIN$','CONOUT$'}|{f'{p}{n}' for p in ('COM','LPT') for n in '123456789¹²³'}
    if not stem or stem in ('.','..') or stem.endswith(('.', ' ')) or stem.split('.')[0].rstrip(' ').upper() in reserved or len(name.encode('utf-16-le'))//2>120:
        raise ValueError('図番・ファイル名が無効か長すぎます。')
    return name

def parse_batch_rows(text,run):
    rows=[line for line in text.splitlines() if line.strip()]
    if not 1<=len(rows)<=5:raise ValueError('1～5件を1行ずつ指定してください。')
    urls=[];names=[]
    for i,row in enumerate(rows,1):
        fields=row.split('\t')
        if len(fields)==1:
            urls.append(fields[0].strip());names.append(f'DrawingBatch_{run}_{i:03d}.pdf')
        elif len(fields)==2:
            names.append(normalize_filename(fields[0]));urls.append(fields[1].strip())
        else:raise ValueError(f'{i}行目：図番とURLはタブ1個で区切ってください。')
        if not urls[-1]:raise ValueError(f'{i}行目：URLがありません。')
    urls=parse_links('\n'.join(urls))
    if len({n.casefold() for n in names})!=len(names):raise ValueError('保存ファイル名が重複しています。')
    return urls,names

def validate_batch_paths(folder,names):
    if not folder.is_dir():raise ValueError('保存先フォルダが見つかりません。')
    for i,name in enumerate(names,1):
        path=folder/name
        if len(str(path.absolute()).encode('utf-16-le'))//2>240:raise ValueError(f'{i}行目：保存パスが長すぎます。')
        if path.exists() or path.is_symlink():raise ValueError(f'{i}行目：同名ファイルが存在します。上書きしません。')

# Portable learning profile: only control signatures, class-count fingerprints
# and their hash key. No window handles, URLs, credentials, titles or documents.
PROFILE_SCHEMA = 'drawing-ui-profile/1'
REQUEST_SCHEMA = 'drawing-save-request/1'

def json_read(path, limit=128*1024):
    with open(path,'rb') as f:
        raw=f.read(limit+1)
    return json_decode(raw,limit)

def json_decode(raw,limit=128*1024):
    if len(raw)>limit:raise ValueError('JSONが大きすぎます。')
    def unique(pairs):
        obj={}
        for k,v in pairs:
            if k in obj:raise ValueError('JSONキーが重複しています。')
            obj[k]=v
        return obj
    return json.loads(raw.decode('utf-8-sig'),object_pairs_hook=unique)

def integer(v,lo,hi):
    return type(v) is int and lo<=v<=hi

def profile_decode(obj):
    def require(ok):
        if not ok:raise ValueError('学習JSONの形式または内容が不正です。')
    require(isinstance(obj,dict) and set(obj)=={'schema','key','field','dialog','pdf'} and obj['schema']==PROFILE_SCHEMA)
    key=obj['key'];field=obj['field'];dlg=obj['dialog'];pdf=obj['pdf']
    require(isinstance(key,str) and bool(re.fullmatch('[0-9a-f]{64}',key)))
    require(isinstance(field,list) and len(field)==3)
    require(isinstance(field[0],str) and len(field[0])<=128 and native_edit_class(field[0]) and field[0]==field[0].casefold())
    require(integer(field[1],-2147483648,2147483647) and isinstance(field[2],list) and len(field[2])<=128 and all(integer(x,-2147483648,2147483647) for x in field[2]))
    require(isinstance(dlg,list) and len(dlg)==2 and all(isinstance(x,str) and 0<len(x)<=256 for x in dlg))
    # Existing runtime validation still checks actual ownership and dialog class/process.
    require(isinstance(pdf,list) and len(pdf)==4 and integer(pdf[0],1,100) and integer(pdf[1],1,pdf[0]) and integer(pdf[2],0,100000) and isinstance(pdf[3],list) and len(pdf[3])<=4096)
    shape=[]
    for row in pdf[3]:
        require(isinstance(row,list) and len(row)==2 and isinstance(row[0],str) and bool(re.fullmatch('[0-9a-f]{16}',row[0])) and integer(row[1],1,100000))
        shape.append(tuple(row))
    require(shape==sorted(shape) and len({r[0] for r in shape})==len(shape))
    return bytes.fromhex(key),(field[0],field[1],tuple(field[2])),tuple(dlg),(pdf[0],pdf[1],pdf[2],tuple(shape))

def profile_encode(key,sig,dlg,ref):
    if not sig or not dlg or not ref:raise ValueError('ファイル名欄とPDF特徴の両方を学習してください。')
    obj={'schema':PROFILE_SCHEMA,'key':key.hex(),'field':[sig[0],sig[1],list(sig[2])],'dialog':list(dlg),'pdf':[ref[0],ref[1],ref[2],[list(r) for r in ref[3]]]}
    profile_decode(obj)
    return obj

# ExLauncher is the authoritative owner of persistent application settings.
# Offline registration is an explicit compatibility aid, never a startup write.
CONFIG_LIMIT=8*1024*1024

def config_section(config):
    if not isinstance(config,dict):raise ValueError('ExLauncher設定のルートはJSONオブジェクトが必要です。')
    section=config.get('pdf_downloader',{})
    if not isinstance(section,dict):raise ValueError('pdf_downloaderの形式が不正です。')
    if 'enabled' in section and type(section['enabled']) is not bool:raise ValueError('enabledの形式が不正です。')
    return section

def config_profile(config):
    section=config_section(config)
    if section.get('enabled',True) is False:raise ValueError('PDFダウンロード機能は設定で無効です。')
    obj=section.get('learning')
    profile_decode(obj)
    return obj

def merge_config_profile(config,profile):
    # Do not overwrite unrelated keys, including future PDF settings.
    key,sig,dlg,ref=profile_decode(profile)
    section=dict(config_section(config))
    section.setdefault('enabled',True)
    section.setdefault('default_save_dir','')
    section['learning']=profile_encode(key,sig,dlg,ref)
    return {**config,'pdf_downloader':section}

def config_raw(path):
    with Path(path).open('rb') as f:raw=f.read(CONFIG_LIMIT+1)
    return raw,json_decode(raw,CONFIG_LIMIT)

def register_config_profile(path,profile):
    # Only for an existing local config with ExLauncher stopped. The app's
    # own settings-save path should be preferred when integrating its GUI.
    dest=Path(path).resolve(strict=True)
    if not dest.is_file():raise ValueError('既存の設定JSONを指定してください。')
    raw,config=config_raw(dest)
    merged=merge_config_profile(config,profile)
    data=(json.dumps(merged,ensure_ascii=False,indent=2,allow_nan=False)+'\n').encode('utf-8')
    if len(data)>CONFIG_LIMIT:raise ValueError('統合後の設定JSONが大きすぎます。')
    # Backup and staged replacement; check for concurrent changes before commit.
    tag=uuid.uuid4().hex
    backup=dest.with_name(dest.name+'.pre-learning-'+tag+'.bak')
    temp=dest.with_name(dest.name+'.'+tag+'.tmp')
    try:
        with temp.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        if config_raw(dest)[0]!=raw:raise ValueError('設定が更新されました。ExLauncherを終了して再試行してください。')
        with backup.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        if config_raw(dest)[0]!=raw:raise ValueError('設定が更新されたため登録を中止しました。')
        os.replace(temp,dest)
    finally:
        if temp.exists():temp.unlink()
    return backup

def request_decode(obj):
    if not isinstance(obj,dict) or set(obj)!={'schema','folder','items'} or obj['schema']!=REQUEST_SCHEMA:raise ValueError('保存依頼JSONの形式が不正です。')
    folder=obj['folder'];items=obj['items']
    if not isinstance(folder,str) or not folder or len(folder)>32767 or any(ord(x)<32 for x in folder) or not Path(folder).is_absolute():raise ValueError('保存先には絶対パスを指定してください。')
    if not isinstance(items,list) or not 1<=len(items)<=5:raise ValueError('保存依頼は1～5件です。')
    lines=[]
    for item in items:
        if not isinstance(item,dict) or set(item)!={'name','url'} or not all(isinstance(x,str) and x and not any(ord(ch)<32 for ch in x) for x in item.values()):raise ValueError('図番・URLの形式が不正です。')
        lines.append(item['name']+'\t'+item['url'])
    text='\n'.join(lines)
    urls,names=parse_batch_rows(text,'request')
    validate_batch_paths(Path(folder),names)
    return Path(folder),text

class App:
    def __init__(self,root,a):
        self.root=root; self.a=a; a.init_input(); self.folder=None; self.sig=None
        self.dialog_sig=None; self.busy=False; self.serial=0; self.watch=False
        self.target=None; self.observed={}; self.logs=[]; self.t0=time.monotonic()
        self.probe=None; self.conn=None; self.pending=None; self.probe_key=secrets.token_bytes(32); self.ref=None; self.tab_baseline=None; self.tab_previous=None; self.tab_stable=0; self.reported=False; self.last_probe=0; self.ref_due=None
        self.auto=False;self.auto_deadline=0;self.auto_key=None;self.auto_since=0;self.auto_count=0;self.scan_context=None;self.send_context=None
        self.batch=None;self.batch_phase=None;self.batch_prev=None;self.batch_tab=None;self.batch_token=None;self.batch_existing=set();self.batch_saved=None;self.batch_anchor=None;self.batch_return_deadline=0
        self.foreground_lost_at=None
        root.title('Drawing UI Inspector v0.19');root.geometry('880x880');root.protocol('WM_DELETE_WINDOW',self.close)
        f=ttk.Frame(root,padding=12);f.pack(fill='both',expand=True)
        ttk.Label(f,text='図面連続保存試験（最大5件）',font=('',16,'bold')).pack(anchor='w')
        ttk.Label(f,text='許可されたPDFのみ。専用Edgeウィンドウで前面維持。従来の1件試験も利用可能。',wraplength=750).pack(anchor='w',pady=5)
        ttk.Button(f,text='① 試験保存先フォルダ',command=self.choose).pack(anchor='w')
        self.folder_label=tk.StringVar(value='未選択');ttk.Label(f,textvariable=self.folder_label,wraplength=750).pack(anchor='w')
        ttk.Button(f,text='② 8秒後にファイル名欄を学習',command=self.learn).pack(anchor='w',pady=5)
        self.learn_label=tk.StringVar(value='未学習');ttk.Label(f,textvariable=self.learn_label).pack(anchor='w')
        ttk.Label(f,text='学習中に Ctrl+Shift+S → ファイル名欄をクリック。学習後は保存画面を手動でキャンセル。',wraplength=750).pack(anchor='w')
        ttk.Button(f,text='追加：5秒後に表示済みPDFの特徴を学習',command=self.learn_pdf).pack(anchor='w',pady=5)
        self.pdf_label=tk.StringVar(value='PDF特徴：未学習');ttk.Label(f,textvariable=self.pdf_label).pack(anchor='w')
        profile_row=ttk.Frame(f);profile_row.pack(fill='x',pady=4)
        ttk.Button(profile_row,text='学習JSONを書き出す',command=self.export_profile).pack(side='left')
        ttk.Button(profile_row,text='学習JSONを読み込む',command=self.import_profile).pack(side='left',padx=6)
        ttk.Button(profile_row,text='保存依頼JSONを開く',command=self.open_request).pack(side='left')
        config_row=ttk.Frame(f);config_row.pack(fill='x',pady=4)
        ttk.Button(config_row,text='ExLauncher設定に学習登録',command=self.register_config).pack(side='left')
        ttk.Button(config_row,text='ExLauncher設定から読込',command=self.import_config).pack(side='left',padx=6)
        ttk.Button(f,text='③ 5秒後にリンク元Edgeを登録・監視開始',command=self.start_watch).pack(anchor='w',pady=5)
        ttk.Label(f,text='元のリンクページを前面にして登録。登録後、BASELINE_READY が出てから図面リンクをクリック。候補判定は保存許可ではありません。',wraplength=750).pack(anchor='w')
        ttk.Button(f,text='④ PDF表示確認済み → 5秒後に自動保存',command=self.arm).pack(anchor='w',pady=5)
        ttk.Label(f,text='PDFが正しいことを確認して押し、5秒以内にPDFを前面に戻して中央をクリック。',wraplength=750).pack(anchor='w')
        ttk.Button(f,text='⑤ 1件自動保存を開始（5秒後に元ページ登録）',command=self.arm_auto).pack(anchor='w',pady=5)
        ttk.Label(f,text='BASELINE_READY 後、目的のリンクを1回だけ開く。保存終了まで他のタブ・アプリを操作しない。',wraplength=750).pack(anchor='w')
        ttk.Button(f,text='⑥ URLから連続保存試験（1～5件）',command=self.batch_setup).pack(anchor='w',pady=5)
        row=ttk.Frame(f);row.pack(fill='x');ttk.Button(row,text='中止・監視停止',command=self.cancel).pack(side='left');ttk.Button(row,text='ログコピー',command=self.copy).pack(side='left',padx=6)
        ttk.Button(row,text='ログTXT保存',command=self.save_log).pack(side='left')
        self.status=tk.StringVar(value='試験保存先を選択してください');ttk.Label(f,textvariable=self.status,wraplength=750).pack(anchor='w',pady=5)
        self.box=tk.Text(f,state='disabled',wrap='word');self.box.pack(fill='both',expand=True)
        self.log('START v0.19');self.root.after(150,self.probe_tick)
    def profile_idle(self):
        return not (self.busy or self.auto or self.batch is not None or self.ref_due is not None)
    def export_profile(self):
        if not self.profile_idle():return
        try:obj=profile_encode(self.probe_key,self.sig,self.dialog_sig,self.ref)
        except ValueError as e:messagebox.showerror('学習JSON',str(e));return
        p=filedialog.asksaveasfilename(defaultextension='.json',initialfile='DrawingProfile.json',filetypes=[('JSON','*.json')])
        if not p:return
        try:
            dest=Path(p);temp=dest.with_name(dest.name+'.'+uuid.uuid4().hex+'.tmp')
            try:
                with temp.open('x',encoding='utf-8') as f:json.dump(obj,f,ensure_ascii=False,indent=2)
                os.replace(temp,dest)
            finally:
                if temp.exists():temp.unlink()
        except OSError:messagebox.showerror('学習JSON','書き出しに失敗しました。');return
        self.log('PROFILE_EXPORTED')
    def load_profile(self,path):
        if not self.profile_idle():raise ValueError('処理中は学習JSONを変更できません。')
        self.apply_profile(json_read(path))
    def apply_profile(self,obj):
        if not self.profile_idle():raise ValueError('処理中は学習JSONを変更できません。')
        key,sig,dlg,ref=profile_decode(obj)
        # Old worker has a different hash key; stop before replacing it.
        self.watch=False;self.serial+=1;self.stop_probe();self.target=None;self.send_context=None
        self.tab_baseline=None;self.tab_previous=None;self.tab_stable=0;self.reported=False;self.reset_auto_stability()
        self.probe_key=key;self.sig=sig;self.dialog_sig=dlg;self.ref=ref
        self.learn_label.set('学習済み（JSON読込）');self.pdf_label.set('PDF特徴：学習済み（JSON読込）')
        self.status.set('学習JSONを読み込みました。専用Edgeを使用してください。');self.log('PROFILE_LOADED')
    def import_profile(self):
        if not self.profile_idle():return
        p=filedialog.askopenfilename(filetypes=[('JSON','*.json')])
        if not p:return
        try:self.load_profile(p)
        except (OSError,ValueError,UnicodeError):messagebox.showerror('学習JSON','読み込みに失敗しました。形式・ファイルを確認してください。')
    def load_config(self,path):
        if not self.profile_idle():raise ValueError('処理中は設定を変更できません。')
        _,config=config_raw(path)
        self.apply_profile(config_profile(config))
        folder=config_section(config).get('default_save_dir','')
        self.folder=None;self.folder_label.set('未選択')
        if isinstance(folder,str) and folder and not any(ord(ch)<32 for ch in folder):
            p=Path(folder)
            if p.is_absolute() and p.is_dir():
                self.folder=p;self.folder_label.set(str(p))
        self.log('EXLAUNCHER_CONFIG_LOADED')
    def import_config(self):
        if not self.profile_idle():return
        p=filedialog.askopenfilename(title='ExLauncherの設定JSON',filetypes=[('JSON','*.json')])
        if not p:return
        try:self.load_config(p)
        except (OSError,ValueError,UnicodeError) as e:messagebox.showerror('ExLauncher設定','読込失敗：学習登録・有効設定・ファイルを確認してください。')
    def register_config(self):
        if not self.profile_idle():return
        try:obj=profile_encode(self.probe_key,self.sig,self.dialog_sig,self.ref)
        except ValueError as e:messagebox.showerror('学習登録',str(e));return
        p=filedialog.askopenfilename(title='既存のExLauncher設定JSON（ExLauncher終了後）',filetypes=[('JSON','*.json')])
        if not p:return
        if not messagebox.askyesno('学習登録','ExLauncherを完全に終了しましたか？\n選んだ既存の設定JSONの学習項目を更新します。元の設定はバックアップします。\n他の設定項目は保持します。\n'+p):return
        try:backup=register_config_profile(p,obj)
        except (OSError,ValueError,UnicodeError):messagebox.showerror('学習登録','登録に失敗しました。設定JSONの形式・使用状況・書き込み権限を確認してください。');return
        self.log('EXLAUNCHER_CONFIG_REGISTERED')
        messagebox.showinfo('学習登録','登録完了。元の設定のバックアップ：\n'+str(backup))
    def load_request(self,path):
        if not self.profile_idle():raise ValueError('処理中は保存依頼を変更できません。')
        if not self.sig or not self.ref:raise ValueError('先に学習JSONを読み込んでください。')
        folder,text=request_decode(json_read(path))
        self.folder=folder;self.folder_label.set(str(folder));self.log('REQUEST_LOADED');self.batch_setup(text)
    def open_request(self):
        if not self.profile_idle():return
        p=filedialog.askopenfilename(filetypes=[('JSON','*.json')])
        if not p:return
        try:self.load_request(p)
        except (OSError,ValueError,UnicodeError):messagebox.showerror('保存依頼','読み込みに失敗しました。学習JSON・保存先・図番・URL・同名ファイルを確認してください。')
    def close(self):
        self.watch=False;self.stop_probe();self.root.destroy()
    def stop_probe(self):
        if self.conn:
            try:self.conn.close()
            except OSError:pass
        if self.probe:
            try:
                if self.probe.is_alive():self.probe.terminate()
                self.probe.join(.2)
                if self.probe.is_alive():self.probe.kill();self.probe.join(.2)
                if not self.probe.is_alive():self.probe.close()
            except (OSError,ValueError):pass
        self.probe=None;self.conn=None;self.pending=None
    def launch_probe(self,h,kind):
        try:
            if self.probe is None:
                ctx=mp.get_context('spawn');parent,child=ctx.Pipe()
                proc=ctx.Process(target=probe_worker,args=(child,self.probe_key),daemon=True)
                try:proc.start()
                except Exception:parent.close();child.close();raise
                child.close();self.conn=parent;self.probe=proc
            self.scan_context=self.context(h) if self.auto and kind=='watch' else None
            self.conn.send((int(h),bool(self.batch is not None and self.batch_phase in ('address','typed'))));self.pending=(kind,time.monotonic(),self.a.ident(h))
        except Exception as e:
            self.log('PROBE_ERROR '+type(e).__name__);self.stop_probe();self.reset_auto_stability()
            if kind=='ref':self.finish('PDF_LEARN_FAILED')
    def learn_pdf(self):
        if self.busy or self.auto:return
        self.watch=False;self.stop_probe();self.target=None;self.ref=None;self.pdf_label.set('PDF特徴：未学習')
        self.busy=True;self.status.set('5秒以内に表示済みPDFを前面にしてください');self.later(5000,self.capture_pdf)
    def capture_pdf(self):
        h=self.a.u.GetForegroundWindow()
        if not self.edge(h):self.finish('PDF_LEARN_FAILED NOT_EDGE');return
        self.launch_probe(h,'ref')
    def probe_tick(self):
        try:self.probe_step()
        except Exception as e:
            kind=self.pending[0] if self.pending else None
            self.stop_probe();self.reset_auto_stability();self.log('PROBE_ERROR '+type(e).__name__)
            if kind=='ref':self.finish('PDF_LEARN_FAILED')
        finally:self.root.after(150,self.probe_tick)
    def foreground_gate(self,now):
        # No input while the registered Edge is not foreground. Invalidate any
        # in-flight observation, even if its context looks identical on return.
        h=self.target[0];a=self.a;state=a.state(h)
        phase=str(self.batch_phase) if self.batch is not None else 'single'
        if state!='FRONT':
            if self.foreground_lost_at is None:
                self.foreground_lost_at=now
                self.scan_context=None;self.send_context=None
                self.reset_auto_stability();self.tab_stable=0;self.reported=False
                fg=a.u.GetForegroundWindow()
                exe=a.exe(fg) if fg else ''
                category=exe if exe in ALLOWED else ('none' if not fg else 'other')
                self.log(f'AUTO_WAIT_FOREGROUND phase={phase} state={state} front={category} grace={int(FOREGROUND_GRACE)}s')
                self.status.set('Edgeの前面復帰を待機中（最大15秒）。別アプリへキーは送信しません。必要なら専用Edgeに戻してください。')
            if now-self.foreground_lost_at>=FOREGROUND_GRACE:
                self.abort_auto('FOREGROUND_TIMEOUT phase='+phase)
            return False
        if self.foreground_lost_at is not None:
            elapsed=now-self.foreground_lost_at
            if elapsed>=FOREGROUND_GRACE:
                self.abort_auto('FOREGROUND_TIMEOUT phase='+phase);return False
            self.foreground_lost_at=None
            # The old scan might have completed during the pause. Its context
            # stays invalid; probe_step will discard it before any actions.
            self.scan_context=None;self.send_context=None
            self.reset_auto_stability();self.tab_stable=0;self.reported=False
            self.auto_deadline+=elapsed
            self.log(f'AUTO_FOREGROUND_RETURNED phase={phase} seconds={elapsed:.1f} rescan=1')
            self.status.set('Edge復帰。状態を再確認中。操作しないでください。')
            return False
        return True
    def probe_step(self):
        now=time.monotonic()
        if self.auto and self.watch:
            if not self.target or self.a.ident(self.target[0])!=self.target:
                self.abort_auto('TARGET_CHANGED');return
            if not self.foreground_gate(now):return
            if now>=self.auto_deadline:
                self.abort_auto('TIMEOUT'+(' phase='+str(self.batch_phase) if self.batch is not None else ''));return
        if self.pending:
            kind,started,ident=self.pending
            if self.conn.poll():
                typ,data=self.conn.recv();self.pending=None;self.last_probe=now
                if self.a.ident(ident[0])!=ident or self.a.u.IsIconic(ident[0]):
                    self.log('PROBE_DISCARDED TARGET_OR_STATE_CHANGED');self.tab_stable=0;self.reset_auto_stability()
                    if kind=='ref':self.finish('PDF_LEARN_FAILED TARGET_CHANGED')
                    return
                if kind=='select_anchor':
                    if typ!='selection' or data!='OK':
                        self.abort_auto('BATCH_ANCHOR_SELECT_FAILED '+(str(data) if typ=='selection' else 'PROBE_ERROR'));return
                    self.log('BATCH_ANCHOR_SELECT_ACCEPTED');return
                if typ!='ok':
                    self.log('PROBE_ERROR '+str(data));self.stop_probe();self.tab_stable=0;self.reset_auto_stability()
                    if kind=='ref':self.finish('PDF_LEARN_FAILED')
                    return
                if self.auto and kind=='watch' and self.context(ident[0])!=self.scan_context:
                    self.reset_auto_stability();self.log('AUTO_SCAN_DISCARDED CONTEXT_CHANGED'+(' phase='+str(self.batch_phase) if self.batch is not None else ''));return
                self.accept_scan(kind,data);return
            if now-started>6:
                if kind=='select_anchor':
                    self.abort_auto('BATCH_ANCHOR_SELECT_TIMEOUT');return
                self.log('PROBE_TIMEOUT restart_on_next_scan');self.stop_probe();self.tab_stable=0;self.reset_auto_stability();self.last_probe=now
                if kind=='ref':self.finish('PDF_LEARN_FAILED TIMEOUT')
            return
        if not self.watch or self.busy or not self.target or now-self.last_probe<.5:return
        h=self.target[0]
        if self.a.ident(h)!=self.target:return
        if self.a.u.IsIconic(h):
            self.tab_stable=0
            if not self.observed.get('min_note'):self.log('TAB_SCAN_PAUSED MIN');self.observed['min_note']=True
            return
        self.observed['min_note']=False;self.launch_probe(h,'watch')
    def accept_scan(self,kind,snap):
        selected=selected_tabs(snap)
        if kind=='ref':
            self.log(f"PDF_REFERENCE docs={snap['docs']} visible_docs={snap['visible_docs']} adobe_class={snap['pdf_class']} tabs={len(snap['tabs'])} complete={int(snap['complete'])}")
            if not snap['complete'] or not snap['visible_docs'] or len(selected)!=1 or snap['progress']:
                self.finish('PDF_LEARN_FAILED INCOMPLETE_OR_NOT_STABLE');return
            self.ref=fingerprint(snap);self.pdf_label.set('PDF特徴：学習済み（起動中のみ）');self.finish('PDF_REFERENCE_OK');return
        if not snap['complete']:
            self.tab_stable=0;self.reported=False;self.reset_auto_stability();self.log('TAB_SCAN_INCOMPLETE'+(' phase='+str(self.batch_phase) if self.batch is not None else ''));return
        if self.tab_baseline is None:
            if len(selected)!=1:
                self.log('BASELINE_WAIT selected='+str(len(selected)));return
            self.tab_baseline=selected;self.log('BASELINE_READY')
            if self.auto and self.batch is None:
                self.status.set('BASELINE_READY：目的の図面リンクを1回だけ開いてください。')
                try:
                    import winsound
                    winsound.MessageBeep()
                except (ImportError,RuntimeError):pass
        # UIA runtime IDs may be reused; report name changes separately.
        current=tuple(sorted((r[0] or '',r[1],str(r[2])) for r in snap['tabs']))
        match=bool(self.ref and fingerprint(snap)==self.ref)
        state=(current,snap['docs'],snap['visible_docs'],snap['progress'],snap['pdf_class'],match)
        if state!=self.tab_previous:
            prev=self.tab_previous[0] if self.tab_previous else ()
            added=set(current)-set(prev);removed=set(prev)-set(current)
            # Do not log raw names, paths, or IDs (including runtime IDs).
            self.log(f"TAB_SCAN tabs={len(current)} selected={len(selected)} changed_add={len(added)} changed_remove={len(removed)} docs={snap['docs']} visible_docs={snap['visible_docs']} progress={snap['progress']} adobe_class={snap['pdf_class']} match={int(match)}")
            self.tab_stable=0;self.reported=False;self.tab_previous=state
        if self.batch is not None and self.batch_phase!='loading':
            self.batch_scan(snap,selected);return
        if eligible(snap,self.ref,self.tab_baseline):
            self.tab_stable+=1
            if self.tab_stable>=3 and not self.reported:
                self.reported=True;self.log('PDF_CANDIDATE stable=3 (読込完了の保証なし)');self.status.set('PDF候補を検出。安定待ち中。' if self.auto else 'PDF候補を検出。目的の図面・表示完了を確認して④を実行してください。')
        else:self.tab_stable=0;self.reported=False
        if self.auto:self.auto_scan(snap,selected,state)
    def batch_setup(self,prefill=None):
        if self.busy or self.auto or self.batch is not None:return
        if not self.folder or not self.sig or not self.ref:
            self.finish('ABORT NEED_FOLDER_FIELD_PDF_REFERENCE');return
        win=tk.Toplevel(self.root);win.title('連続保存試験');win.geometry('760x420');win.transient(self.root);win.grab_set()
        f=ttk.Frame(win,padding=12);f.pack(fill='both',expand=True)
        ttk.Label(f,text='1行につき「URLのみ」または「図番（ファイル名）＋Tab＋URL」（1～5件）。Excelの2列をそのまま貼り付けできます。',wraplength=710).pack(anchor='w')
        ttk.Label(f,text='例：ABC-001  [Tab]  http://server/drawing/001   ※ [Tab] は実際のタブ文字',wraplength=710).pack(anchor='w',pady=4)
        box=tk.Text(f,height=7,wrap='none');box.pack(fill='both',expand=True,pady=8)
        if prefill is not None:box.insert('1.0',prefill)
        ttk.Label(f,text='専用Edgeウィンドウを用意し、5秒以内に前面にしてください。保存済みタブは残し、元タブに直接切り替えて次に進みます。処理中は操作しないでください。',wraplength=630).pack(anchor='w')
        def start():
            run=uuid.uuid4().hex[:12]
            try:
                urls,names=parse_batch_rows(box.get('1.0','end'),run)
                validate_batch_paths(self.folder,names)
            except (ValueError,OSError) as e:messagebox.showerror('登録内容',str(e) if isinstance(e,ValueError) else '保存先を確認できません。',parent=win);return
            if not messagebox.askokcancel('連続保存試験',f'{len(urls)}件を登録した順番で保存します。既存ファイルは上書きしません。\n図番とURLの対応・全ページの読み込み・スタンプは保存後に確認してください。\n一括保存が許可されている場合のみ実行してください。失敗時は停止します。\n実行しますか？',parent=win):return
            win.destroy();self.batch={'urls':urls,'names':names,'index':0,'run':run};self.batch_phase='baseline';self.batch_saved=None;self.batch_anchor=None;self.begin_watch(True)
        ttk.Button(f,text='開始（5秒後に専用Edgeを登録）',command=start).pack(anchor='e',pady=8)
    def batch_keys(self,keys):
        a=self.a;h=self.target[0]
        if a.ident(h)!=self.target or a.state(h)!='FRONT' or not a.focused(h) or a.held() or any(a.known_dialog(k) for k in a.windows()):
            self.abort_auto('BATCH_PRE_KEY_CHECK phase='+str(self.batch_phase)+' state='+a.state(h));return False
        n,err=a.inject(keys)
        if n!=len(keys):
            releases=pressed_after(keys,n)
            if releases:a.inject(releases)
            self.abort_auto('BATCH_KEY_INCOMPLETE');return False
        return True
    def batch_scan(self,snap,selected):
        if not self.batch or len(selected)!=1:return
        a=self.a;h=self.target[0];phase=self.batch_phase
        if phase in ('cleanup','anchor_wait'):
            self.batch_cleanup_scan(snap,selected);return
        if phase=='baseline':
            # First item starts from a single tab; later items retain previously saved tabs.
            if (self.batch['index']==0 and len(snap['tabs'])!=1) or fingerprint(snap)==self.ref:
                self.abort_auto('BATCH_NEED_ONE_NON_PDF_TAB');return
            if self.batch['index']>0 and (selected[0]!=self.batch_anchor or {r[0] for r in snap['tabs']}!=self.batch_expected):
                self.abort_auto('BATCH_ANCHOR_CHANGED_BEFORE_NEXT');return
            self.batch_prev=selected;self.batch_existing={r[0] for r in snap['tabs'] if r[0]}
            if not selected[0][0] or any(not r[0] for r in snap['tabs']):self.abort_auto('BATCH_TAB_ID_MISSING');return
            if self.batch['index']==0:self.batch_anchor=selected[0]
            self.batch_phase='newtab';self.log(f"BATCH_ITEM {self.batch['index']+1}/{len(self.batch['urls'])} OPEN_TAB")
            if self.batch_keys([(0x11,False),(0x54,False),(0x54,True),(0x11,True)]):self.log('BATCH_NEW_TAB_KEY_SENT')
            return
        if phase=='newtab':
            if not selected[0][0] or selected[0][0] in self.batch_existing or fingerprint(snap)==self.ref or snap['progress']:return
            if len(snap['tabs'])!=len(self.batch_existing)+1 or {r[0] for r in snap['tabs']}!=self.batch_existing|{selected[0][0]}:return
            self.batch_tab=selected;self.batch_phase='address';self.log('BATCH_NEW_TAB_CONFIRMED');self.status.set('アドレスバーの認識を待機中')
            self.batch_keys([(0x11,False),(0x4c,False),(0x4c,True),(0x11,True)]);return
        if phase in ('address','typed'):
            if selected!=self.batch_tab:self.abort_auto('BATCH_TAB_CHANGED_BEFORE_NAV');return
            if not snap.get('address_focus'):return
            if phase=='address':
                if not self.batch_keys([(0x11,False),(0x41,False),(0x41,True),(0x11,True)]):return
                url=self.batch['urls'][self.batch['index']]
                if a.ident(h)!=self.target or a.state(h)!='FRONT' or not a.focused(h) or a.held():self.abort_auto('BATCH_TEXT_TARGET_CHANGED');return
                if not a.inject_text(url):self.abort_auto('BATCH_TEXT_INCOMPLETE');return
                self.batch_token=hashlib.blake2b(repr(url).encode('utf-8','replace'),key=self.probe_key,digest_size=8).hexdigest()
                self.batch_phase='typed';self.log('BATCH_ADDRESS_TYPED');return
            if snap.get('address_value')!=self.batch_token:return
            self.log('BATCH_ADDRESS_VERIFIED')
            # Baseline is the new tab before navigating, not an older PDF.
            self.tab_baseline=selected;self.batch_phase='loading';self.auto_deadline=time.monotonic()+120;self.reset_auto_stability()
            self.batch_keys([(0x0d,False),(0x0d,True)]);return
    def next_batch(self):
        if not self.batch:return
        a=self.a;h=self.target[0]
        if a.ident(h)!=self.target:self.finish('BATCH_ABORT ROOT_CHANGED_AFTER_SAVE');return
        if not self.batch_return_deadline:
            self.batch_return_deadline=time.monotonic()+15
            self.log('BATCH_WAIT_EDGE_RETURN')
        if a.state(h)!='FRONT' or not a.focused(h) or a.held() or any(a.known_dialog(k) for k in a.windows()):
            if time.monotonic()>=self.batch_return_deadline:
                self.finish('BATCH_ABORT EDGE_RETURN_TIMEOUT');return
            self.later(300,self.next_batch);return
        self.log('BATCH_EDGE_RETURNED')
        self.batch_phase='cleanup';self.batch_prev=None;self.batch_tab=None;self.batch_token=None
        self.auto=True;self.watch=True;self.busy=False;self.foreground_lost_at=None;self.tab_baseline=None;self.tab_previous=None;self.tab_stable=0;self.reported=False;self.reset_auto_stability();self.auto_deadline=time.monotonic()+30;self.last_probe=0
        self.monitor()
    def request_anchor(self,expected):
        a=self.a;h=self.target[0]
        if a.ident(h)!=self.target or a.state(h)!='FRONT' or a.held() or any(a.known_dialog(k) for k in a.windows()) or self.pending or not self.conn:
            self.abort_auto('BATCH_ANCHOR_PRECHECK');return
        try:
            self.conn.send(('select_anchor',int(h),self.batch_anchor,self.batch_saved[0],tuple(sorted(expected))))
            self.pending=('select_anchor',time.monotonic(),self.target)
        except (OSError,EOFError):self.abort_auto('BATCH_ANCHOR_REQUEST_FAILED')
    def batch_cleanup_scan(self,snap,selected):
        ids=[r[0] for r in snap['tabs']];saved=self.batch_saved;anchor=self.batch_anchor
        if not saved or not anchor or saved[0][0] in self.batch_existing or anchor[0] not in self.batch_existing or any(not i for i in ids) or len(set(ids))!=len(ids):
            self.abort_auto('BATCH_CLEANUP_ID_UNVERIFIED');return
        expected=self.batch_existing|{saved[0][0]}
        if set(ids)!=expected or anchor not in [(r[0],r[1]) for r in snap['tabs']] or saved[0] not in [(r[0],r[1]) for r in snap['tabs']]:
            self.abort_auto('BATCH_CLEANUP_TAB_SET_CHANGED');return
        if self.batch_phase=='anchor_wait':
            if selected==(anchor,):
                if fingerprint(snap)==self.ref or snap['progress']:return
                self.log('BATCH_ANCHOR_CONFIRMED SAVED_TAB_RETAINED')
                self.batch_expected=expected;self.batch_phase='baseline';self.tab_baseline=None;self.batch_saved=None;self.auto_deadline=time.monotonic()+120;self.reset_auto_stability()
            elif selected!=saved:self.abort_auto('BATCH_ANCHOR_UNEXPECTED_SELECTION')
            return
        if selected!=saved:
            self.abort_auto('BATCH_CLEANUP_SELECTED_CHANGED');return
        self.batch_phase='anchor_wait';self.log('BATCH_SELECT_ANCHOR_UIA')
        self.request_anchor(expected)
    def context(self,h):
        a=self.a;focus=a.focused(h)
        return (a.title(h),a.ident(focus),a.state(h))
    def reset_auto_stability(self):
        self.auto_key=None;self.auto_since=0;self.auto_count=0
    def abort_auto(self,reason):
        self.auto=False;self.watch=False;self.foreground_lost_at=None;self.serial+=1;self.stop_probe();self.reset_auto_stability();self.send_context=None
        self.finish('AUTO_ABORT '+reason)
    def arm_auto(self):
        if self.busy or self.auto:return
        if not self.folder or not self.sig or not self.ref:
            self.finish('ABORT NEED_FOLDER_FIELD_PDF_REFERENCE');return
        if not messagebox.askokcancel('1件の自動保存試験','元ページを登録してから、保存を許可された目的のリンクを1回だけ開きます。\nPDF候補検出後に前面のEdgeへ保存キーを1回送信します。\n図面の一致・全ページの読込は保証されません。保存後に図面とスタンプを確認してください。\n処理中は他のタブやアプリを操作しないでください。'):return
        self.begin_watch(True)
    def auto_scan(self,snap,selected,state):
        h=self.target[0];a=self.a;now=time.monotonic();ctx=self.context(h)
        if self.batch is not None and (len(selected)!=1 or not selected[0][0] or selected[0][0] in self.batch_existing):
            self.reset_auto_stability();return
        if not eligible(snap,self.ref,self.tab_baseline) or ctx[1] is None or ctx[2]!='FRONT':
            self.reset_auto_stability();return
        key=(state,ctx)
        if self.auto_key!=key:
            self.auto_key=key;self.auto_since=now;self.auto_count=1
            self.log('AUTO_STABILITY_START');return
        self.auto_count+=1
        if not auto_gate(snap,self.ref,self.tab_baseline,self.auto_count,now-self.auto_since,ctx[1] is not None,ctx[2]=='FRONT'):return
        if a.held() or any(a.known_dialog(k) for k in a.windows()):
            self.abort_auto('KEY_HELD_OR_DIALOG');return
        self.log(f'AUTO_READY stable={self.auto_count} seconds={now-self.auto_since:.1f}')
        if self.batch is not None:self.batch_saved=selected
        self.send_context=ctx;self.auto=False;self.watch=False;self.serial+=1;self.stop_probe();self.busy=True
        self.send()
    def log(self,s):
        line=f'[{time.monotonic()-self.t0:.1f}s] {s}\n';self.logs.append(line);self.box.config(state='normal');self.box.insert('end',line);self.box.see('end');self.box.config(state='disabled')
    def later(self,ms,fn):
        token=self.serial; self.root.after(ms,lambda:fn() if token==self.serial else None)
    def finish(self,s):
        self.busy=False;self.status.set(s);self.log(s)
        if self.batch is None:return
        if s.startswith('REGISTER_OK'):return
        if s=='RESULT PDF_SAVED':
            self.batch['index']+=1;done=self.batch['index'];total=len(self.batch['urls'])
            self.log(f'BATCH_PROGRESS {done}/{total}')
            if done<total:
                self.busy=True;self.batch_return_deadline=0;self.status.set(f'{done}/{total} 件保存。Edge復帰を待機中。操作しないでください。');self.later(300,self.next_batch);return
            self.log(f'BATCH_COMPLETE {done}/{total}');self.status.set(f'連続保存完了 {done}/{total} 件。図面とスタンプを確認してください。')
        else:
            self.log(f"BATCH_STOP saved={self.batch['index']}/{len(self.batch['urls'])} phase={self.batch_phase}")
        self.batch=None;self.batch_phase=None;self.batch_token=None;self.batch_saved=None;self.batch_anchor=None;self.batch_return_deadline=0;self.foreground_lost_at=None;self.auto=False;self.watch=False;self.stop_probe()
    def cancel(self):
        self.serial+=1;self.watch=False;self.auto=False;self.send_context=None;self.target=None;self.ref_due=None;self.stop_probe();self.finish('CANCEL (送信済み操作は取り消しません)')
    def copy(self):self.root.clipboard_clear();self.root.clipboard_append(''.join(self.logs))
    def save_log(self):
        p=filedialog.asksaveasfilename(defaultextension='.txt',initialfile='DrawingUIInspector_v019_log.txt',filetypes=[('Text','*.txt')]);
        if p:
            try:Path(p).write_text(''.join(self.logs),encoding='utf-8-sig')
            except OSError:messagebox.showerror('ログ','保存できませんでした')
    def choose(self):
        if self.busy or self.auto:return
        p=filedialog.askdirectory(mustexist=True)
        if p:self.folder=Path(p);self.folder_label.set(p)
    def learn(self):
        if self.busy or self.auto:return
        self.sig=None;self.dialog_sig=None;self.learn_label.set('未学習');self.busy=True
        self.status.set('8秒以内に保存画面を開き、ファイル名欄をクリックしてマウスを置いてください')
        self.later(8000,self.learn_now)
    def learn_now(self):
        a=self.a;h=a.u.GetForegroundWindow()
        if not a.known_dialog(h):self.finish('LEARN_FAILED NOT_SAVE_DIALOG');return
        rows=a.rows(h);focus=a.focused(h);hit=a.hit(h);chosen=manual_edit(rows,focus)
        if not chosen or hit!=chosen:self.finish('LEARN_FAILED FIELD_NOT_CONFIRMED');return
        sig=signature(next(r for r in rows if r[0]==chosen)); matches=learned_fields(rows,sig);_,buttons=select_controls(rows)
        self.log(f'LEARN native_matches={len(matches)} save={len(buttons)}')
        if len(matches)!=1 or len(buttons)!=1:self.finish('LEARN_FAILED NOT_UNIQUE');return
        self.sig=sig;self.dialog_sig=(a.cls(h),a.exe(h));self.learn_label.set('学習済み（この起動中のみ）');self.finish('LEARN_OK 保存画面を手動でキャンセルしてください')
    def edge(self,h):
        a=self.a
        return bool(h and a.u.IsWindow(h) and a.exe(h)=='msedge.exe' and a.cls(h).startswith('Chrome_WidgetWin') and not a.known_dialog(h))
    def start_watch(self):
        if self.busy or self.auto:return
        self.begin_watch(False)
    def begin_watch(self,auto):
        self.auto=auto;self.send_context=None;self.foreground_lost_at=None;self.reset_auto_stability()
        self.watch=False;self.serial+=1;self.stop_probe();self.target=None;self.observed={};self.tab_baseline=None;self.tab_previous=None;self.tab_stable=0;self.reported=False;self.busy=True
        self.status.set('5秒以内に元リンクのあるEdgeを前面にしてください');self.later(5000,self.register)
    def register(self):
        a=self.a;h=a.u.GetForegroundWindow()
        if not self.edge(h):self.auto=False;self.finish('REGISTER_FAILED NOT_EDGE');return
        self.target=a.ident(h);self.observed={};self.watch=True;self.auto_deadline=time.monotonic()+120;self.finish('REGISTER_OK BASELINE_READY まで待機してください');self.monitor()
    def monitor(self):
        if not self.watch:return
        a=self.a;h=self.target[0];alive=a.ident(h)==self.target
        if not alive:
            if self.auto:self.abort_auto('ROOT_GONE');return
            self.watch=False;self.log('TRACK ROOT_GONE (再登録が必要)');return
        # Native title/focus changes are only hints, not tab identities or PDF readiness.
        focus=a.focused(h); title=a.title(h); state=a.state(h)
        current=(title,focus,state)
        if current!=self.observed.get('last'):
            old=self.observed.get('last');self.observed['last']=current
            self.log(f'TRACK title_changed={int(old is not None and title!=old[0])} focus_changed={int(old is not None and focus!=old[1])} state={state}')
        self.later(300,self.monitor)
    def arm(self):
        if self.busy or self.auto:return
        if not self.folder or not self.sig or not self.target:self.finish('ABORT NEED_FOLDER_LEARN_TARGET');return
        if not messagebox.askokcancel('1件試験','表示されたPDFが目的の図面であることを確認済みですか？\n5秒以内に登録したEdgeのPDF中央をクリックしてください。\n認証・スタンプ処理後のPDFを指定フォルダに新規保存します。'):return
        self.send_context=None;self.watch=False;self.stop_probe();self.busy=True;self.status.set('5秒以内に対象PDFを前面にしてください');self.later(5000,self.send)
    def send(self):
        a=self.a;h=self.target[0]
        if a.ident(h)!=self.target or a.state(h)!='FRONT' or not a.focused(h) or a.held():self.finish('ABORT TARGET_OR_FOCUS_OR_KEY');return
        baseline=set(a.windows())
        if any(a.known_dialog(k) for k in baseline):self.finish('ABORT EXISTING_SAVE_DIALOG');return
        if a.ident(h)!=self.target or a.state(h)!='FRONT' or not a.focused(h) or a.held():self.finish('ABORT PRE_SEND_CHECK');return
        if self.send_context is not None and self.context(h)!=self.send_context:
            self.send_context=None;self.finish('AUTO_ABORT FINAL_CONTEXT_CHANGED');return
        self.send_context=None
        n,err=a.inject(KEYS);self.log(f'SENDINPUT accepted={n}/6 error={err}')
        if n!=6:
            keys=pressed_after(KEYS,n)
            if keys:
                m,e=a.inject(keys);self.log(f'RELEASE accepted={m}/{len(keys)} error={e}')
            self.finish('ABORT SENDINPUT_INCOMPLETE');return
        self.status.set('保存ダイアログを確認中');deadline=time.monotonic()+20
        def poll():
            if a.ident(h)!=self.target:self.finish('ABORT ROOT_CHANGED');return
            fg=a.u.GetForegroundWindow()
            candidates=[k for k in a.windows() if k not in baseline and a.known_dialog(k) and (a.cls(k),a.exe(k))==self.dialog_sig and (a.related(k,h) or k==fg)]
            if len(candidates)>1:self.finish('ABORT DIALOG_NOT_UNIQUE');return
            if len(candidates)==1:
                k=candidates[0];owned=a.related(k,h)
                # Unowned dialog: stop rather than operate a possibly unrelated window.
                if not owned:
                    self.log('DIALOG owned=0 foreground='+str(int(k==fg)));self.finish('ABORT DIALOG_OWNER_UNVERIFIED');return
                self.log('DIALOG owned=1');self.save_dialog(k,h);return
            if time.monotonic()>=deadline:self.finish('RESULT NO_DIALOG_DETECTED');return
            self.later(250,poll)
        poll()
    def save_dialog(self,h,edge):
        a=self.a;ident=a.ident(h);title=a.title(h);deadline=time.monotonic()+6
        def valid():return a.ident(h)==ident and a.known_dialog(h) and a.title(h)==title and a.related(h,edge) and a.ident(edge)==self.target
        def ready():
            if not valid():self.finish('ABORT DIALOG_CHANGED');return
            rows=a.rows(h);ed=learned_fields(rows,self.sig);_,bt=select_controls(rows)
            if len(ed)>1 or len(bt)>1:self.finish('ABORT CONTROLS_NOT_UNIQUE');return
            if len(ed)!=1 or len(bt)!=1:
                if time.monotonic()>=deadline:self.log(f'CONTROLS learned={len(ed)} save={len(bt)}');self.finish('ABORT CONTROLS_NOT_FOUND');return
                self.later(300,ready);return
            self.log('CONTROLS learned=1 save=1');edit,button=ed[0],bt[0];ei,bi=a.ident(edit),a.ident(button)
            path=self.folder/(self.batch['names'][self.batch['index']] if self.batch else 'DrawingTest_'+uuid.uuid4().hex+'.pdf')
            if path.exists() or path.is_symlink() or not self.folder.is_dir() or not valid() or not a.u.IsChild(h,edit) or not a.u.IsChild(h,button):self.finish('ABORT PRE_INPUT_CHECK');return
            ok,res,err=a.set_text(edit,str(path));self.log(f'SETTEXT accepted={int(ok)} error={err}')
            match=ok and a.read_text(edit)==str(path);self.log('READBACK match='+str(int(match)))
            if not match:self.finish('ABORT FILENAME_NOT_SET');return
            if not valid() or a.ident(edit)!=ei or a.ident(button)!=bi or not a.u.IsChild(h,button) or not a.u.IsWindowEnabled(button) or path.exists() or path.is_symlink():self.finish('ABORT PRE_CLICK_CHECK');return
            ok=a.u.PostMessageW(button,0x00F5,0,0);self.log('CLICK accepted='+str(int(bool(ok))))
            if not ok:self.finish('RESULT CLICK_REJECTED');return
            self.verify(path,h)
        ready()
    def verify(self,path,h):
        a=self.a;deadline=time.monotonic()+30;prev=None;stable=0
        self.status.set('保存ファイル確認中。追加ダイアログは手動で確認してください。')
        def poll():
            nonlocal prev,stable
            state=pdf_state(path);stable=stable+1 if state and state==prev else 0;prev=state
            if state and state[1] and state[2] and stable>=2 and not (a.u.IsWindow(h) and a.u.IsWindowVisible(h)):
                self.log(f'FILE bytes={state[0]} header=1 eof=1 stable=1');self.finish('RESULT PDF_SAVED');return
            if time.monotonic()>=deadline:self.log(f'SAVE_VERIFY_TIMEOUT exists={int(bool(state))} header={int(bool(state and state[1]))} eof={int(bool(state and state[2]))} stable={stable} dialog_visible={int(bool(a.u.IsWindow(h) and a.u.IsWindowVisible(h)))}');self.finish('RESULT SAVE_NOT_CONFIRMED');return
            self.later(500,poll)
        poll()

def self_test():
    import tempfile
    r=(5,'Edit',123,(4,8),True,True);sig=signature(r)
    assert learned_fields([r],sig)==[5]
    assert learned_fields([(6,'Edit',123,(4,8),True,True)],sig)==[6]
    assert learned_fields([r,(6,'Edit',123,(4,8),True,True)],sig)==[5,6]
    assert learned_fields([(6,'Edit',124,(4,8),True,True)],sig)==[]
    assert learned_fields([(6,'Edit',123,(4,9),True,True)],sig)==[]
    assert learned_fields([(6,'Edit',123,(4,8),False,True)],sig)==[]
    assert learned_fields([(6,'Edit',123,(4,8),True,False)],sig)==[]
    assert select_controls([r,(7,'Button',1,(),True,True)])==([],[7])
    assert pressed_after(KEYS,3)==[(0x53,True),(0x10,True),(0x11,True)]
    assert pressed_after(KEYS,6)==[]
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'test.pdf';assert pdf_state(p) is None
        p.write_bytes(b'%PDF-1.7\n%%EOF\n');assert pdf_state(p)[1:]==(True,True)
        p.write_bytes(b'%PDF-1.7\npartial');assert pdf_state(p)[1:]==(True,False)
    base={'tabs':[('a','x',1,0)],'docs':1,'visible_docs':1,'progress':0,'pdf_class':1,'shape':(('abc',2),),'complete':True}
    other={**base,'tabs':[('b','y',1,0)]}
    assert selected_tabs(base)==(('a','x'),)
    assert eligible(other,fingerprint(base),selected_tabs(base))
    assert not eligible(base,fingerprint(base),selected_tabs(base))
    assert not eligible({**other,'progress':1},fingerprint(base),selected_tabs(base))
    assert not eligible({**other,'complete':False},fingerprint(base),selected_tabs(base))
    assert not eligible({**other,'pdf_class':0},fingerprint(base),selected_tabs(base))
    assert not eligible(other,None,selected_tabs(base))
    assert not eligible({**other,'tabs':[]},fingerprint(base),selected_tabs(base))
    args=(other,fingerprint(base),selected_tabs(base))
    assert auto_gate(*args,4,3.0,True,True)
    assert not auto_gate(*args,3,3.0,True,True)
    assert not auto_gate(*args,4,2.9,True,True)
    assert not auto_gate(*args,4,3.0,False,True)
    assert not auto_gate(*args,4,3.0,True,False)
    assert not auto_gate(base,fingerprint(base),selected_tabs(base),4,3.0,True,True)
    assert parse_links('http://intranet/a\nhttps://intranet/b')==['http://intranet/a','https://intranet/b']
    for invalid in ('','file:///a','http://','http://u:p@host/a','http://host/a b','http://host/a\nhttp://host/a','\n'.join('http://host/'+str(i) for i in range(6))):
        try:parse_links(invalid)
        except ValueError:pass
        else:raise AssertionError('invalid URL accepted')
    # Simulate the batch state machine without invoking Windows APIs.
    from types import SimpleNamespace
    class FakeA:
        def ident(self,h):return (h,)
        def state(self,h):return 'FRONT'
        def focused(self,h):return h
        def held(self):return False
        def inject_text(self,text):self.text=text;return True
    app=App.__new__(App);app.a=FakeA();app.target=(1,);app.batch={'index':0,'urls':['http://intranet/a']};app.batch_phase='baseline';app.ref=('different',);app.probe_key=b'x'*32;app.status=SimpleNamespace(set=lambda x:None);app.log=lambda x:None;app.batch_keys=lambda keys:True;app.abort_auto=lambda reason:(_ for _ in ()).throw(AssertionError(reason));app.reset_auto_stability=lambda:None
    app.batch_scan(base,selected_tabs(base));assert app.batch_phase=='newtab'
    app.batch_scan(base,selected_tabs(base));assert app.batch_phase=='newtab'
    other={**other,'tabs':[('a','x',0,0),('b','y',1,0)]}
    app.batch_scan(other,selected_tabs(other));assert app.batch_phase=='address'
    app.batch_scan(other,selected_tabs(other));assert app.batch_phase=='address'
    app.batch_scan({**other,'address_focus':True},selected_tabs(other));assert app.batch_phase=='typed' and app.a.text=='http://intranet/a'
    app.batch_scan({**other,'address_focus':True,'address_value':'wrong'},selected_tabs(other));assert app.batch_phase=='typed'
    app.batch_scan({**other,'address_focus':True,'address_value':app.batch_token},selected_tabs(other));assert app.batch_phase=='loading' and app.tab_baseline==selected_tabs(other)
    # Two-item transition: select the original tab without Ctrl+L or Ctrl+W.
    anchor={**base,'tabs':[('a','x',0,0),('b','y',1,0)]}
    anchor_selected={**base,'tabs':[('a','x',1,0),('b','y',0,0)]}
    third={**base,'tabs':[('a','x',0,0),('b','y',0,0),('c','z',1,0)]}
    app.batch['index']=1;app.batch['urls'].append('http://intranet/b');app.batch_saved=(('b','y'),);app.batch_anchor=('a','x');app.batch_phase='cleanup';app.tab_baseline=None;app.batch_existing={'a'}
    sent=[];requests=[];app.batch_keys=lambda keys:sent.append(keys) or True;app.request_anchor=lambda expected:requests.append(expected)
    app.batch_cleanup_scan(anchor,selected_tabs(anchor));assert app.batch_phase=='anchor_wait' and requests==[{'a','b'}] and not sent
    app.batch_cleanup_scan(anchor,selected_tabs(anchor));assert len(requests)==1
    app.batch_cleanup_scan(anchor_selected,selected_tabs(anchor_selected));assert app.batch_phase=='baseline' and app.batch_saved is None
    app.batch_scan(anchor_selected,selected_tabs(anchor_selected));assert app.batch_phase=='newtab'
    app.batch_scan(third,selected_tabs(third));assert app.batch_phase=='address'
    app.batch_scan({**third,'address_focus':True},selected_tabs(third));assert app.a.text=='http://intranet/b'
    app.batch_scan({**third,'address_focus':True,'address_value':app.batch_token},selected_tabs(third));assert app.batch_phase=='loading'
    # Refuse to select if the saved tab or anchor cannot be verified.
    app.batch_phase='cleanup';app.batch_saved=(('c','z'),);app.batch_anchor=('a','x');sent.clear();requests.clear()
    try:app.batch_cleanup_scan(base,selected_tabs(base))
    except AssertionError as e:assert 'CHANGED' in str(e)
    else:raise AssertionError('unsafe selection accepted')
    assert not sent and not requests
    # Foreground-loss regression: block actions, discard prior context, restart
    # stability on return; timeout is terminal. No real Windows input is used.
    class FocusA:
        current='BACK'
        u=SimpleNamespace(GetForegroundWindow=lambda:2)
        def state(self,h):return self.current
        def exe(self,h):return 'other-private.exe'
    app.a=FocusA();app.batch_phase='loading';app.foreground_lost_at=None
    app.auto_deadline=120;app.scan_context=('old',);app.send_context=('old',)
    app.tab_stable=5;app.reported=True;app.log=sent.append
    app.reset_auto_stability=lambda:App.reset_auto_stability(app)
    app.auto_count=4;app.auto_key=('old',);app.auto_since=1
    assert not app.foreground_gate(10) and app.foreground_lost_at==10
    assert app.scan_context is None and app.send_context is None and app.auto_count==0
    assert app.tab_stable==0 and not app.reported
    assert not app.foreground_gate(11) and len([x for x in sent if 'AUTO_WAIT_FOREGROUND' in str(x)])==1
    app.a.current='FRONT'
    assert not app.foreground_gate(12) and app.foreground_lost_at is None and app.auto_deadline==122
    assert app.foreground_gate(12.1) and app.scan_context is None
    app.a.current='MIN';assert not app.foreground_gate(20)
    try:app.foreground_gate(35)
    except AssertionError as e:assert 'FOREGROUND_TIMEOUT phase=loading' in str(e)
    else:raise AssertionError('foreground timeout not enforced')
    app.a.current='FRONT'
    try:app.foreground_gate(36)
    except AssertionError as e:assert 'FOREGROUND_TIMEOUT' in str(e)
    else:raise AssertionError('late return accepted')
    # Filename / Excel paste tests (no Windows UI required).
    urls,names=parse_batch_rows('ABC-001\thttp://host/a\nABC-002.PDF\thttps://host/b\nhttp://host/c','run')
    assert urls==['http://host/a','https://host/b','http://host/c']
    assert names==['ABC-001.pdf','ABC-002.PDF','DrawingBatch_run_003.pdf']
    assert normalize_filename('配管図-001')=='配管図-001.pdf'
    for invalid in ('../x','a/b','a\\b','C:foo','NUL','CON.pdf','COM1.foo','LPT²','a.','a?.pdf','.pdf','x'*121,'a\x00b'):
        try:normalize_filename(invalid)
        except ValueError:pass
        else:raise AssertionError('unsafe filename accepted')
    for invalid in ('A\thttp://host/a\na.pdf\thttp://host/b','A\thttp://host/a\nB\thttp://host/a','A\t','A\tB\thttp://host/a'):
        try:parse_batch_rows(invalid,'run')
        except ValueError:pass
        else:raise AssertionError('invalid batch accepted')
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d);validate_batch_paths(folder,names)
        (folder/names[1]).write_bytes(b'existing')
        try:validate_batch_paths(folder,names)
        except ValueError:pass
        else:raise AssertionError('existing file accepted')
        assert (folder/names[1]).read_bytes()==b'existing'
    # Learning survives restart: JSON arrays are restored to tuples and the
    # class fingerprint uses exactly the same keyed digest after reload.
    key=b'z'*32;cl=hashlib.blake2b(repr('avpageview').encode(),key=key,digest_size=8).hexdigest()
    field=('edit',123,(4,8));dlg=('#32770','acrord32.exe');ref=(1,1,1,((cl,2),))
    obj=profile_encode(key,field,dlg,ref)
    assert profile_decode(json.loads(json.dumps(obj)))==(key,field,dlg,ref)
    assert learned_fields([r],profile_decode(obj)[1])==[5]
    for change in ({'schema':'wrong'},{'key':'00'},{'field':['button',1,[]]},{'pdf':[1,2,1,[]]},{'pdf':[1,1,1,[[cl,1],[cl,2]]]},{'extra':1}):
        try:profile_decode({**obj,**change})
        except ValueError:pass
        else:raise AssertionError('invalid profile accepted')
    with tempfile.TemporaryDirectory() as d:
        request={'schema':REQUEST_SCHEMA,'folder':d,'items':[{'name':'図番001','url':'http://host/a'}]}
        folder,text=request_decode(request);assert folder==Path(d) and text=='図番001\thttp://host/a'
        for bad in ({**request,'folder':'relative'}, {**request,'items':[{'name':'x\ny','url':'http://host/a'}]}, {**request,'items':[{'name':'x','url':'file:///x'}]}):
            try:request_decode(bad)
            except ValueError:pass
            else:raise AssertionError('invalid request accepted')
        f=Path(d)/'profile.json';f.write_text(json.dumps(obj),encoding='utf-8');assert profile_decode(json_read(f))==(key,field,dlg,ref)
        f.write_text('{"key":1,"key":2}',encoding='utf-8')
        try:json_read(f)
        except ValueError:pass
        else:raise AssertionError('duplicate keys accepted')
    # ExLauncher integration: preserve every unrelated value and the original bytes.
    import copy
    config={'launcher':{'items':[1,2]},'pdf_downloader':{'enabled':True,'default_save_dir':'','custom':7}}
    original=copy.deepcopy(config)
    merged=merge_config_profile(config,obj)
    assert config==original and merged['launcher']==original['launcher']
    assert merged['pdf_downloader']['custom']==7
    assert profile_decode(config_profile(merged))==(key,field,dlg,ref)
    assert merge_config_profile(merged,obj)==merged
    assert merge_config_profile({'x':1},obj)['x']==1
    for bad in ([],{'pdf_downloader':[]},{'pdf_downloader':{'enabled':'yes'}}):
        try:merge_config_profile(bad,obj)
        except ValueError:pass
        else:raise AssertionError('invalid config accepted')
    for bad in ({},{'pdf_downloader':{'learning':obj,'enabled':False}}):
        try:config_profile(bad)
        except ValueError:pass
        else:raise AssertionError('invalid or disabled config accepted')
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'settings.json';raw=json.dumps(config,ensure_ascii=False).encode('utf-8-sig');p.write_bytes(raw)
        bak=register_config_profile(p,obj)
        assert bak.read_bytes()==raw
        assert config_raw(p)[1]==merged
        assert not list(Path(d).glob('*.tmp'))
        p.write_text('{"x":1,"x":2}',encoding='utf-8');before=p.read_bytes()
        try:register_config_profile(p,obj)
        except ValueError:pass
        else:raise AssertionError('duplicate config keys accepted')
        assert p.read_bytes()==before
    print('ExLauncher config merge, round-trip, backup, validation passed')
    print('Profile round-trip and request validation passed')
    print('Existing transition/foreground checks and filename/paste/collision checks passed')

if __name__=='__main__':
    mp.freeze_support()
    if '--self-test' in sys.argv:self_test()
    else:
        if sys.platform!='win32':raise SystemExit('Windows only')
        parser=argparse.ArgumentParser(description='Drawing UI Inspector v'+VERSION)
        learning=parser.add_mutually_exclusive_group()
        learning.add_argument('--profile',type=Path,help='従来の学習JSONのパス')
        learning.add_argument('--config',type=Path,help='ExLauncher設定JSONのパス（読込専用）')
        parser.add_argument('--request',type=Path,help='保存依頼JSONのパス（確認画面を表示）')
        args=parser.parse_args()
        root=tk.Tk();app=App(root,SaveAPI())
        def startup():
            try:
                if args.profile:app.load_profile(args.profile)
                if args.config:app.load_config(args.config)
                if args.request:app.load_request(args.request)
            except (OSError,ValueError,UnicodeError):
                app.log('STARTUP_IMPORT_FAILED');messagebox.showerror('起動時の読込','学習JSON・保存依頼JSON・保存先を確認してください。')
        if args.profile or args.config or args.request:root.after(200,startup)
        root.mainloop()
