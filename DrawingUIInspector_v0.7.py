# -*- coding: utf-8 -*-
"""Drawing UI Inspector v0.7: manual control and foreground input test, Windows only.
No network, no PDF saving, no automatic dialog actions. SendInput is explicitly armed and foreground-checked.
"""
import os, sys, time, ctypes as c
from ctypes import wintypes as w
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

VERSION = '0.7'
ALLOWED = {'msedge.exe','iexplore.exe','acrord32.exe','acrobat.exe'}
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

def pressed_after(keys,n):
    held=[]
    for vk,up in keys[:n]:
        if up:
            if vk in held:held.remove(vk)
        elif vk not in held:held.append(vk)
    return [(vk,True) for vk in reversed(held)]

class App:
    def __init__(self,root,api):
        self.root=root; self.a=api; self.a.init_input();self.identity=None;self.title=None;self.busy=False;self.serial=0;self.logs=[]
        root.title('Drawing UI Inspector v0.7 - 保存操作対照試験');root.geometry('820x560')
        f=ttk.Frame(root,padding=12);f.pack(fill='both',expand=True)
        ttk.Label(f,text='保存操作の対照試験',font=('',16,'bold')).pack(anchor='w')
        ttk.Label(f,text='まず手動操作を検出できるか確認し、次に前面でSendInputを1回試します。PDFの保存・ダイアログ操作は行いません。',wraplength=780).pack(anchor='w',pady=8)
        row=ttk.Frame(f);row.pack(fill='x',pady=5)
        ttk.Button(row,text='5秒後にPDF対象取得',command=self.capture).pack(side='left')
        ttk.Button(row,text='① 手動保存の監視（20秒）',command=lambda:self.arm('MANUAL')).pack(side='left',padx=6)
        ttk.Button(row,text='② 5秒後に前面キー送信',command=lambda:self.arm('SENDINPUT')).pack(side='left')
        ttk.Button(row,text='中止',command=self.cancel).pack(side='left',padx=6)
        self.status=tk.StringVar(value='PDFを表示して対象を取得してください');ttk.Label(f,textvariable=self.status,wraplength=780).pack(anchor='w',pady=8)
        self.logbox=tk.Text(f,wrap='word',height=20,state='disabled');self.logbox.pack(fill='both',expand=True)
        row=ttk.Frame(f);row.pack(fill='x',pady=6);ttk.Button(row,text='ログコピー',command=self.copy).pack(side='left');ttk.Button(row,text='TXT保存',command=self.save).pack(side='left',padx=6)
        ttk.Label(row,text='URL・図番・ウィンドウタイトルはログに出しません').pack(side='right')
        self.log('START v'+VERSION)
    def log(self,s):
        line=time.strftime('%H:%M:%S')+' '+s+'\n';self.logs.append(line);self.logbox.configure(state='normal');self.logbox.insert('end',line);self.logbox.see('end');self.logbox.configure(state='disabled')
    def copy(self):self.root.clipboard_clear();self.root.clipboard_append(''.join(self.logs))
    def save(self):
        p=filedialog.asksaveasfilename(defaultextension='.txt',initialfile='DrawingUIInspector_v07_log.txt',filetypes=[('Text','*.txt')])
        if p:
            try:open_file(p,self.logs)
            except OSError:messagebox.showerror('ログ','保存できませんでした')
    def later(self,ms,fn):
        serial=self.serial;self.root.after(ms,lambda:fn() if self.serial==serial else None)
    def finish(self,s):self.busy=False;self.status.set(s);self.log(s)
    def cancel(self):self.serial+=1;self.finish('CANCEL')
    def capture(self):
        if self.busy:return
        self.busy=True;self.serial+=1;self.identity=None;self.title=None
        self.status.set('5秒以内にPDFの中央をクリックしてください');self.later(5000,self.capture_now)
    def capture_now(self):
        a=self.a;h=a.u.GetForegroundWindow()
        if not h or a.exe(h)!='msedge.exe' or not a.focused(h):self.finish('CAPTURE_FAILED');return
        self.identity=a.ident(h);self.title=a.title(h)
        self.finish('CAPTURE_OK ROOT=1 FOCUS=1')
    def validate(self):
        a=self.a
        if not self.identity:return 'NO_TARGET',None
        h=self.identity[0]
        if a.ident(h)!=self.identity:return 'IDENTITY_CHANGED',None
        if a.title(h)!=self.title:return 'TITLE_CHANGED',None
        return 'OK',h
    def arm(self,mode):
        if self.busy:return
        why,h=self.validate()
        if not h:self.finish('ABORT '+why);return
        msg=('OKの後20秒以内にEdgeのPDFをクリックし、手動でCtrl+Shift+Sを押してください。' if mode=='MANUAL' else 'OKの後5秒以内に同じPDFの中央をクリックし、Edgeを前面にしてください。5秒後に通常のキー入力を1回送ります。')
        if not messagebox.askokcancel('対照試験',msg+'\n保存画面が出たら数秒待ち、手動でキャンセルしてください。'):return
        self.serial+=1;self.busy=True
        self.baseline=self.a.snapshot(h)
        if any(t and (o or known) for t,o,d,known in self.baseline.values()):self.finish('ABORT EXISTING_SAVE_DIALOG');return
        self.log('TEST '+mode)
        if mode=='MANUAL':
            self.status.set('20秒間監視中：手動でCtrl+Shift+Sを押してください');self.watch(h,20)
        else:
            self.status.set('5秒以内に同じPDFを前面にしてください');self.later(5000,lambda:self.send(h))
    def send(self,h):
        a=self.a;why,root=self.validate()
        if root!=h:self.finish('ABORT '+why);return
        if a.state(h)!='FRONT' or not a.focused(h):self.finish('ABORT NOT_FRONT_OR_NO_FOCUS');return
        if a.held():self.finish('ABORT KEY_HELD');return
        # Avoid sending into an already opened modal or changed foreground.
        self.baseline=a.snapshot(h)
        if any(t and (o or known) for t,o,d,known in self.baseline.values()):self.finish('ABORT EXISTING_SAVE_DIALOG');return
        why,root=self.validate()
        if root!=h or a.state(h)!='FRONT' or not a.focused(h) or a.held():self.finish('ABORT PRE_SEND_CHECK');return
        n,err=a.inject(KEYS);self.log('SENDINPUT accepted='+str(n)+'/6 error='+str(err))
        if n!=len(KEYS):
            releases=pressed_after(KEYS,n)
            if releases:
                m,e=a.inject(releases);self.log('RELEASE accepted='+str(m)+'/'+str(len(releases))+' error='+str(e))
        self.status.set('保存ダイアログを最大15秒監視中');self.watch(h,15)
    def watch(self,h,seconds):
        a=self.a;deadline=time.monotonic()+seconds;seen=set();candidates=[]
        def poll():
            if not a.u.IsWindow(h):self.finish('RESULT TARGET_GONE');return
            now=a.snapshot(h);fg=a.u.GetForegroundWindow()
            for k,(t,o,d,known) in now.items():
                if k in self.baseline and self.baseline[k]==now[k]:continue
                signature=(k,now[k])
                if signature in seen:continue
                seen.add(signature)
                if t or o or (d and (known or k==fg)):
                    self.log('DIALOG_CANDIDATE title_match='+str(int(t))+' owned='+str(int(o))+' classic='+str(int(d))+' known_process='+str(int(known))+' foreground='+str(int(k==fg)))
                    candidates.append(signature)
                if t and (o or known or k==fg):self.finish('RESULT SAVE_DIALOG_CANDIDATE');return
            if time.monotonic()>=deadline:
                self.finish('RESULT OTHER_DIALOG_CANDIDATE' if candidates else 'RESULT NO_DIALOG_DETECTED');return
            self.later(200,poll)
        poll()

def open_file(p,logs):
    with open(p,'w',encoding='utf-8-sig') as f:f.writelines(logs)

def main():
    if sys.platform!='win32':raise SystemExit('Windows only')
    root=tk.Tk();App(root,API());root.mainloop()

if __name__=='__main__':
    if '--self-test' in sys.argv:
        assert len(KEYS)==6
        assert pressed_after(KEYS,0)==[]
        assert pressed_after(KEYS,1)==[(0x11,True)]
        assert pressed_after(KEYS,3)==[(0x53,True),(0x10,True),(0x11,True)]
        assert pressed_after(KEYS,5)==[(0x11,True)]
        assert pressed_after(KEYS,6)==[]
        assert save_title('名前を付けて保存') and save_title('Save As') and not save_title('印刷')
        print('7 basic checks passed')
    else:main()
