# -*- coding: utf-8 -*-
"""One-shot authorized PDF Save As dialog test. Windows only. No network."""
import os, sys, time, ctypes as c
from ctypes import wintypes as w
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

VERSION = '0.10'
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


import uuid
from pathlib import Path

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


# One-shot integration; no automatic link navigation or readiness claim.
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

class App:
    def __init__(self,root,a):
        self.root=root; self.a=a; a.init_input(); self.folder=None; self.sig=None
        self.dialog_sig=None; self.busy=False; self.serial=0; self.watch=False
        self.target=None; self.observed={}; self.logs=[]; self.t0=time.monotonic()
        root.title('Drawing UI Inspector v0.10');root.geometry('800x620')
        f=ttk.Frame(root,padding=12);f.pack(fill='both',expand=True)
        ttk.Label(f,text='図面1件の統合保存試験',font=('',16,'bold')).pack(anchor='w')
        ttk.Label(f,text='社内規則で認められたPDFのみ。リンク操作・PDF表示完了確認は手動。保存画面の呼出しから保存まで自動。',wraplength=750).pack(anchor='w',pady=5)
        ttk.Button(f,text='① 試験保存先フォルダ',command=self.choose).pack(anchor='w')
        self.folder_label=tk.StringVar(value='未選択');ttk.Label(f,textvariable=self.folder_label,wraplength=750).pack(anchor='w')
        ttk.Button(f,text='② 8秒後にファイル名欄を学習',command=self.learn).pack(anchor='w',pady=5)
        self.learn_label=tk.StringVar(value='未学習');ttk.Label(f,textvariable=self.learn_label).pack(anchor='w')
        ttk.Label(f,text='学習中に Ctrl+Shift+S → ファイル名欄をクリック。学習後は保存画面を手動でキャンセル。',wraplength=750).pack(anchor='w')
        ttk.Button(f,text='③ 5秒後にリンク元Edgeを登録・監視開始',command=self.start_watch).pack(anchor='w',pady=5)
        ttk.Label(f,text='元のリンクページを前面にして登録。登録後、図面リンクを通常どおりクリック。',wraplength=750).pack(anchor='w')
        ttk.Button(f,text='④ PDF表示確認済み → 5秒後に自動保存',command=self.arm).pack(anchor='w',pady=5)
        ttk.Label(f,text='PDFが正しいことを確認して押し、5秒以内にPDFを前面に戻して中央をクリック。',wraplength=750).pack(anchor='w')
        row=ttk.Frame(f);row.pack(fill='x');ttk.Button(row,text='中止・監視停止',command=self.cancel).pack(side='left');ttk.Button(row,text='ログコピー',command=self.copy).pack(side='left',padx=6)
        ttk.Button(row,text='ログTXT保存',command=self.save_log).pack(side='left')
        self.status=tk.StringVar(value='試験保存先を選択してください');ttk.Label(f,textvariable=self.status,wraplength=750).pack(anchor='w',pady=5)
        self.box=tk.Text(f,state='disabled',wrap='word');self.box.pack(fill='both',expand=True)
        self.log('START v0.10')
    def log(self,s):
        line=f'[{time.monotonic()-self.t0:.1f}s] {s}\n';self.logs.append(line);self.box.config(state='normal');self.box.insert('end',line);self.box.see('end');self.box.config(state='disabled')
    def later(self,ms,fn):
        token=self.serial; self.root.after(ms,lambda:fn() if token==self.serial else None)
    def finish(self,s):
        self.busy=False;self.status.set(s);self.log(s)
    def cancel(self):
        self.serial+=1;self.watch=False;self.target=None;self.finish('CANCEL (送信済み操作は取り消しません)')
    def copy(self):self.root.clipboard_clear();self.root.clipboard_append(''.join(self.logs))
    def save_log(self):
        p=filedialog.asksaveasfilename(defaultextension='.txt',initialfile='DrawingUIInspector_v010_log.txt',filetypes=[('Text','*.txt')]);
        if p:
            try:Path(p).write_text(''.join(self.logs),encoding='utf-8-sig')
            except OSError:messagebox.showerror('ログ','保存できませんでした')
    def choose(self):
        if self.busy:return
        p=filedialog.askdirectory(mustexist=True)
        if p:self.folder=Path(p);self.folder_label.set(p)
    def learn(self):
        if self.busy:return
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
        if self.busy:return
        self.watch=False;self.serial+=1;self.target=None;self.observed={};self.busy=True
        self.status.set('5秒以内に元リンクのあるEdgeを前面にしてください');self.later(5000,self.register)
    def register(self):
        a=self.a;h=a.u.GetForegroundWindow()
        if not self.edge(h):self.finish('REGISTER_FAILED NOT_EDGE');return
        self.target=a.ident(h);self.observed={};self.watch=True;self.finish('REGISTER_OK リンクを通常操作で開いてください');self.monitor()
    def monitor(self):
        if not self.watch:return
        a=self.a;h=self.target[0];alive=a.ident(h)==self.target
        if not alive:
            self.watch=False;self.log('TRACK ROOT_GONE (再登録が必要)');return
        # Native title/focus changes are only hints, not tab identities or PDF readiness.
        focus=a.focused(h); title=a.title(h); state=a.state(h)
        current=(title,focus,state)
        if current!=self.observed.get('last'):
            old=self.observed.get('last');self.observed['last']=current
            self.log(f'TRACK title_changed={int(old is not None and title!=old[0])} focus_changed={int(old is not None and focus!=old[1])} state={state}')
        self.later(300,self.monitor)
    def arm(self):
        if self.busy:return
        if not self.folder or not self.sig or not self.target:self.finish('ABORT NEED_FOLDER_LEARN_TARGET');return
        if not messagebox.askokcancel('1件試験','表示されたPDFが目的の図面であることを確認済みですか？\n5秒以内に登録したEdgeのPDF中央をクリックしてください。\n認証・スタンプ処理後のPDFを指定フォルダに新規保存します。'):return
        self.busy=True;self.status.set('5秒以内に対象PDFを前面にしてください');self.later(5000,self.send)
    def send(self):
        a=self.a;h=self.target[0]
        if a.ident(h)!=self.target or a.state(h)!='FRONT' or not a.focused(h) or a.held():self.finish('ABORT TARGET_OR_FOCUS_OR_KEY');return
        baseline=set(a.windows())
        if any(a.known_dialog(k) for k in baseline):self.finish('ABORT EXISTING_SAVE_DIALOG');return
        if a.ident(h)!=self.target or a.state(h)!='FRONT' or not a.focused(h) or a.held():self.finish('ABORT PRE_SEND_CHECK');return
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
            path=self.folder/('DrawingTest_'+uuid.uuid4().hex+'.pdf')
            if path.exists() or not self.folder.is_dir() or not valid() or not a.u.IsChild(h,edit) or not a.u.IsChild(h,button):self.finish('ABORT PRE_INPUT_CHECK');return
            ok,res,err=a.set_text(edit,str(path));self.log(f'SETTEXT accepted={int(ok)} error={err}')
            match=ok and a.read_text(edit)==str(path);self.log('READBACK match='+str(int(match)))
            if not match:self.finish('ABORT FILENAME_NOT_SET');return
            if not valid() or a.ident(edit)!=ei or a.ident(button)!=bi or not a.u.IsChild(h,button) or not a.u.IsWindowEnabled(button) or path.exists():self.finish('ABORT PRE_CLICK_CHECK');return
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
            if time.monotonic()>=deadline:self.finish('RESULT SAVE_NOT_CONFIRMED');return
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
    print('13 basic checks passed')

if __name__=='__main__':
    if '--self-test' in sys.argv:self_test()
    else:
        if sys.platform!='win32':raise SystemExit('Windows only')
        root=tk.Tk();App(root,SaveAPI());root.mainloop()
