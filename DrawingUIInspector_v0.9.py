# -*- coding: utf-8 -*-
"""One-shot authorized PDF Save As dialog test. Windows only. No network."""
import os, sys, time, ctypes as c
from ctypes import wintypes as w
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

VERSION = '0.9'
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

class SaveApp:
    def __init__(self,root,a):
        self.root=root;self.a=a;self.identity=None;self.manual_identity=None;self.folder=None;self.busy=False;self.serial=0;self.logs=[]
        root.title('Drawing UI Inspector v0.9 - 保存ダイアログ試験');root.geometry('790x580')
        f=ttk.Frame(root,padding=12);f.pack(fill='both',expand=True)
        ttk.Label(f,text='保存ダイアログの直接操作試験',font=('',16,'bold')).pack(anchor='w')
        ttk.Label(f,text='既に開いたスタンプ付きPDFを1枚だけ試験保存します。既存ファイルは上書きしません。',wraplength=720).pack(anchor='w',pady=6)
        ttk.Button(f,text='① 試験保存先フォルダを選択',command=self.choose).pack(anchor='w')
        self.folder_status=tk.StringVar(value='未選択');ttk.Label(f,textvariable=self.folder_status,wraplength=720).pack(anchor='w')
        ttk.Button(f,text='② 7秒後にダイアログ・ファイル名欄取得',command=self.capture).pack(anchor='w',pady=5)
        ttk.Label(f,text='取得待機中に保存画面を開き、「ファイル名」欄の中をクリックしてください。検索欄やフォルダ欄は指定しないでください。',wraplength=750).pack(anchor='w')
        ttk.Button(f,text='②補助 7秒後にファイル名欄だけ再取得',command=self.recapture_field).pack(anchor='w',pady=3)
        row=ttk.Frame(f);row.pack(fill='x',pady=5)
        ttk.Button(row,text='③ 5秒後に直接保存（前面）',command=lambda:self.arm('FRONT')).pack(side='left')
        ttk.Button(row,text='③ 直接保存（背面）',command=lambda:self.arm('BACK')).pack(side='left',padx=6)
        ttk.Button(row,text='中止',command=self.cancel).pack(side='left')
        self.status=tk.StringVar(value='PDFを表示して試験保存先を選んでください');ttk.Label(f,textvariable=self.status,wraplength=720).pack(anchor='w',pady=5)
        self.box=tk.Text(f,state='disabled',wrap='word');self.box.pack(fill='both',expand=True)
        row=ttk.Frame(f);row.pack(fill='x',pady=5)
        ttk.Button(row,text='ログコピー',command=self.copy).pack(side='left')
        ttk.Button(row,text='ログTXT保存',command=self.save_log).pack(side='left',padx=6)
        self.log('START v0.9')
    def log(self,s):
        line=time.strftime('%H:%M:%S')+' '+s+'\n';self.logs.append(line);self.box.config(state='normal');self.box.insert('end',line);self.box.see('end');self.box.config(state='disabled')
    def copy(self):self.root.clipboard_clear();self.root.clipboard_append(''.join(self.logs))
    def save_log(self):
        p=filedialog.asksaveasfilename(defaultextension='.txt',initialfile='DrawingUIInspector_v09_log.txt',filetypes=[('Text','*.txt')])
        if p:
            try:Path(p).write_text(''.join(self.logs),encoding='utf-8-sig')
            except OSError:messagebox.showerror('ログ','保存できませんでした')
    def later(self,ms,fn):
        serial=self.serial;self.root.after(ms,lambda:fn() if self.serial==serial else None)
    def finish(self,s):self.busy=False;self.status.set(s);self.log(s)
    def cancel(self):self.serial+=1;self.finish('CANCEL (送信済みの保存操作は取り消しません)')
    def choose(self):
        if self.busy:return
        p=filedialog.askdirectory(mustexist=True)
        if p:self.folder=Path(p);self.folder_status.set(p)
    def capture(self):
        if self.busy:return
        self.identity=None;self.manual_identity=None;self.busy=True;self.serial+=1
        self.status.set('7秒以内に保存画面を前面にし、ファイル名の入力欄の中をクリックしてください')
        self.later(7000,self.capture_now)
    def capture_now(self):
        a=self.a;h=a.u.GetForegroundWindow()
        if not a.known_dialog(h):self.finish('CAPTURE_FAILED NOT_VERIFIED_SAVE_DIALOG');return
        self.identity=a.ident(h);self.title=a.title(h)
        self.log('CAPTURE_OK classic='+str(int(a.cls(h)=='#32770')))
        self.inspect_fields(h)
    def recapture_field(self):
        if self.busy:return
        if not self.valid():self.finish('ABORT DIALOG_MISSING');return
        self.manual_identity=None;self.busy=True;self.serial+=1
        self.status.set('7秒以内に同じ保存ダイアログのファイル名欄をクリックしてください')
        def go():
            h=self.valid()
            if not h or self.a.u.GetForegroundWindow()!=h:self.finish('ABORT DIALOG_NOT_FRONT');return
            self.inspect_fields(h)
        self.later(7000,go)
    def inspect_fields(self,h):
        a=self.a;rows=a.rows(h);ed,bt=select_controls(rows)
        focus=a.focused(h);hit=a.hit(h)
        visible_edits=[r for r in rows if native_edit_class(r[1]) and r[4] and r[5]]
        self.log(f'CONTROLS children={len(rows)} filename={len(ed)} save={len(bt)} native_edits={len(visible_edits)}')
        for i,r in enumerate(visible_edits):
            self.log(f'EDIT E{i+1} id={r[2]} ancestors={list(r[3])} focused={int(r[0]==focus)} hit={int(r[0]==hit)}')
        self.log(f'FOCUS class={safe_class(a.cls(focus)) if focus else "NONE"} HIT class={safe_class(a.cls(hit)) if hit else "NONE"}')
        chosen=manual_edit(rows,focus)
        # An explicit click on the file-name field is required for the manual mapping.
        # Never silently choose a search/address edit just because it is unique.
        if chosen and hit==chosen:
            self.manual_identity=a.ident(chosen)
        self.log('MANUAL_FIELD registered='+str(int(bool(self.manual_identity))))
        self.finish('READY' if len(bt)==1 and (len(ed)==1 or self.manual_identity) else 'RESULT CONTROLS_NOT_UNIQUE')
    def valid(self):
        a=self.a
        if not self.identity:return None
        h=self.identity[0]
        if a.ident(h)!=self.identity or not a.known_dialog(h) or a.title(h)!=self.title:return None
        return h
    def arm(self,mode):
        if self.busy:return
        if not self.folder or not self.valid():self.finish('ABORT FOLDER_OR_DIALOG_MISSING');return
        if not messagebox.askokcancel('1枚の試験保存','指定フォルダに一意の試験用PDFを保存します。上書きは行いません。\n手動指定の場合、選んだ欄が必ずファイル名欄であることを確認してください。\n'+('OK後5秒以内に対象の保存ダイアログを前面に戻してください。' if mode=='FRONT' else 'OK後、Inspectorを前面にしたままにしてください。')):return
        self.serial+=1;self.busy=True;self.status.set('5秒後に1回だけ保存操作を実行します')
        self.later(5000,lambda:self.execute(mode))
    def execute(self,mode):
        a=self.a;h=self.valid()
        if not h:self.finish('ABORT DIALOG_CHANGED');return
        fg=a.u.GetForegroundWindow()
        if (mode=='FRONT' and fg!=h) or (mode=='BACK' and fg==h):self.finish('ABORT WRONG_STATE');return
        self.log('TEST '+mode)
        rows=a.rows(h);ed,bt=select_controls(rows)
        if self.manual_identity:
            candidate=self.manual_identity[0]
            if a.ident(candidate)!=self.manual_identity or manual_edit(rows,candidate)!=candidate:
                self.finish('ABORT MANUAL_FIELD_CHANGED');return
            ed=[candidate]
        self.log('FIELD mode='+('MANUAL' if self.manual_identity else 'STANDARD'))
        if len(ed)!=1 or len(bt)!=1:self.finish('ABORT CONTROLS_NOT_UNIQUE');return
        edit,button=ed[0],bt[0];ei,bi=a.ident(edit),a.ident(button)
        # Generate a fresh destination; no overwrite dialogue is ever confirmed.
        path=self.folder/('DrawingTest_'+uuid.uuid4().hex+'.pdf')
        if path.exists() or not self.folder.is_dir():self.finish('ABORT PATH_UNAVAILABLE');return
        if self.valid()!=h or not a.u.IsChild(h,edit) or not a.u.IsChild(h,button):self.finish('ABORT CONTROLS_CHANGED');return
        ok,result,err=a.set_text(edit,str(path));self.log(f'SETTEXT accepted={int(ok)} result={result} error={err}')
        match=ok and a.read_text(edit)==str(path);self.log('READBACK match='+str(int(match)))
        if not match:self.finish('RESULT FILENAME_NOT_SET');return
        fg=a.u.GetForegroundWindow()
        if self.valid()!=h or a.ident(edit)!=ei or a.ident(button)!=bi or not a.u.IsChild(h,button) or not a.u.IsWindowEnabled(button) or path.exists() or (mode=='FRONT' and fg!=h) or (mode=='BACK' and fg==h):self.finish('ABORT PRE_CLICK_CHECK');return
        # Post a single BM_CLICK to the confirmed standard button, no global input.
        c.set_last_error(0);ok=a.u.PostMessageW(button,0x00F5,0,0);err=c.get_last_error() if not ok else 0
        self.log(f'CLICK accepted={int(bool(ok))} error={err}')
        if not ok:self.finish('RESULT CLICK_REJECTED');return
        self.status.set('保存結果を最大30秒確認中。追加ダイアログは自動操作しません。')
        deadline=time.monotonic()+30;previous=None;stable=0
        def poll():
            nonlocal previous,stable
            state=pdf_state(path)
            if state and state==previous:stable+=1
            else:stable=0
            previous=state
            if state and state[1] and state[2] and stable>=2 and not (a.u.IsWindow(h) and a.u.IsWindowVisible(h)):
                self.log(f'FILE bytes={state[0]} header=1 eof=1 stable=1');self.finish('RESULT PDF_SAVED');return
            if time.monotonic()>=deadline:
                if state:self.log(f'FILE bytes={state[0]} header={int(state[1])} eof={int(state[2])} stable={int(stable>=2)}')
                self.log('DIALOG visible='+str(int(bool(a.u.IsWindow(h) and a.u.IsWindowVisible(h)))))
                self.finish('RESULT SAVE_NOT_CONFIRMED');return
            self.later(500,poll)
        poll()

def self_test():
    import tempfile
    assert select_controls([(1,'Edit',0x480,(),True,True),(2,'Button',1,(),True,True)])==([1],[2])
    assert select_controls([(3,'Edit',1001,(0x47c,),True,True)])==([3],[])
    assert select_controls([(3,'Edit',1001,(),True,True),(4,'Button',1,(),True,False)])==([],[])
    assert select_controls([(1,'Edit',0x480,(),False,True)])==([],[])
    assert save_title('名前を付けて保存') and not save_title('印刷')
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'test.pdf';assert pdf_state(p) is None
        p.write_bytes(b'%PDF-1.7\n%%EOF\n');assert pdf_state(p)[1:]==(True,True)
        p.write_bytes(b'%PDF-1.7\npartial');assert pdf_state(p)[1:]==(True,False)
        p.write_bytes(b'html');assert pdf_state(p)[1:]==(False,False)
    rows=[(5,'Edit',123,(),True,True),(6,'Edit',124,(),True,True),(7,'Button',1,(),True,True)]
    assert select_controls(rows)==([],[7])
    assert manual_edit(rows,6)==6
    assert manual_edit(rows,7) is None
    assert manual_edit([(5,'Edit',123,(),False,True)],5) is None
    assert manual_edit([(5,'Edit',123,(),True,False)],5) is None
    assert native_edit_class('RichEdit20W') and not native_edit_class('DirectUIHWND')
    assert safe_class('DirectUIHWND')=='DIRECTUI' and safe_class('unrecognized')=='OTHER'
    print('16 basic checks passed')

if __name__=='__main__':
    if '--self-test' in sys.argv:self_test()
    else:
        if sys.platform!='win32':raise SystemExit('Windows only')
        root=tk.Tk();SaveApp(root,SaveAPI());root.mainloop()
