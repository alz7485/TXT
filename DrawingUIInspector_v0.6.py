# -*- coding: utf-8 -*-
"""Drawing UI Inspector v0.6: targeted save-shortcut experiment, Windows only.
No network, no global input injection, no file saving, no automatic dialog actions.
"""
import os, sys, time, ctypes as c
from ctypes import wintypes as w
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

VERSION = '0.6'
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
    def post(self,h):
        results=[]; pressed=[]
        try:
            for vk,up in KEYS:
                if not self.u.IsWindow(h):break
                scan=self.u.MapVirtualKeyW(vk,0); lp=key_lparam(scan,up)
                c.set_last_error(0)
                ok=bool(self.u.PostMessageW(h,0x101 if up else 0x100,vk,lp)); err=0 if ok else c.get_last_error()
                results.append((ok,err))
                if ok and not up:pressed.append(vk)
                if ok and up and vk in pressed:pressed.remove(vk)
                if not ok:break
        finally:
            for vk in reversed(pressed):
                self.u.PostMessageW(h,0x101,vk,key_lparam(self.u.MapVirtualKeyW(vk,0),True))
        return results

class App:
    def __init__(self,root,api):
        self.root=root;self.api=api;self.targets={};self.identity=None;self.title=None;self.busy=False;self.logs=[];self.serial=0
        root.title('Drawing UI Inspector v0.6 - 保存キー試験');root.geometry('820x540')
        f=ttk.Frame(root,padding=12);f.pack(fill='both',expand=True)
        ttk.Label(f,text='Ctrl + Shift + S 直接送信試験',font=('',15,'bold')).pack(anchor='w')
        ttk.Label(f,text='保存済みではなく、保存ダイアログが開くかだけを試します。実際の保存はしません。',wraplength=780).pack(anchor='w',pady=6)
        bar=ttk.Frame(f);bar.pack(fill='x')
        ttk.Button(bar,text='5秒後にPDF対象取得',command=self.capture).pack(side='left')
        self.status=tk.StringVar(value='PDFを表示して対象取得してください');ttk.Label(bar,textvariable=self.status).pack(side='left',padx=10)
        r=ttk.Frame(f);r.pack(fill='x',pady=8)
        ttk.Label(r,text='送信先').pack(side='left');self.choice=tk.StringVar(value='FOCUS');ttk.Combobox(r,textvariable=self.choice,values=('FOCUS','HIT','ROOT'),state='readonly',width=10).pack(side='left',padx=5)
        ttk.Label(r,text='試験状態').pack(side='left',padx=(15,0));self.mode=tk.StringVar(value='BACK');ttk.Combobox(r,textvariable=self.mode,values=('FRONT','BACK','MIN'),state='readonly',width=10).pack(side='left',padx=5)
        ttk.Button(r,text='5秒後に1回だけ送信',command=self.arm).pack(side='left',padx=10);ttk.Button(r,text='中止',command=self.cancel).pack(side='left')
        ttk.Label(f,text='FOCUS=PDFをクリックした際のフォーカス先 / HIT=取得時のマウス直下 / ROOT=Edge本体',wraplength=780).pack(anchor='w')
        self.logbox=tk.Text(f,wrap='word',height=17,state='disabled');self.logbox.pack(fill='both',expand=True,pady=8)
        b=ttk.Frame(f);b.pack(fill='x');ttk.Button(b,text='ログコピー',command=self.copy).pack(side='left');ttk.Button(b,text='TXT保存',command=self.save).pack(side='left',padx=5)
        ttk.Label(b,text='URL・図番・ファイル名・ウィンドウタイトルは記録しません').pack(side='right')
        self.log('START v'+VERSION)
    def log(self,s):
        line=time.strftime('%H:%M:%S')+' '+s+'\n';self.logs.append(line);self.logbox.configure(state='normal');self.logbox.insert('end',line);self.logbox.see('end');self.logbox.configure(state='disabled')
    def copy(self):self.root.clipboard_clear();self.root.clipboard_append(''.join(self.logs))
    def save(self):
        p=filedialog.asksaveasfilename(defaultextension='.txt',initialfile='DrawingUIInspector_v06_log.txt',filetypes=[('Text','*.txt')])
        if p:
            try:
                with open(p,'w',encoding='utf-8-sig') as f:f.writelines(self.logs)
            except OSError:messagebox.showerror('ログ','保存できませんでした')
    def cancel(self):
        self.serial+=1;self.busy=False;self.status.set('中止（送信済みの操作は取り消せません）');self.log('CANCEL')
    def later(self,ms,fn):
        tag=self.serial
        self.root.after(ms,lambda:fn() if self.serial==tag else None)
    def capture(self):
        if self.busy:return
        self.busy=True;self.serial+=1;self.identity=None;self.targets={};self.status.set('5秒以内にEdgeのPDF中央をクリックし、カーソルを置いてください')
        self.later(5000,self.capture_now)
    def capture_now(self):
        a=self.api;self.busy=False;h=a.u.GetForegroundWindow()
        if not h or a.exe(h) not in ALLOWED or a.exe(h)!='msedge.exe':
            self.log('CAPTURE_FAILED / Edgeが前面にありません');self.status.set('Edgeを前面にして再取得');return
        self.identity=a.ident(h);self.title=a.title(h)
        for name,k in [('ROOT',h),('FOCUS',a.focused(h)),('HIT',a.hit(h))]:
            if k and a.belongs(h,k) and a.exe(k) in ALLOWED:self.targets[name]=a.ident(k)
        self.log('CAPTURE_OK '+ ' '.join(n+'='+('1' if n in self.targets else '0') for n in ('ROOT','FOCUS','HIT')))
        self.status.set('対象取得完了。同じPDFのまま試験してください')
    def validate(self,name):
        a=self.api
        if not self.identity or name not in self.targets:return None
        root=self.identity[0];dest=self.targets[name][0]
        if a.ident(root)!=self.identity or a.ident(dest)!=self.targets[name] or not a.belongs(root,dest):return None
        if a.title(root)!=self.title:return None
        return root,dest
    def arm(self):
        if self.busy:return
        name=self.choice.get();mode=self.mode.get()
        if not self.validate(name):self.log('ABORT TARGET_CHANGED_OR_UNAVAILABLE');self.status.set('PDF対象を再取得してください');return
        if not messagebox.askokcancel('1回だけ送信','PDFが読み込み済みであることを確認してください。\n5秒以内に指定状態（'+mode+'）にしてください。\n保存ダイアログが出たら手動でキャンセルしてください。'):return
        self.serial+=1;self.busy=True;self.status.set('5秒後に '+mode+' / '+name+' へ送信');self.later(5000,lambda:self.send(name,mode))
    def send(self,name,mode):
        a=self.api;pair=self.validate(name)
        if not pair:self.finish('ABORT TARGET_CHANGED');return
        root,dest=pair;actual=a.state(root)
        if mode!=actual:self.finish('ABORT EXPECTED='+mode+' ACTUAL='+actual);return
        if any(a.u.GetAsyncKeyState(k)&0x8000 for k in (0x10,0x11,0x12,0x5b,0x5c,0x53)):
            self.finish('ABORT KEY_HELD');return
        baseline=a.dialogs(root)
        if any(owned or title for title,owned in baseline.values()):self.finish('ABORT EXISTING_DIALOG');return
        self.log('TEST state='+actual+' target='+name)
        results=a.post(dest);ok=sum(x[0] for x in results)
        self.log('POST accepted='+str(ok)+'/6 errors='+str([err for good,err in results if not good]))
        self.status.set('保存ダイアログを最大10秒監視中');deadline=time.monotonic()+10
        def poll():
            if not a.u.IsWindow(root):self.finish('RESULT TARGET_GONE');return
            current=a.dialogs(root)
            matches=[(title,owned) for h,(title,owned) in current.items() if h not in baseline]
            if any(t and o for t,o in matches):self.finish('RESULT SAVE_DIALOG_OWNED');return
            if any(t for t,o in matches):self.finish('RESULT SAVE_DIALOG_CANDIDATE');return
            if any(o for t,o in matches):self.finish('RESULT OWNED_DIALOG_CANDIDATE');return
            if time.monotonic()>=deadline:self.finish('RESULT NO_DIALOG_DETECTED');return
            self.later(200,poll)
        poll()
    def finish(self,s):self.busy=False;self.log(s);self.status.set(s)

def main():
    if sys.platform!='win32':raise SystemExit('Windows only')
    root=tk.Tk();App(root,API());root.mainloop()

if __name__=='__main__':
    if '--self-test' in sys.argv:
        assert key_lparam(0x1f,False)==0x001f0001
        assert key_lparam(0x1f,True)==0xc01f0001
        assert save_title('名前を付けて保存') and save_title('Save As') and not save_title('印刷')
        assert len(KEYS)==6 and KEYS[-1]==(0x11,True)
        print('4 checks passed')
    else:main()
