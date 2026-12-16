# -*- coding: utf-8 -*-
"""Drawing UI Inspector 0.5 — Windows, Python 3.11+, standard library only.
Read-only local observation. No URLs, file paths, raw UI labels or screen capture in output.
"""
import sys, os, time, json, threading, queue, subprocess, hashlib, secrets, re
from collections import Counter
VERSION = '0.5'
TYPES = {50000:'Button',50005:'Hyperlink',50018:'Tab',50019:'TabItem',50021:'ToolBar',50025:'Custom',50030:'Document',50032:'Window',50033:'Pane',50035:'HeaderItem',50011:'MenuItem',50004:'Edit'}
SCAN_TYPES = (50019,50030,50021,50000,50031,50011)
TYPES.update({50001:'Calendar',50002:'CheckBox',50003:'ComboBox',50006:'Image',50007:'ListItem',50008:'List',50009:'Menu',50010:'MenuBar',50012:'ProgressBar',50013:'RadioButton',50014:'ScrollBar',50015:'Slider',50016:'Spinner',50017:'StatusBar',50020:'Text',50022:'ToolTip',50023:'Tree',50024:'TreeItem',50026:'Group',50027:'Thumb',50028:'DataGrid',50029:'DataItem',50031:'SplitButton',50034:'Header',50036:'Table',50037:'TitleBar',50038:'Separator'})

def label_kind(s):
    s = s.strip().casefold().replace('&','')
    if re.match(r'^(名前を付けて保存|名前をつけて保存|別名で保存|save as)(?:\s|$|[（(:…])',s): return 'SAVE_AS'
    if re.match(r'^(保存|ファイルを保存|コピーを保存|save|save a copy|save file|download|ダウンロード)(?:\s*\(|\s*（|\s*…|\s*\.\.\.|\s*$)',s): return 'SAVE'
    if s in ('印刷','print','印刷する'): return 'PRINT'
    if s in ('キャンセル','cancel'): return 'CANCEL'
    return 'OTHER'


def process_kind(name):
    if name == 'msedge.exe': return 'EDGE'
    if name == 'iexplore.exe': return 'IE'
    if name in ('acrord32.exe','acrobat.exe','acrocef.exe','rdrcef.exe'): return 'PDF'
    if name in ('wfica32.exe','wfica64.exe','wfcrun32.exe','cdviewer.exe','receiver.exe','selfservice.exe','ctxgfx.exe'): return 'CITRIX'
    if name in ('mstsc.exe','msrdc.exe'): return 'REMOTE'
    if name in ('python.exe','pythonw.exe'): return 'PYTHON'
    if name == 'unknown': return 'UNKNOWN'
    return 'OTHER'

def class_kind(name):
    n=name.casefold()
    if n.startswith('chrome_widgetwin_'): return 'CHROME_WIDGET'
    if n in ('ieframe','tabwindowclass','internet explorer_server'): return 'IE_CLASS'
    if n == '#32770': return 'DIALOG_CLASS'
    if n.startswith(('acro','avpageview')): return 'PDF_CLASS'
    if n.startswith(('ica','citrix','wfcrun','wfica')): return 'CITRIX_CLASS'
    return 'OTHER_CLASS'

def candidate_kind(proc, cls, label, edge_title=False, related=False):
    if label == 'SAVE_AS': return 'SAVE_DIALOG'
    if cls == 'DIALOG_CLASS' and (proc in ('EDGE','IE','PDF') or related): return 'DIALOG'
    if proc == 'EDGE': return 'EDGE'
    if proc == 'IE' or cls == 'IE_CLASS': return 'IE_CANDIDATE'
    if proc == 'PDF' or cls == 'PDF_CLASS': return 'PDF_CANDIDATE'
    if edge_title and cls == 'CHROME_WIDGET': return 'EDGE_CANDIDATE'
    if proc == 'CITRIX' or cls == 'CITRIX_CLASS' or proc == 'REMOTE': return 'REMOTE_CANDIDATE'
    if cls == 'CHROME_WIDGET' and proc == 'UNKNOWN': return 'BROWSER_CANDIDATE'
    return None

class Anon:
    def __init__(self):
        key=os.environ.get('DRAWING_UI_ANON_KEY')
        self.key=bytes.fromhex(key) if key else secrets.token_bytes(32)
    def token(self, data):
        return hashlib.blake2b(repr(data).encode('utf-8','replace'),key=self.key,digest_size=6).hexdigest()

class WinProbe:
    def __init__(self):
        import ctypes as c
        from ctypes import wintypes as w
        import uuid
        self.c,self.w=c,w; self.uuid=uuid; self.anon=Anon(); self.p=c.c_void_p; self.i=c.c_int32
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
        for typ in SCAN_TYPES:
            v=Variant(); v.vt=3; v.data.lVal=typ
            self.conditions[typ]=self.out(self.auto,23,(self.i,Variant),(30003,v))
            if not self.conditions[typ]: raise RuntimeError('UIA_CONDITION')
        self.proc_cache={}
        self.target=None
        self.gui_pid=int(os.environ.get('DRAWING_UI_GUI_PID',os.getppid()))
        self.listed={}
        self.known_related=set()
        self.baseline=set()
        self.walker=self.out(self.auto,16)
        self.acc=c.WinDLL('oleacc')
        bind(self.acc,'AccessibleObjectFromPoint',self.i,w.POINT,c.POINTER(self.p),c.POINTER(Variant))
        bind(self.a,'VariantClear',self.i,c.POINTER(Variant))
        if not self.walker: raise RuntimeError('UIA_WALKER')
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
    def proc(self,pid):
        if pid in self.proc_cache: return self.proc_cache[pid]
        h=self.k.OpenProcess(0x1000,False,pid); n='unknown'
        if h:
            try:
                buf=self.c.create_unicode_buffer(32768); size=self.w.DWORD(len(buf))
                if self.k.QueryFullProcessImageNameW(h,0,buf,self.c.byref(size)): n=os.path.basename(buf.value).lower()
            finally: self.k.CloseHandle(h)
        self.proc_cache[pid]=n; return n
    def winstr(self,h,method):
        b=self.c.create_unicode_buffer(512); getattr(self.u,method)(h,b,len(b)); return b.value
    def metadata(self,h):
        if not h: return {'process':'UNKNOWN','class':'OTHER_CLASS'}
        pid=self.w.DWORD(); self.u.GetWindowThreadProcessId(h,self.c.byref(pid))
        return {'process':process_kind(self.proc(pid.value)), 'class':class_kind(self.winstr(h,'GetClassNameW'))}
    def pid(self,h):
        p=self.w.DWORD(); self.u.GetWindowThreadProcessId(h,self.c.byref(p)); return p.value
    def session(self,pid):
        v=self.w.DWORD(); return v.value if self.k.ProcessIdToSessionId(pid,self.c.byref(v)) else None
    def local_meta(self,h):
        if not h: return {}
        pid=self.pid(h)
        return {'exe':self.proc(pid),'class':self.winstr(h,'GetClassNameW'),
                'session':self.session(pid),'tool_session':self.session(os.getpid())}
    def own(self,h):
        return self.pid(h) in (os.getpid(),self.gui_pid)
    def window_list(self):
        self.proc_cache.clear(); self.listed={}; rows=[]
        @self.cb
        def cb(h,_):
            if not self.u.IsWindowVisible(h) or self.own(h): return True
            pid=self.pid(h); key=self.anon.token((h,pid)); self.listed[key]=(h,pid)
            rows.append({'key':key,'pid':pid,'title':self.winstr(h,'GetWindowTextW'),
                         **self.local_meta(h),'minimized':bool(self.u.IsIconic(h))})
            return True
        self.u.EnumWindows(cb,0)
        rows.sort(key=lambda r:(r['exe'] not in ('msedge.exe','iexplore.exe','acrord32.exe','acrobat.exe'),not bool(r['title']),r['exe']))
        return rows
    def register(self,root,hit=None,expected_pid=None):
        if not root or not self.u.IsWindow(root) or self.own(root): return {'error':'SELECT_OTHER_WINDOW'}
        pid=self.pid(root)
        if not pid or (expected_pid is not None and pid!=expected_pid): return {'error':'WINDOW_CHANGED'}
        hit=hit or root
        self.target=(root,pid); self.known_related=set(); self.baseline=set()
        @self.cb
        def cb(w,_):
            self.baseline.add(w); return True
        self.u.EnumWindows(cb,0)
        return {'target':self.anon.token(root),'hit':self.metadata(hit),'root':self.metadata(root),
                'same_session':self.session(pid)==self.session(os.getpid()) if self.session(pid) is not None and self.session(os.getpid()) is not None else None,
                'local_only':{'hit':self.local_meta(hit),'root':self.local_meta(root)},
                'restore_private':[int(root),pid]}
    def target_from_list(self,key):
        self.proc_cache.clear(); selected=self.listed.get(key)
        if not selected: return {'error':'LIST_EXPIRED'}
        return self.register(selected[0],expected_pid=selected[1])
    def target_from_point(self):
        self.proc_cache.clear(); pt=self.w.POINT()
        if not self.u.GetCursorPos(self.c.byref(pt)): return {'error':'NO_CURSOR'}
        h=self.u.WindowFromPoint(pt); root=self.u.GetAncestor(h,2) if h else None
        if not h or self.own(h): return {'error':'SELECT_OTHER_WINDOW'}
        return self.register(root or h,h)
    def native_children(self,h):
        counts=Counter(); kinds=Counter(); total=0
        @self.cb
        def cb(ch,_):
            nonlocal total
            total+=1; cl=self.winstr(ch,'GetClassNameW')
            counts[class_kind(cl)]+=1; kinds[process_kind(self.proc(self.pid(ch)))]+=1
            return total<300
        self.u.EnumChildWindows(h,cb,0)
        return {'total':total,'classes':dict(counts),'processes':dict(kinds),'limited':total>=300}
    def deep(self):
        if not self.target: return {'error':'NO_TARGET'}
        h,pid=self.target
        if not self.u.IsWindow(h) or self.pid(h)!=pid: return {'error':'TARGET_GONE'}
        native=self.native_children(h)
        root=self.out(self.auto,6,(self.w.HWND,),(h,))
        if not root: return {'native':native,'error':'NO_ROOT'}
        counts=Counter(); examples=[]; pending=[(root,0)]; n=0; limited=False
        try:
            while pending and n<240:
                e,depth=pending.pop(0)
                try:
                    typ=self.number(e,21); name=self.string(e,23); kind=label_kind(name); n+=1
                    counts[TYPES.get(typ,'Other')]+=1
                    if (kind!='OTHER' or typ in (50000,50031,50019,50030,50021)) and len(examples)<60:
                        examples.append(self.element(e,typ,True))
                    if depth>=14:
                        limited=True; continue
                    ch=self.out(self.walker,4,(self.p,),(e,))
                    while ch:
                        if n+len(pending)>=240:
                            self.release(ch); limited=True; break
                        pending.append((ch,depth+1))
                        ch=self.out(self.walker,6,(self.p,),(ch,))
                finally: self.release(e)
            limited=limited or bool(pending)
        finally:
            for e,_ in pending: self.release(e)
        return {'native':native,'nodes':n,'types':dict(counts),'limited':limited,'elements':examples}
    def windows(self):
        rows=[]
        @self.cb
        def cb(h,_):
            if not self.u.IsWindowVisible(h): return True
            pid=self.w.DWORD(); self.u.GetWindowThreadProcessId(h,self.c.byref(pid))
            rows.append((h,pid.value,self.winstr(h,'GetClassNameW'),self.u.GetWindow(h,4)))
            return True
        self.proc_cache.clear(); self.u.EnumWindows(cb,0)
        owners={r[0] for r in rows if process_kind(self.proc(r[1])) in ('EDGE','IE','PDF')}
        selected=[]; counts=Counter(); fg=self.u.GetForegroundWindow()
        for h,pid,cl,owner in rows:
            if pid in (os.getpid(),self.gui_pid): continue
            proc=process_kind(self.proc(pid)); cls=class_kind(cl); raw=self.winstr(h,'GetWindowTextW')
            counts[proc]+=1
            kind=candidate_kind(proc,cls,label_kind(raw),'microsoft edge' in raw.casefold(),owner in owners)
            if self.target:
                th,tp=self.target
                if h==th and pid==tp: kind='TARGET'
                elif owner==th or owner in self.known_related: kind='RELATED'
                elif h in self.known_related or (pid==tp and h not in self.baseline): kind='RELATED'
                else: kind=None
                if kind=='RELATED': self.known_related.add(h)
            if kind: selected.append((h,kind,proc,cls))
        # Prioritize the active window and any Save As dialogs; cap UIA work.
        selected.sort(key=lambda r:(r[1]!='TARGET',r[0]!=fg,r[1]!='SAVE_DIALOG'))
        inventory={'visible':sum(counts.values()),'categories':dict(sorted(counts.items())), 'foreground':self.metadata(fg), 'candidates':len(selected),'scan_limit':max(0,len(selected)-12),'manual_target':bool(self.target),'target_alive':bool(self.target and self.u.IsWindow(self.target[0]) and self.pid(self.target[0])==self.target[1])}
        return selected[:12],inventory
    def element(self,e,typ,detail=False):
        name=self.string(e,23); kind=label_kind(name); rt=self.runtime(e)
        data={'id':self.anon.token(rt if rt is not None else (typ,name,self.string(e,29))), 'type':TYPES.get(typ,'Other'), 'name_id':self.anon.token(name), 'kind':kind,'enabled':self.number(e,28),'offscreen':self.number(e,38)}
        if typ==50019: # SelectionItem pattern and selected property
            p=self.out(e,16,(self.i,),(10010,))
            try: data['selected']=self.number(p,6) if p else None
            finally: self.release(p)
        if detail or kind in ('SAVE','SAVE_AS','PRINT'):
            data['invoke']=self.pattern(e,10000)
            lp=self.out(e,16,(self.i,),(10018,))
            try:
                data['legacy']=bool(lp)
                if lp:
                    data['legacy_role']=self.number(lp,10)
                    flags=self.number(lp,11)
                    data['legacy_state']=hex(flags & 0xffffffff) if flags is not None else None
                    # Record only presence, not potentially sensitive provider strings.
                    data['legacy_action']=bool(self.string(lp,15))
            finally: self.release(lp)
        return data
    def scan(self,h):
        root=self.out(self.auto,6,(self.w.HWND,),(h,)); result=[]; limits=[]
        if not root: return result,['ROOT']
        try:
            for typ in SCAN_TYPES:
                arr=self.out(root,6,(self.i,self.p),(4,self.conditions[typ]))
                if not arr: limits.append(TYPES[typ]+'_ERROR'); continue
                try:
                    n=self.number(arr,3)
                    if n is None: limits.append(TYPES[typ]+'_ERROR'); continue
                    cap=180 if typ in (50000,50031,50011) else 80
                    if n>cap: limits.append(TYPES[typ]+'_LIMIT')
                    for i in range(min(n,cap)):
                        e=self.out(arr,4,(self.i,),(i,))
                        if not e: continue
                        try:
                            # Do not retain noncandidate button labels or identifiers.
                            if typ in (50000,50031,50011) and label_kind(self.string(e,23))=='OTHER': continue
                            result.append(self.element(e,typ))
                        finally: self.release(e)
                finally: self.release(arr)
        finally: self.release(root)
        return result,limits
    def snapshot(self,native_only=False):
        candidates,inventory=self.windows(); fg=self.u.GetForegroundWindow(); result=[]
        for h,kind,proc,cls in candidates:
            minimized=bool(self.u.IsIconic(h)); raw=self.winstr(h,'GetWindowTextW')
            # Remote client is only an environment clue, not a local browser.
            if kind=='REMOTE_CANDIDATE': elements,limits=[],['REMOTE_SURFACE']
            elif minimized: elements,limits=[],['MIN_NATIVE_ONLY']
            elif native_only: elements,limits=[],['RECOVERY_NATIVE_ONLY']
            else: elements,limits=self.scan(h)
            result.append({'window':self.anon.token(h),'kind':kind,'process':proc,'class':cls,'title_id':self.anon.token(raw),'minimized':minimized,'foreground':h==fg,'elements':elements,'limits':limits})
        return result,inventory
    def msaa_point(self,pt):
        acc=self.p(); child=self.Variant()
        hr=self.acc.AccessibleObjectFromPoint(pt,self.c.byref(acc),self.c.byref(child))
        try:
            if hr<0 or not acc: return {'available':False}
            result={'available':True}
            for label,index in [('name_kind',10),('default_action',20)]:
                out=self.out(acc,index,(self.Variant,),(child,))
                try:
                    val=self.c.wstring_at(out) if out else ''
                    result[label]=label_kind(val) if label=='name_kind' else bool(val)
                finally:
                    if out: self.a.SysFreeString(out)
            for label,index in [('role',13),('state',14)]:
                v=self.Variant()
                try:
                    hr=self.call(acc,index,(self.Variant,self.c.POINTER(self.Variant)),(child,self.c.byref(v)))
                    result[label]=v.data.lVal if hr>=0 and v.vt==3 else None
                finally: self.a.VariantClear(self.c.byref(v))
            return result
        finally:
            self.a.VariantClear(self.c.byref(child)); self.release(acc)
    def point(self):
        self.proc_cache.clear()
        pt=self.w.POINT(); self.u.GetCursorPos(self.c.byref(pt))
        hwnd=self.u.WindowFromPoint(pt); root=self.u.GetAncestor(hwnd,2) if hwnd else None
        if not hwnd or self.own(hwnd) or self.own(root or hwnd): return {'error':'SELECT_OTHER_WINDOW'}
        meta={'hit':self.metadata(hwnd),'root':self.metadata(root or hwnd),'local_only':{'hit':self.local_meta(hwnd),'root':self.local_meta(root or hwnd)}}
        e=self.out(self.auto,7,(self.w.POINT,),(pt,))
        if not e: return {**meta,'error':'NO_ELEMENT'}
        try:
            item=self.element(e,self.number(e,21),True)
            parent=self.out(self.walker,3,(self.p,),(e,))
            try:
                if parent: item['parent_type']=TYPES.get(self.number(parent,21),'Other')
            finally: self.release(parent)
            child=self.out(self.walker,4,(self.p,),(e,))
            try: item['has_child']=bool(child)
            finally: self.release(child)
            return {**meta,**item}
        finally: self.release(e)

def worker():
    def send(d): print(json.dumps(d,ensure_ascii=True),flush=True)
    try: p=WinProbe(); send({'ready':True})
    except Exception as e: send({'fatal':type(e).__name__}); return
    for line in sys.stdin:
        try:
            cmd=line.strip()
            if cmd=='point': send({'point':p.point()})
            elif cmd=='target': send({'target':p.target_from_point()})
            elif cmd=='list': send({'window_list':p.window_list()})
            elif cmd.startswith('select '): send({'target':p.target_from_list(cmd[7:])})
            elif cmd=='deep': send({'deep':p.deep()})
            elif cmd=='native':
                _,inventory=p.windows(); send({'native':inventory})
            elif cmd in ('scan','scan_native'):
                rows,inventory=p.snapshot(cmd=='scan_native'); send({'snapshot':rows,'inventory':inventory})
            elif cmd.startswith('restore '):
                h,pid=map(int,cmd.split()[1:]); send({'restored':p.register(h,expected_pid=pid)})
            elif cmd=='msaa':
                pt=p.w.POINT(); p.u.GetCursorPos(p.c.byref(pt)); send({'msaa':p.msaa_point(pt)})
            elif cmd=='quit': break
        except Exception as e: send({'error':type(e).__name__})

def format_snapshot(rows,inventory=None):
    lines=[]
    if inventory is not None:
        lines.append('WINDOWS visible='+str(inventory['visible'])+' candidates='+str(inventory['candidates'])+' limit='+str(inventory['scan_limit'])+' '+ ' '.join(k+'='+str(v) for k,v in inventory['categories'].items()))
        lines.append('FOREGROUND '+inventory['foreground']['process']+' '+inventory['foreground']['class'])
    if inventory and inventory.get('manual_target'): lines.append('TARGET alive='+str(int(inventory.get('target_alive',False))))
    if not rows: lines.append('TARGET not found' if inventory and inventory.get('manual_target') else 'EDGE/DIALOG not found / use target selection')
    for w in rows:
        es=w['elements']; state='MIN' if w['minimized'] else ('FRONT' if w['foreground'] else 'BACK')
        counts=Counter(e['type'] for e in es); tabs=[e for e in es if e['type']=='TabItem']; saves=[e for e in es if e['kind'] in ('SAVE','SAVE_AS')]
        native_only=any(x in w['limits'] for x in ('MIN_NATIVE_ONLY','RECOVERY_NATIVE_ONLY','REMOTE_SURFACE'))
        detail='tabs=? docs=? toolbar=? save=? (未調査)' if native_only else f"tabs={len(tabs)} docs={counts['Document']} toolbar={counts['ToolBar']} save={len(saves)}"
        lines.append(f"{w['kind']} W{w['window']} {state} {w.get('process','?')}/{w.get('class','?')} title={w['title_id']} {detail}")
        for e in tabs: lines.append(f"  TAB T{e['id']} name={e['name_id']} selected={e.get('selected')} off={e['offscreen']}")
        for e in saves: lines.append(f"  {e['kind']} {e['type']} enabled={e['enabled']} off={e['offscreen']} invoke={int(e.get('invoke',False))} legacy={int(e.get('legacy',False))} legacy_action={int(e.get('legacy_action',False))}")
        if w['limits']: lines.append('  incomplete: '+','.join(w['limits']))
    return '\n'.join(lines) if lines else 'EDGE/DIALOG not found'

def gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    root=tk.Tk(); root.title('Drawing UI Inspector v'+VERSION); root.geometry('1080x600'); root.minsize(640,400)
    state={'proc':None,'q':None,'running':False,'pending':None,'start':0,'last':None,'next':0,'points':0,'scans':0,'changes':0,'timeouts':0,'point_due':None,'worker_gen':0,'native_due':False,'target_due':None,'deep_due':False,'target_set':False,'local_only':{},'point_local':{},'list_due':False,'select_key':None,'hidden':False,'picker':None}
    logs=[]; status=tk.StringVar(value='停止中'); interval=tk.StringVar(value='0.8')
    bar=ttk.Frame(root,padding=8); bar.pack(fill='x')
    body=ttk.Frame(root,padding=(8,0,8,8)); body.pack(fill='both',expand=True)
    text=tk.Text(body,wrap='none',font=('Consolas',10),state='disabled'); sy=ttk.Scrollbar(body,command=text.yview); sx=ttk.Scrollbar(body,orient='horizontal',command=text.xview); text.configure(yscrollcommand=sy.set,xscrollcommand=sx.set)
    sy.pack(side='right',fill='y'); sx.pack(side='bottom',fill='x'); text.pack(fill='both',expand=True)
    def log(s):
        ts=time.monotonic()-state['start'] if state['start'] else 0
        line=f'[{ts:7.2f}s] {s}\n'; logs.append(line); text.configure(state='normal'); text.insert('end',line); text.see('end'); text.configure(state='disabled')
    def kill():
        p=state['proc']; state['proc']=None; state['pending']=None
        if p:
            try: p.kill(); p.wait(timeout=.4)
            except Exception: pass
            for f in (p.stdin,p.stdout):
                try: f.close()
                except Exception: pass
    def spawn():
        q=queue.Queue(); state['q']=q
        env=dict(os.environ,DRAWING_UI_ANON_KEY=state['anon_key'],DRAWING_UI_GUI_PID=str(os.getpid()))
        args=[sys.executable,'--worker'] if getattr(sys,'frozen',False) else [sys.executable,os.path.abspath(__file__),'--worker']
        p=subprocess.Popen(args,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,encoding='utf-8',bufsize=1,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        state['proc']=p; state['pending']=('init',time.monotonic()); state['worker_gen']+=1
        def reader():
            try:
                for l in p.stdout:
                    try: q.put(json.loads(l))
                    except Exception: q.put({'error':'PROTOCOL'})
            except Exception: pass
            finally: q.put({'eof':True})
        threading.Thread(target=reader,daemon=True).start()
    def start():
        if state['running']: return
        if os.name!='nt': messagebox.showerror('環境','Windows専用です'); return
        try: val=float(interval.get()); assert .3<=val<=5
        except Exception: messagebox.showerror('設定','間隔は0.3〜5秒'); return
        logs.clear(); text.configure(state='normal'); text.delete('1.0','end'); text.configure(state='disabled')
        state.update(running=True,start=time.monotonic(),last=None,scans=0,changes=0,timeouts=0,points=0,point_due=None,worker_gen=0,next=0,interval=val,native_due=True,target_due=None,deep_due=False,target_set=False,local_only={},point_local={},list_due=False,select_key=None,hidden=False,picker=None)
        state.update(anon_key=secrets.token_hex(32),restore_private=None,restore_due=False,recover_until=0,consecutive_timeouts=0,msaa_due=None)
        log('START v'+VERSION+' / read-only / anonymized / interval='+str(val)); status.set('監視開始中')
        try: spawn()
        except Exception as e: log('START_ERROR '+type(e).__name__); stop()
    def restore():
        if state['hidden']:
            state['hidden']=False; root.deiconify()
    def stop():
        if not state['running']: return
        restore()
        if state['picker'] is not None:
            state['picker'].destroy(); state['picker']=None
        state['running']=False; state['point_due']=None; state['target_due']=None; state['deep_due']=False; kill(); log(f"STOP scans={state['scans']} changes={state['changes']} point={state['points']} timeout={state['timeouts']}"); status.set('停止中')
    def mark(tag):
        if state['running']: log('MARK '+tag)
    def hide_for_capture(kind,delay):
        if not state['running'] or state['hidden'] or state['picker'] is not None: return
        state['target_due']=None; state['point_due']=None; state['msaa_due']=None
        state[kind+'_due']=time.monotonic()+delay
        state['hidden']=True
        log(kind.upper()+' scheduled +'+str(delay)+'s / inspector hidden')
        root.withdraw()
    def point(): hide_for_capture('point',3)
    def msaa(): hide_for_capture('msaa',5)
    def select_target(): hide_for_capture('target',5)
    def request_list():
        if not state['running']: status.set('先に監視開始を押してください'); return
        if not state['hidden'] and state['picker'] is None: state['list_due']=True; status.set('一覧取得待ち')
    def show_picker(rows):
        win=tk.Toplevel(root); state['picker']=win; win.title('監視対象を選択（社内表示のみ）'); win.geometry('850x400'); win.transient(root)
        ttk.Label(win,text='Edgeのウィンドウを選択してください。実名・タイトルはログに含めません。').pack(anchor='w',padx=8,pady=8)
        frame=ttk.Frame(win); frame.pack(fill='both',expand=True,padx=8)
        tree=ttk.Treeview(frame,columns=('exe','title','class','session'),show='headings',selectmode='browse')
        for col,txt,width in [('exe','プロセス',130),('title','タイトル',390),('class','クラス',180),('session','セッション',90)]:
            tree.heading(col,text=txt); tree.column(col,width=width)
        scroll=ttk.Scrollbar(frame,command=tree.yview); tree.configure(yscrollcommand=scroll.set); scroll.pack(side='right',fill='y'); tree.pack(fill='both',expand=True)
        for row in rows:
            tree.insert('','end',iid=row['key'],values=(row['exe'],('[最小化] ' if row['minimized'] else '')+row['title'],row['class'],row['session']))
        def dismiss():
            state['picker']=None; win.destroy()
        def choose(event=None):
            sel=tree.selection()
            if not sel: return
            state['select_key']=sel[0]; dismiss()
        def refresh(): dismiss(); request_list()
        buttons=ttk.Frame(win,padding=8); buttons.pack(fill='x')
        ttk.Button(buttons,text='選択した対象を登録',command=choose).pack(side='left')
        ttk.Button(buttons,text='更新',command=refresh).pack(side='left',padx=6)
        ttk.Button(buttons,text='キャンセル',command=dismiss).pack(side='right')
        tree.bind('<Double-1>',choose); win.protocol('WM_DELETE_WINDOW',dismiss)
        if rows: tree.selection_set(rows[0]['key'])
    def deep():
        if state['running'] and state['target_set']:
            state['deep_due']=True; log('DEEP scheduled'); status.set('詳細調査待ち')
        else: status.set('先に監視対象を指定してください')
    def show_local():
        d=state['local_only'] or state['point_local']
        if not d: status.set('対象指定または要素取得を先に実行'); return
        lines=['社内画面表示専用（匿名ログには出力しません）', '登録対象の情報を優先表示（要素取得で上書きしません）']
        for k,v in d.items():
            lines.append(k+': '+str(v.get('exe','?'))+' / '+str(v.get('class','?'))+' / session='+str(v.get('session'))+' / tool_session='+str(v.get('tool_session')))
        messagebox.showinfo('ローカル識別情報','\n'.join(lines))
    def native():
        if state['running']: state['native_due']=True; log('NATIVE scheduled')
    def copy(): root.clipboard_clear(); root.clipboard_append(''.join(logs)); status.set('匿名ログをコピーしました')
    def save():
        path=filedialog.asksaveasfilename(defaultextension='.txt',filetypes=[('Text','*.txt')],initialfile='DrawingUIInspector_log.txt')
        if path:
            try:
                with open(path,'w',encoding='utf-8-sig') as f: f.writelines(logs)
                status.set('匿名ログを保存しました')
            except OSError: messagebox.showerror('保存','保存できませんでした')
    def tick():
        try:
            if state['running']:
                q=state['q']; now=time.monotonic()
                if q:
                    while True:
                        try: d=q.get_nowait()
                        except queue.Empty: break
                        completed=state['pending'][0] if state['pending'] else ''
                        state['pending']=None
                        if 'ready' in d:
                            log('UIA_READY'); status.set('監視中')
                            state['restore_due']=bool(state['restore_private']) and state['target_set']
                        elif 'restored' in d:
                            e=d['restored']; e.pop('local_only',None); e.pop('restore_private',None)
                            if 'target' in e:
                                log('TARGET_RESTORED'); state['last']=None
                            else:
                                state['target_set']=False; state['restore_private']=None; log('TARGET_RESTORE_FAILED / 再指定してください')
                        elif 'snapshot' in d:
                            state['scans']+=1
                            if completed=='scan': state['consecutive_timeouts']=0
                            s=format_snapshot(d['snapshot'],d.get('inventory'))
                            if s!=state['last']: log('CHANGE\n'+s); state['last']=s; state['changes']+=1
                            state['next']=now+state['interval']; status.set('監視中 / '+str(state['scans'])+'回')
                        elif 'native' in d:
                            inv=d['native']; log('NATIVE '+json.dumps(inv,ensure_ascii=True,sort_keys=True)); status.set('ウィンドウ検出完了')
                        elif 'window_list' in d:
                            log('WINDOW_LIST count='+str(len(d['window_list']))); show_picker(d['window_list'])
                        elif 'target' in d:
                            restore(); e=d['target']; local=e.pop('local_only',{})
                            private=e.pop('restore_private',None)
                            if 'target' in e:
                                state['local_only']=local; state['restore_private']=private
                            state['target_set']=state['target_set'] or 'target' in e
                            state['last']=None; log('TARGET '+json.dumps(e,ensure_ascii=True)); status.set('監視対象登録完了' if 'target' in e else '対象指定失敗（既存対象は維持）')
                        elif 'deep' in d:
                            e=d['deep']; log('DEEP '+json.dumps({k:v for k,v in e.items() if k!='elements'},ensure_ascii=True))
                            for item in e.get('elements',[]): log('ELEMENT '+json.dumps(item,ensure_ascii=True))
                            status.set('詳細調査完了')
                        elif 'msaa' in d:
                            restore(); log('MSAA_POINT '+json.dumps(d['msaa'],ensure_ascii=True)); status.set('MSAA取得完了')
                        elif 'point' in d:
                            restore(); state['points']+=1; e=d['point']; state['point_local']=e.pop('local_only',{}); log('POINT '+json.dumps(e,ensure_ascii=True)); status.set('カーソル直下取得完了')
                        else:
                            log('WORKER_ERROR '+str(d.get('fatal',d.get('error','EOF')))); stop(); break
                if state['running'] and state['pending'] and now-state['pending'][1]>(25 if state['pending'][0]=='deep' else 12):
                    restore(); state['target_due']=None; state['point_due']=None; state['msaa_due']=None
                    state['timeouts']+=1; state['consecutive_timeouts']+=1; log('TIMEOUT '+state['pending'][0].split()[0]+' / observation gap'); kill()
                    if state['consecutive_timeouts']>=3:
                        log('連続タイムアウト / 安全停止'); stop()
                    else:
                        state['last']=None; state['recover_until']=now+8; log('RECOVERY / 8秒間はウィンドウ状態のみ確認'); spawn()
                if state['running'] and not state['pending'] and state['proc']:
                    td=state['target_due']; due=state['point_due']; cmd=None
                    if state['restore_due']:
                        h,pid=state['restore_private']; cmd=f'restore {h} {pid}'; state['restore_due']=False
                    elif state['msaa_due'] is not None:
                        if now>=state['msaa_due']: cmd='msaa'; state['msaa_due']=None
                    elif td is not None:
                        if now>=td: cmd='target'; state['target_due']=None
                    elif due is not None:
                        if now>=due: cmd='point'; state['point_due']=None
                    elif state['select_key'] is not None: cmd='select '+state['select_key']; state['select_key']=None
                    elif state['list_due']: cmd='list'; state['list_due']=False
                    elif state['picker'] is not None: pass
                    elif due is None and state['deep_due']: cmd='deep'; state['deep_due']=False
                    elif due is None and state['native_due']: cmd='native'; state['native_due']=False
                    elif due is None and now>=state['next']: cmd='scan_native' if now<state['recover_until'] else 'scan'
                    if cmd:
                        state['proc'].stdin.write(cmd+'\n'); state['proc'].stdin.flush(); state['pending']=(cmd,now)
        except Exception as e: log('MONITOR_ERROR '+type(e).__name__); stop()
        root.after(100,tick)
    for title,fn in [('監視開始',start),('停止',stop),('一覧から対象指定',request_list),('5秒後に対象指定',select_target),('元リンク操作',lambda:mark('LINK')),('PDF表示済',lambda:mark('PDF_VISIBLE')),('保存ダイアログ',lambda:mark('SAVE_DIALOG')),('3秒後に要素取得',point)]: ttk.Button(bar,text=title,command=fn).pack(side='left',padx=2)
    b2=ttk.Frame(root,padding=(8,0,8,6)); b2.pack(fill='x',before=body)
    ttk.Label(b2,text='監視間隔(秒)').pack(side='left'); ttk.Entry(b2,width=5,textvariable=interval).pack(side='left',padx=4)
    ttk.Button(b2,text='5秒後にMSAA取得',command=msaa).pack(side='left',padx=4)
    ttk.Button(b2,text='詳細調査',command=deep).pack(side='left',padx=4)
    ttk.Button(b2,text='実名確認(社内のみ)',command=show_local).pack(side='left',padx=4)
    ttk.Button(b2,text='ウィンドウ検出',command=native).pack(side='left',padx=4)
    ttk.Button(b2,text='ログコピー',command=copy).pack(side='left',padx=4); ttk.Button(b2,text='TXT保存',command=save).pack(side='left'); ttk.Label(b2,textvariable=status).pack(side='right')
    ttk.Label(root,text='監視のみ。匿名ログにURL・図番・ファイル名・実名は出力しません。MIN=最小化 / BACK=背面 / FRONT=前面',padding=6).pack(side='bottom',fill='x')
    def close(): stop(); root.destroy()
    root.protocol('WM_DELETE_WINDOW',close); root.after(100,tick); root.mainloop()

if __name__=='__main__':
    if '--worker' in sys.argv: worker()
    else: gui()
