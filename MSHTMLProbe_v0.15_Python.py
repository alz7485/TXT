# -*- coding: utf-8 -*-
"""MSHTML Probe v0.15 Python-only, Windows. Local diagnostics and one authorized drawing observation.
Build: python -m PyInstaller --onefile --windowed MSHTMLProbe_v0.15_Python.py
No C# / .NET / pywin32 / comtypes. No policy changes. Opt-in single GET handoff, no automatic retry.
"""
import ctypes as C
import sys, os, time, uuid, threading, faulthandler, re
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit, unquote
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

VERSION = '0.15 Python'
BASE = Path(sys.executable if getattr(sys, 'frozen', False) else __file__).resolve().parent
LOG = BASE / 'startup_diag.txt'
P = C.c_void_p
U32 = C.c_uint32
I32 = C.c_int32
U16 = C.c_uint16
I16 = C.c_int16
HRESULT = I32
VT_EMPTY, VT_I4, VT_BSTR, VT_DISPATCH, VT_ERROR, VT_BOOL, VT_VARIANT = 0,3,8,9,10,11,12
VT_ARRAY, VT_BYREF = 0x2000, 0x4000
S_OK, E_NOINTERFACE, E_NOTIMPL = 0, -2147467262, -2147467263
DISP_E_PARAMNOTFOUND = -2147352572
POPUP_CAPACITY = 3  # blank popup, possible separate POST target, final popup
class GUID(C.Structure):
    _fields_ = [('raw', C.c_ubyte*16)]
    @classmethod
    def make(cls, s): return cls.from_buffer_copy(uuid.UUID(s).bytes_le)
IID_NULL = GUID()
IID_UNKNOWN = GUID.make('00000000-0000-0000-C000-000000000046')
IID_DISPATCH = GUID.make('00020400-0000-0000-C000-000000000046')
IID_CPC = GUID.make('B196B284-BAB4-101A-B69C-00AA00341D07')
IID_EVENTS = GUID.make('34A715A0-6587-11D0-924A-0020AFC7AC4D')
class RECORD(C.Structure):
    _fields_ = [('a', P), ('b', P)]
class VDATA(C.Union):
    _fields_ = [('ptr', P), ('i4', I32), ('boolean', I16), ('i8', C.c_int64), ('record', RECORD)]
class VARIANT(C.Structure):
    _fields_ = [('vt',U16), ('r1',U16), ('r2',U16), ('r3',U16), ('v', VDATA)]
class DISPPARAMS(C.Structure):
    _fields_ = [('rgvarg', C.POINTER(VARIANT)), ('named', C.POINTER(I32)), ('count', U32), ('named_count',U32)]

def hrcheck(hr, label):
    if hr < 0: raise RuntimeError(f'{label} HRESULT=0x{hr & 0xffffffff:08X}')

def deref(v):
    for _ in range(4):
        if v.vt != VT_BYREF|VT_VARIANT or not v.v.ptr: break
        v=C.cast(v.v.ptr, C.POINTER(VARIANT)).contents
    return v

def vstr(v):
    v=deref(v)
    if v.vt == VT_BSTR and v.v.ptr: return C.wstring_at(v.v.ptr)
    if v.vt == (VT_BSTR|VT_BYREF) and v.v.ptr:
        p=C.cast(v.v.ptr,C.POINTER(P))[0]
        return C.wstring_at(p) if p else ''
    return ''

def local_url(url, base):
    if url.lower() == 'about:blank': return True
    if not base: return False
    try:
        a,b=urlsplit(url),urlsplit(base)
        return a.scheme=='http' and a.hostname=='127.0.0.1' and a.port==b.port and not a.username and not a.password
    except ValueError: return False

def web_origin(url):
    try:
        if not url or any(ord(c)<32 or ord(c)==127 for c in url) or '\\' in url: return None
        a=urlsplit(url)
        if a.scheme.lower() not in ('http','https') or not a.hostname or a.username is not None or a.password is not None: return None
        port=a.port
        if port==0: return None
        return (a.scheme.lower(), a.hostname.lower(), port if port is not None else (443 if a.scheme.lower()=='https' else 80))
    except (ValueError, UnicodeError): return None

def origin_display(url):
    origin=web_origin(url)
    if not origin: return None
    scheme,host,port=origin
    # Do not expose paths, queries, fragments, or credentials.
    if any(c.isspace() or c in '/?#@' for c in host): return None
    host='['+host+']' if ':' in host else host
    return scheme+'://'+host+(':'+str(port) if port != (443 if scheme=='https' else 80) else '')

# A controlled, synthetic workload. It contains no drawing-system data.
HTML2='<!doctype html><html><head><title>Stage2</title></head><body><h2>STAGE 2: HTML OK</h2></body></html>'
HTML3='''<!doctype html><html><head><title>Stage3</title></head><body><h2>STAGE 3</h2><form id="f" method="post" action="/post3"><input name="probe" value=""><button type="submit">POST</button></form><script>document.getElementById('f').elements['probe'].value='local-test';document.getElementById('f').submit();</script></body></html>'''
HTML4='''<!doctype html><html><head><title>Stage4</title></head><body><h2>STAGE 4</h2><p>下のボタンでローカルの別窓POSTを試験します。</p><form id="f" method="post" action="/post4"><input name="probe" value=""><button type="button" onclick="go()">ローカル別窓試験</button></form><script>function go(){var w=window.open('','pdfwin');if(!w){return;}var f=document.getElementById('f');f.elements['probe'].value='local-test';f.target='pdfwin';f.submit();}</script></body></html>'''
HTML4B='''<!doctype html><html><head><title>Stage4b</title></head><body><h2>STAGE 4: POST OK</h2><button onclick="window.open('/page3','page3win')">2回目の別窓を開く</button></body></html>'''
HTML4C='<!doctype html><html><head><title>Stage4c</title></head><body><h2>STAGE 4: page3 OK</h2></body></html>'
HTML6A="""<!doctype html><html><body><h2>STAGE 6A: same-window GET</h2><p>Click once, then return to the main window.</p><a href="/localpdf">ローカルGET引継ぎ（同一窓）</a></body></html>"""
HTML6="""<!doctype html><html><body><h2>STAGE 6</h2><button onclick="window.open('/localpdf','_blank')">ローカルGET引継ぎ</button></body></html>"""
LOCAL_PDF=b'%PDF-1.4\n% synthetic local probe payload\n%%EOF\n'
class LocalHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup(); self.connection.settimeout(3)
    def log_message(self,*args): pass
    def html(self, text, status=200):
        b=text.encode('utf-8'); self.send_response(status); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path=='/stage6':
            b=(HTML6A if self.server.local_variant=='6A' else HTML6).encode('utf-8'); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.send_header('Set-Cookie','probe_session='+self.server.cookie+'; Path=/; HttpOnly'); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(b); self.server.trace('LOCAL_SESSION_SET'); return
        if self.path=='/localpdf':
            from http.cookies import SimpleCookie
            try:
                c=SimpleCookie(self.headers.get('Cookie','')); ok='probe_session' in c and c['probe_session'].value==self.server.cookie
            except Exception: ok=False
            with self.server.count_lock:
                self.server.get_count+=1; count=self.server.get_count; self.server.cookie_ok=ok
            self.server.trace('LOCAL_PDF_GET count=%d cookie_ok=%d'%(count,ok))
            if not ok: self.html('Local cookie missing',403); return
            self.send_response(200); self.send_header('Content-Type','application/pdf'); self.send_header('Content-Length',str(len(LOCAL_PDF))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(LOCAL_PDF); return
        page={'/stage2':HTML2,'/stage3':HTML3,'/stage4':HTML4,'/page3':HTML4C}.get(self.path)
        if page is None: self.html('Not found',404); return
        self.server.trace('LOCAL_GET '+self.path[1:]); self.html(page)
        if self.path=='/page3': self.server.page3_ok.set()
    def do_POST(self):
        try:
            n=int(self.headers.get('Content-Length','-1'))
            if not 0<=n<=4096: self.html('Invalid length',400); return
            b=self.rfile.read(n)
            valid=(self.path in ('/post3','/post4') and len(b)==n and parse_qs(b.decode('ascii'),keep_blank_values=True)=={'probe':['local-test']})
        except (ValueError,UnicodeError,OSError): valid=False
        self.server.trace('LOCAL_POST_VALID='+str(int(valid)))
        if valid: self.server.post_ok.set()
        if not valid: self.html('POST INVALID',400); return
        self.html(HTML4B if self.path=='/post4' else '<h2>STAGE 3: POST OK</h2>')

class DirectError(Exception):
    pass

def get_candidate(u,post_vt,post_i4,target,disp_matches):
    return (web_origin(u) is not None and not urlsplit(u).fragment and
            (post_vt in (0,1) or (post_vt==VT_ERROR and post_i4==DISP_E_PARAMNOTFOUND))
            and target in ('','_self','_top','_blank') and disp_matches)

# Only known passive viewer settings can be omitted when handing off an HTTP GET.
# Unknown fragments (including FDF imports or application routes) stay blocked.
_VIEWER_SWITCHES = frozenset(('toolbar','navpanes','scrollbar','statusbar','messages'))
_VIEWER_KEYS = _VIEWER_SWITCHES | {'page','zoom','view','viewrect','pagemode'}
_NUM = r'[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)'

def page_value_class(value, has_equals=True):
    # Values are classified locally; never write the raw value to the log.
    if not has_equals: return 'missing_equals'
    value=unquote(value)
    if any(not c.isprintable() for c in value): return 'nonprintable'
    normalized=value.strip(' ')
    if not normalized: return 'empty'
    if re.fullmatch(r'[0-9]{1,18}',normalized):
        if normalized!=value: return 'numeric_spaces'
        if int(normalized)==0: return 'zero'
        if normalized.startswith('0'): return 'leading_zero'
        return 'positive_integer'
    if re.fullmatch(r'[+-][0-9]{1,18}',normalized): return 'signed_integer'
    if re.fullmatch(r'[0-9]+',normalized): return 'too_many_digits'
    if re.fullmatch(r'[0-9]+[.,][0-9]+',normalized): return 'decimal_or_pair'
    return 'other'

_PAGE_PASSIVE = frozenset(('empty','positive_integer','zero','leading_zero','numeric_spaces','signed_integer'))

def page_fragment_class(u):
    if not web_origin(u): return 'invalid_url'
    items=urlsplit(u).fragment.split('&')
    found=[]
    for item in items:
        key,sep,value=item.partition('=')
        if key.lower()=='page': found.append(page_value_class(value,bool(sep)))
    if not found: return 'none'
    if len(found)>1: return 'multiple_page'
    return found[0]

def fragment_info(u):
    if not web_origin(u): return 'invalid_url', ()
    fragment=urlsplit(u).fragment
    if not fragment: return 'none', ()
    if len(fragment)>1024: return 'too_long', ()
    keys=[]; valid=True; unknown=False
    for item in fragment.split('&'):
        key,sep,value=item.partition('='); key=key.lower()
        if key not in _VIEWER_KEYS:
            unknown=True; keys.append('unknown'); continue
        keys.append(key)
        if key=='page':
            pc=page_value_class(value,bool(sep))
            # Only relax a sole page parameter; mixed settings retain the old strict check.
            if len(fragment.split('&'))==1:
                valid=valid and pc in _PAGE_PASSIVE
            else:
                valid=valid and bool(sep) and bool(re.fullmatch(r'[1-9][0-9]{0,8}',unquote(value)))
            continue
        if not sep or not value: valid=False; continue
        value=unquote(value)
        if key in _VIEWER_SWITCHES: ok=value in ('0','1')
        elif key=='zoom': ok=bool(re.fullmatch(_NUM+r'(?:,'+_NUM+r'){0,2}',value))
        elif key=='viewrect': ok=bool(re.fullmatch(_NUM+r'(?:,'+_NUM+r'){3}',value))
        elif key=='view': ok=bool(re.fullmatch(r'(?:Fit|FitB|FitH|FitV|FitBH|FitBV)(?:,'+_NUM+r')?',value,re.I) or re.fullmatch(r'FitR(?:,'+_NUM+r'){4}',value,re.I))
        elif key=='pagemode': ok=value.lower() in ('none','bookmarks','thumbs')
        else: ok=False
        valid=valid and ok
    return ('unknown' if unknown else ('viewer' if valid else 'invalid_viewer')), tuple(dict.fromkeys(keys))

def drawing_target_class(target):
    if not target: return 'empty'
    if len(target)>256: return 'too_long'
    if any(not c.isprintable() for c in target): return 'nonprintable'
    low=target.lower()
    if low in ('_self','_top','_blank','_parent'): return 'standard'
    if low in ('_search','_media','_content'): return 'legacy_special'
    # The already-verified top-level dispatch determines the actual browser.
    # A printable named target (including a leading underscore) is UI metadata only.
    return 'underscore_name' if target.startswith('_') else 'named'

def drawing_get_checks(u, post_vt, post_i4, target, disp_matches, expected, approved):
    origin=web_origin(u); source_origin=web_origin(expected)
    return {
        'top': bool(disp_matches),
        'empty_post': post_vt in (0,1) or (post_vt==VT_ERROR and post_i4==DISP_E_PARAMNOTFOUND),
        'target_ok': drawing_target_class(target) in ('empty','standard','named','underscore_name'),
        'approved': origin is not None and origin in approved and source_origin in approved,
        'fragment_ok': fragment_info(u)[0] in ('none','viewer'),
    }

def drawing_request_url(u):
    kind,_=fragment_info(u)
    if kind not in ('none','viewer'): raise DirectError('UNSUPPORTED_FRAGMENT')
    # Preserve the entire original path/query; only remove client-side fragment.
    return u.split('#',1)[0]

def local_endpoint_display(u):
    return (origin_display(u) or '')+(urlsplit(u).path or '/') if web_origin(u) else '（未検出）'

def pdf_signature(data):
    return data.startswith(b'%PDF-') and b'%%EOF' in data[-2048:]

def direct_get(url,allowed_origins,trace):
    # Same process as MSHTML. Normal WinINet proxy, authentication and cookie handling.
    # No Cookie export, TLS exceptions, redirect following, or credential injection.
    if web_origin(url) not in allowed_origins or urlsplit(url).fragment:
        raise DirectError('UNAPPROVED_URL')
    w=C.WinDLL('wininet',use_last_error=True); S=C.c_wchar_p
    def api(n,ret,args):
        f=getattr(w,n); f.restype=ret; f.argtypes=args; return f
    op=api('InternetOpenW',P,[S,U32,S,S,U32]); conn=api('InternetConnectW',P,[P,S,U16,S,S,U32,U32,C.c_size_t]); req=api('HttpOpenRequestW',P,[P,S,S,S,S,C.POINTER(S),U32,C.c_size_t]); send=api('HttpSendRequestW',I32,[P,S,U32,P,U32]); query=api('HttpQueryInfoW',I32,[P,U32,P,C.POINTER(U32),C.POINTER(U32)]); read=api('InternetReadFile',I32,[P,P,U32,C.POINTER(U32)]); opt=api('InternetSetOptionW',I32,[P,U32,P,U32]); close=api('InternetCloseHandle',I32,[P]); handles=[]
    def checked(val,name):
        if not val: raise DirectError(name+' error='+str(C.get_last_error()))
        return val
    try:
        h=checked(op('MSHTMLProbe/0.15',0,None,None,0),'InternetOpen'); handles.append(h)
        for k,ms in ((2,15000),(5,15000),(6,60000)):
            v=U32(ms); checked(opt(h,k,C.byref(v),4),'InternetSetOption')
        scheme,host,port=web_origin(url); p=urlsplit(url); obj=(p.path or '/')+('?' + p.query if p.query else '')
        c=checked(conn(h,host,port,None,None,3,0,0),'InternetConnect'); handles.append(c)
        flags=0x80000000|0x04000000|0x00400000|0x00200000|0x00000200
        if scheme=='https': flags|=0x00800000
        accept=(S*3)('application/pdf','*/*',None)
        r=checked(req(c,'GET',obj,None,None,accept,flags,0),'HttpOpenRequest'); handles.append(r)
        trace('DIRECT_GET_SEND_ONCE'); checked(send(r,None,0,None,0),'HttpSendRequest')
        status=U32(); size=U32(4); checked(query(r,19|0x20000000,C.byref(status),C.byref(size),None),'HTTP_STATUS')
        buf=C.create_unicode_buffer(512); size=U32(C.sizeof(buf)); content=''
        if query(r,1,buf,C.byref(size),None): content=buf.value.split(';',1)[0].strip().lower()
        category={'application/pdf':'pdf','application/octet-stream':'octet-stream','text/html':'html'}.get(content,'other_or_missing')
        trace('DIRECT_HTTP status=%d type=%s'%(status.value,category))
        if status.value!=200: raise DirectError('HTTP_STATUS_NOT_200')
        if category not in ('pdf','octet-stream','other_or_missing'): raise DirectError('NOT_PDF_CONTENT_TYPE')
        # Require PDF magic before buffering the response. No HTML or credentials saved.
        data=bytearray(); block=C.create_string_buffer(65536); n=U32(); cap=128*1024*1024
        while True:
            checked(read(r,block,len(block),C.byref(n)),'InternetReadFile')
            if not n.value: break
            data.extend(block.raw[:n.value])
            if len(data)>=5 and not data.startswith(b'%PDF-'): raise DirectError('NOT_PDF_SIGNATURE')
            if len(data)>cap: raise DirectError('PDF_SIZE_LIMIT')
        if not pdf_signature(data): raise DirectError('PDF_SIGNATURE_OR_EOF_INVALID')
        trace('DIRECT_PDF_SIGNATURE_OK bytes=%d'%len(data))
        return data
    finally:
        for h in reversed(handles): close(h)

def exclusive_save(path,data):
    created=False
    try:
        with open(path,'xb') as f:
            created=True; f.write(data); f.flush(); os.fsync(f.fileno())
    except BaseException:
        if created:
            try: os.unlink(path)
            except OSError: pass
        raise

class Win:
    def __init__(self):
        self.F=C.WINFUNCTYPE
        self.ole=C.WinDLL('ole32'); self.auto=C.WinDLL('oleaut32'); self.user=C.WinDLL('user32',use_last_error=True); self.atl=C.WinDLL('atl')
        self.ole.OleInitialize.argtypes=[P]; self.ole.OleInitialize.restype=HRESULT
        self.ole.OleUninitialize.argtypes=[]; self.ole.OleUninitialize.restype=None
        self.auto.SysAllocString.argtypes=[C.c_wchar_p]; self.auto.SysAllocString.restype=P
        self.auto.VariantClear.argtypes=[C.POINTER(VARIANT)]; self.auto.VariantClear.restype=HRESULT
        self.atl.AtlAxWinInit.argtypes=[]; self.atl.AtlAxWinInit.restype=I32
        self.atl.AtlAxGetControl.argtypes=[P,C.POINTER(P)]; self.atl.AtlAxGetControl.restype=HRESULT
        self.user.CreateWindowExW.argtypes=[U32,C.c_wchar_p,C.c_wchar_p,U32,I32,I32,I32,I32,P,P,P,P]; self.user.CreateWindowExW.restype=P
        self.user.MoveWindow.argtypes=[P,I32,I32,I32,I32,I32]; self.user.MoveWindow.restype=I32
        self.user.DestroyWindow.argtypes=[P]; self.user.DestroyWindow.restype=I32
        self.user.IsWindow.argtypes=[P]; self.user.IsWindow.restype=I32
        self.user.ShowWindow.argtypes=[P,I32]; self.user.ShowWindow.restype=I32
        self.initialized=False
    def start(self):
        hrcheck(self.ole.OleInitialize(None),'OleInitialize'); self.initialized=True
        if not self.atl.AtlAxWinInit(): raise RuntimeError('AtlAxWinInit failed')
    def close(self):
        if self.initialized: self.ole.OleUninitialize(); self.initialized=False
    def call(self, p, slot, restype, argtypes, *args):
        if not p: raise RuntimeError('COM pointer missing')
        vt=C.cast(p,C.POINTER(C.POINTER(P))).contents
        return self.F(restype,P,*argtypes)(vt[slot])(p,*args)
    def qi(self,p,iid):
        out=P(); hrcheck(self.call(p,0,HRESULT,[C.POINTER(GUID),C.POINTER(P)],C.byref(iid),C.byref(out)),'QueryInterface'); return out.value
    def addref(self,p): return self.call(p,1,U32,[])
    def release(self,p):
        if p: self.call(p,2,U32,[])
    def invoke(self,p,dispid,flags,args=()):
        arr=(VARIANT*len(args))(*reversed(args)); params=DISPPARAMS(arr if args else None,None,len(args),0); result=VARIANT()
        hr=self.call(p,6,HRESULT,[I32,C.POINTER(GUID),U32,U16,C.POINTER(DISPPARAMS),C.POINTER(VARIANT),P,P],dispid,C.byref(IID_NULL),0,flags,C.byref(params),C.byref(result),None,None)
        if hr<0: self.auto.VariantClear(C.byref(result)); hrcheck(hr,'Invoke '+str(dispid))
        return result
    def prop(self,p,name):
        names=(C.c_wchar_p*1)(name); out=I32()
        hrcheck(self.call(p,5,HRESULT,[C.POINTER(GUID),C.POINTER(C.c_wchar_p),U32,U32,C.POINTER(I32)],C.byref(IID_NULL),names,1,0,C.byref(out)),'GetIDsOfNames')
        return self.invoke(p,out.value,2)
    def navigate(self,p,url):
        v=VARIANT(); v.vt=VT_BSTR; v.v.ptr=self.auto.SysAllocString(url)
        if not v.v.ptr: raise MemoryError('BSTR')
        missing=VARIANT(); missing.vt=VT_ERROR; missing.v.i4=DISP_E_PARAMNOTFOUND
        try:
            r=self.invoke(p,104,1,(v,missing,missing,missing,missing)); self.auto.VariantClear(C.byref(r))
        finally: self.auto.VariantClear(C.byref(v))

class Sink:
    # COM IDispatch event sink, kept alive until Unadvise and window destruction.
    def __init__(self,browser):
        self.b=browser; self.w=browser.app.win; self.ref=1; self.cp=None; self.cookie=U32(); F=self.w.F
        @F(HRESULT,P,C.POINTER(GUID),C.POINTER(P))
        def qi(this,iid,out):
            if not out: return E_NOINTERFACE
            out[0]=None
            if iid and bytes(iid.contents) in (bytes(IID_UNKNOWN),bytes(IID_DISPATCH),bytes(IID_EVENTS)):
                out[0]=this; self.ref+=1; return S_OK
            return E_NOINTERFACE
        @F(U32,P)
        def add(this): self.ref+=1; return self.ref
        @F(U32,P)
        def rel(this): self.ref=max(0,self.ref-1); return self.ref
        @F(HRESULT,P,C.POINTER(U32))
        def tic(this,out):
            if out: out[0]=0
            return S_OK
        @F(HRESULT,P,U32,U32,C.POINTER(P))
        def ti(this,i,l,out): return E_NOTIMPL
        @F(HRESULT,P,P,P,U32,U32,P)
        def names(this,i,n,c,l,d): return E_NOTIMPL
        @F(HRESULT,P,I32,P,U32,U16,C.POINTER(DISPPARAMS),P,P,P)
        def invoke(this,disp,iid,lcid,flags,params,result,exc,argerr):
            args=[]
            try:
                if params:
                    dp=params.contents
                    if dp.count<=32: args=[dp.rgvarg[i] for i in range(dp.count-1,-1,-1)]
                self.event(disp,args)
            except BaseException as e:
                self.b.app.trace('EVENT_ERROR W%d dispid=%d type=%s'%(self.b.id,disp,type(e).__name__))
                if disp in (250,251,273): self.cancel(args,6 if disp==250 else 1)
            if disp in (251,273): self.b.app.trace('W%d NEW_WINDOW_EVENT_EXIT'%self.b.id)
            return S_OK
        self.callbacks=(qi,add,rel,tic,ti,names,invoke)
        self.vtable=(P*7)(*[C.cast(x,P).value for x in self.callbacks]); self.obj=(P*1)(C.cast(self.vtable,P).value); self.pointer=C.cast(self.obj,P).value
    def connect(self):
        cpc=self.w.qi(self.b.disp,IID_CPC)
        try:
            out=P(); hrcheck(self.w.call(cpc,4,HRESULT,[C.POINTER(GUID),C.POINTER(P)],C.byref(IID_EVENTS),C.byref(out)),'FindConnectionPoint'); self.cp=out.value
        finally: self.w.release(cpc)
        hrcheck(self.w.call(self.cp,5,HRESULT,[P,C.POINTER(U32)],self.pointer,C.byref(self.cookie)),'Advise')
        self.b.app.trace('EVENT_SINK_READY W%d'%self.b.id)
    def close(self):
        if self.cp:
            if self.cookie.value: self.w.call(self.cp,6,HRESULT,[U32],self.cookie.value)
            self.w.release(self.cp); self.cp=None; self.cookie.value=0
    @staticmethod
    def cancel(args,i):
        if i<len(args):
            v=deref(args[i])
            if v.vt==VT_BYREF|VT_BOOL and v.v.ptr:
                C.cast(v.v.ptr,C.POINTER(I16))[0]=-1; return True
        return False
    def event(self,d,a):
        app=self.b.app; prefix='W%d '%self.b.id
        if d==250 and len(a)==7:
            u=vstr(a[1]); post=deref(a[4]); has=bool(post.vt & VT_ARRAY)
            route=app.route(u)
            target=vstr(a[3])
            target_kind=target if target in ('pdfwin','page3win','_blank','_self','_top','_parent') else ('OTHER' if target else 'EMPTY')
            app.trace(prefix+'BEFORE '+('POST_DATA_PRESENT' if has else 'NO_POST_DATA')+' '+route+' target='+target_kind)
            if app.stage==4 and route=='/post4' and has:
                app.post_windows.add(self.b.id)
            if not app.allowed(u):
                self.cancel(a,6); app.note_blocked(u); app.trace(prefix+'NAV_CANCELLED reason=outside_approved_origin')
                if app.test_kind=='7' and self.b.id==app.direct_window: app.direct_failed=True
            elif app.direct and web_origin(u):
                if app.held is not None:
                    if not self.cancel(a,6): app.direct_failed=True
                    app.trace(prefix+'DIRECT_FURTHER_NAV_CANCELLED'); return
                if self.b.id==app.direct_window and not (app.stage==6 and route=='/stage6'):
                    disp=deref(a[0]); same=(disp.vt==VT_DISPATCH and disp.v.ptr==self.b.disp)
                    if not self.cancel(a,6):
                        app.direct_failed=True; app.trace(prefix+'DIRECT_CANCEL_UNCONFIRMED'); return
                    if app.test_kind=='7':
                        checks=drawing_get_checks(u,post.vt,post.v.i4,target,same,app.direct_expected,app.origins)
                        app.trace(prefix+'DIRECT_CANDIDATE source=%s actual=%s target=%s url_equal=%d same_origin=%d '%(
                            app.route(app.direct_expected),route,target_kind,u==app.direct_expected,
                            web_origin(u)==web_origin(app.direct_expected))+
                            ' '.join('%s=%d'%(key,value) for key,value in checks.items()))
                        fk,keys=fragment_info(u)
                        app.trace(prefix+'DIRECT_DETAIL target_class=%s target_len=%d fragment_class=%s fragment_keys=%s'%(
                            drawing_target_class(target),len(target),fk,','.join(keys) or 'none')+' page_value_class='+page_fragment_class(u))
                        if not all(checks.values()):
                            app.direct_failed=True; app.trace(prefix+'DIRECT_CANDIDATE_REJECTED top=%d post_vt=%d'%(same,post.vt)); return
                    elif not get_candidate(u,post.vt,post.v.i4,target,same) or (app.direct_expected and u!=app.direct_expected):
                        app.direct_failed=True; app.trace(prefix+'DIRECT_CANDIDATE_REJECTED top=%d post_vt=%d'%(same,post.vt)); return
                    if app.direct_failed: return
                    app.held=(u,self.b.id); app.trace(prefix+'DIRECT_GET_HELD '+route+' headers_present='+str(int(bool(vstr(a[5])))))
        elif d in (251,273) and len(a)>1:
            u=vstr(a[4]) if d==273 and len(a)==5 else ''
            route=app.route(u)
            flags=deref(a[2]) if d==273 and len(a)==5 else None
            flag_text=('0x%08X'%(flags.v.i4 & 0xffffffff)) if flags is not None and flags.vt in (3,19) else 'unknown'
            context=app.route(vstr(a[3])) if d==273 and len(a)==5 else 'unknown'
            app.popup_requests+=1
            if app.stage==6 and app.local_watch_start is None: app.local_watch_start=time.monotonic()
            app.trace(prefix+('NEW_WINDOW3' if d==273 else 'NEW_WINDOW2')+' '+route+' request=%d remaining=%d flags=%s context=%s'%(app.popup_requests,len(app.popup_pool),flag_text,context))
            if app.stage not in (4,5,6) or (u and not app.allowed(u)) or (app.direct and app.held is not None):
                self.cancel(a,1); app.note_blocked(u); app.trace(prefix+'POPUP_CANCELLED'); return
            v=deref(a[0]); cancel=deref(a[1])
            if v.vt!=VT_BYREF|VT_DISPATCH or not v.v.ptr or cancel.vt!=VT_BYREF|VT_BOOL or not cancel.v.ptr:
                self.cancel(a,1); app.trace(prefix+'POPUP_UNEXPECTED_SIGNATURE'); return
            if C.cast(cancel.v.ptr,C.POINTER(I16))[0] or C.cast(v.v.ptr,C.POINTER(P))[0]:
                self.cancel(a,1); app.trace(prefix+'POPUP_ALREADY_HANDLED'); return
            # Stage 6B ONLY: cancel the known synthetic URL at its source.
            # No new browser or request is created before explicit manual GET.
            if app.test_kind=='6B':
                if d!=273 or u!=app.base+'/localpdf' or self.b.id!=1 or app.popup_requests!=1:
                    self.cancel(a,1); app.direct_failed=True; app.trace(prefix+'LOCAL_SOURCE_CANDIDATE_REJECTED'); return
                if not self.cancel(a,1):
                    app.direct_failed=True; app.trace(prefix+'DIRECT_CANCEL_UNCONFIRMED'); return
                app.held=(u,self.b.id); app.direct_window=self.b.id; app.direct_expected=u
                app.trace(prefix+'DIRECT_GET_HELD /localpdf source=NEW_WINDOW3'); return
            # No Tk or new COM object creation inside this callback.
            if not app.popup_pool:
                self.cancel(a,1); app.pool_exhausted=True; app.trace(prefix+'POPUP_POOL_EMPTY request=%d route=%s'%(app.popup_requests,route)); return
            child=app.popup_pool.pop(0)
            if app.direct and app.popup_requests==(1 if app.stage==6 else 2):
                app.direct_window=child.id; app.direct_expected=u if web_origin(u) else ''
                app.trace('DIRECT_TARGET_WINDOW W%d'%child.id)
            app.trace(prefix+'POPUP_ASSIGN_BEGIN child=W%d'%child.id)
            self.w.addref(child.disp)
            C.cast(v.v.ptr,C.POINTER(P))[0]=child.disp
            app.popup_assignments.append((self.b.id,child.id,route))
            app.trace(prefix+'POPUP_ATTACHED child=W%d remaining=%d'%(child.id,len(app.popup_pool)))
            app.pending_show.append(child)
            app.trace(prefix+'POPUP_CALLBACK_RETURN child=W%d'%child.id)
        elif d in (252,259) and len(a)==2:
            if app.direct and app.held and vstr(a[1])==app.held[0]:
                app.direct_failed=True; app.trace(prefix+'DIRECT_BROWSER_NAV_COMPLETED_UNEXPECTEDLY')
            app.trace(prefix+('DOC_COMPLETE' if d==259 else 'NAV_COMPLETE')+' '+app.route(vstr(a[1])))
            if d==259 and app.route(vstr(a[1]))=='/page3':
                app.page3_doc=True; app.page3_windows.add(self.b.id)
            # No Tk calls or follow-up COM queries from DocumentComplete.
            # Manual DOCMODE inspection is isolated from navigation.
        elif d==271: app.trace(prefix+'NAV_ERROR')
        elif d==263: self.cancel(a,1); app.trace(prefix+'WINDOW_CLOSE_REQUEST')
        elif d in (106,104): app.trace(prefix+('DOWNLOAD_BEGIN' if d==106 else 'DOWNLOAD_COMPLETE'))

class Browser:
    def __init__(self,app,id,events,popup=False):
        self.app=app; self.id=id; self.hwnd=None; self.disp=None; self.sink=None; self.closed=False
        self.top=tk.Toplevel(app.root); self.top.title('MSHTML Probe W%d'%id); self.top.geometry('800x560'); self.top.protocol('WM_DELETE_WINDOW',app.stop)
        if popup: self.top.withdraw()
        self.frame=tk.Frame(self.top,bg='white'); self.frame.pack(fill='both',expand=True); self.top.update_idletasks()
        self.frame.bind('<Configure>',self.resize)
        w=app.win; app.trace('CREATE_AX_BEGIN W%d'%id)
        self.hwnd=w.user.CreateWindowExW(0,'AtlAxWin','Shell.Explorer.2',0x40000000|0x10000000|0x02000000|0x04000000,0,0,max(1,self.frame.winfo_width()),max(1,self.frame.winfo_height()),self.frame.winfo_id(),None,None,None)
        if not self.hwnd: raise OSError('CreateWindowExW error=%d'%C.get_last_error())
        app.trace('CREATE_AX_OK W%d'%id); unk=P(); hrcheck(w.atl.AtlAxGetControl(self.hwnd,C.byref(unk)),'AtlAxGetControl')
        try: self.disp=w.qi(unk.value,IID_DISPATCH)
        finally: w.release(unk.value)
        app.trace('CONTROL_DISPATCH_OK W%d'%id)
        if events:
            app.trace('ATTACH_BEGIN W%d'%id); self.sink=Sink(self); self.sink.connect()
    def show(self):
        if not self.closed: self.top.deiconify(); self.resize()
    def resize(self,event=None):
        if not self.closed and self.hwnd: self.app.win.user.MoveWindow(self.hwnd,0,0,max(1,self.frame.winfo_width()),max(1,self.frame.winfo_height()),1)
    def navigate(self,url):
        if not self.app.allowed(url): raise RuntimeError('navigation not approved')
        self.app.trace('NAVIGATE_BEGIN W%d'%self.id); self.app.win.navigate(self.disp,url); self.app.trace('NAVIGATE_RETURN W%d'%self.id)
    def docmode(self):
        if self.closed or not self.disp: return
        w=self.app.win; doc=None; mode=None
        try:
            self.app.trace('DOCMODE_BEGIN W%d'%self.id)
            self.app.trace('DOCMODE_DOCUMENT_GET_BEGIN W%d'%self.id)
            doc=w.prop(self.disp,'Document')
            self.app.trace('DOCMODE_DOCUMENT_GET_RETURN W%d vt=%d'%(self.id,doc.vt))
            if doc.vt==VT_DISPATCH and doc.v.ptr:
                self.app.trace('DOCMODE_MODE_GET_BEGIN W%d'%self.id)
                mode=w.prop(doc.v.ptr,'documentMode')
                self.app.trace('DOCMODE_MODE_GET_RETURN W%d vt=%d'%(self.id,mode.vt))
                self.app.trace('DOCMODE W%d documentMode=%s'%(self.id,str(mode.v.i4) if mode.vt==VT_I4 else 'unknown'))
        except Exception: self.app.trace('DOCMODE W%d unavailable'%self.id)
        finally:
            if mode is not None:
                self.app.trace('DOCMODE_MODE_CLEAR_BEGIN W%d'%self.id)
                w.auto.VariantClear(C.byref(mode))
                self.app.trace('DOCMODE_MODE_CLEAR_RETURN W%d'%self.id)
            if doc is not None:
                self.app.trace('DOCMODE_DOCUMENT_CLEAR_BEGIN W%d'%self.id)
                w.auto.VariantClear(C.byref(doc))
                self.app.trace('DOCMODE_DOCUMENT_CLEAR_RETURN W%d'%self.id)
            self.app.trace('DOCMODE_END W%d'%self.id)
    def close(self):
        if self.closed: return
        self.closed=True; w=self.app.win
        if self.sink:
            try: self.sink.close()
            except Exception: self.app.trace('UNADVISE_ERROR W%d'%self.id)
        if self.hwnd and w.user.IsWindow(self.hwnd): w.user.DestroyWindow(self.hwnd)
        if self.disp: w.release(self.disp); self.disp=None
        if self.top.winfo_exists(): self.top.destroy()
        self.app.trace('WINDOW_CLOSED W%d'%self.id)

def stage4_summary(assignments, post_windows, page3_windows):
    blank={child for _,child,route in assignments if route=='BLANK'}
    if not blank or not post_windows: reuse='unknown'
    elif post_windows==blank or post_windows.issubset(blank): reuse='yes'
    elif post_windows.isdisjoint(blank): reuse='no'
    else: reuse='mixed'
    ids=lambda items: ','.join('W%d'%x for x in sorted(items)) or 'none'
    return 'STAGE4_SUMMARY assigned=%d blank=%s post=%s page3=%s named_reuse=%s'%(len(assignments),ids(blank),ids(post_windows),ids(page3_windows),reuse)

class App:
    def __init__(self,root,log):
        self.root=root; self.log=log; self.lock=threading.Lock(); self.start_time=time.monotonic(); self.win=None; self.browsers=[]; self.retired=[]; self.stage=0; self.server=None; self.thread=None; self.base=''; self.shown=0; self.test_token=0; self.test_kind=''; self.post_reported=False; self.popup_pool=[]; self.pending_show=[]; self.page3_doc=False; self.page3_reported=False; self.popup_requests=0; self.popup_assignments=[]; self.post_windows=set(); self.page3_windows=set(); self.pool_exhausted=False; self.origins=set(); self.url_ids={}; self.blocked_origins=[]; self.blocked_other=False
        self.direct=False; self.direct_window=None; self.direct_expected=''; self.held=None; self.direct_failed=False; self.direct_busy=False; self.direct_done=False; self.direct_result=None; self.local_watch_reported=False; self.local_watch_start=None
        root.title('MSHTML Probe v'+VERSION+' - GET引継ぎ'); root.geometry('940x690'); root.protocol('WM_DELETE_WINDOW',self.quit)
        panel=ttk.Frame(root,padding=10); panel.pack(fill='x'); self.choice=tk.StringVar(value='1: ブラウザ生成のみ')
        ttk.Label(panel,text='ローカル試験 / 許可済み図面1件の閲覧観測').pack(anchor='w')
        ttk.Combobox(panel,state='readonly',textvariable=self.choice,values=['1: ブラウザ生成のみ','2: ローカルHTML','3A: 同一窓POST（COMイベントなし）','3B: 同一窓POST（COMイベントあり）','4: COM + 別窓POST','5: 図面1件の閲覧観測','6A: ローカルGET（同一窓）','6B: ローカルGET（別窓要求元）','6C: ローカルGET（別窓内・旧方式）','7: 図面1件GET引継ぎ'],width=35).pack(side='left',padx=3,pady=8)
        ttk.Button(panel,text='試験開始',command=self.run).pack(side='left',padx=3); ttk.Button(panel,text='停止',command=self.stop).pack(side='left',padx=3)
        ttk.Button(panel,text='ログコピー',command=self.copy).pack(side='left',padx=3)
        inputs=ttk.Frame(root,padding=(10,0)); inputs.pack(fill='x'); inputs.columnconfigure(1,weight=1)
        self.url=tk.StringVar(); self.extra=tk.StringVar()
        ttk.Label(inputs,text='元の図面URL').grid(row=0,column=0,sticky='w',padx=3,pady=3)
        ttk.Entry(inputs,textvariable=self.url).grid(row=0,column=1,sticky='ew',padx=3,pady=3)
        ttk.Label(inputs,text='追加許可オリジン（任意）').grid(row=1,column=0,sticky='w',padx=3,pady=3)
        ttk.Entry(inputs,textvariable=self.extra).grid(row=1,column=1,sticky='ew',padx=3,pady=3)
        ttk.Label(inputs,text='例: https://approved.example  複数は空白区切り。URLはログに保存しません。').grid(row=2,column=1,sticky='w')
        self.blocked_display=tk.StringVar(value='（未検出）')
        ttk.Label(inputs,text='遮断された接続先（端末内のみ）').grid(row=3,column=0,sticky='w',padx=3,pady=3)
        ttk.Entry(inputs,textvariable=self.blocked_display,state='readonly').grid(row=3,column=1,sticky='ew',padx=3,pady=3)
        ttk.Label(inputs,text='正規の接続先か社内で確認してください。ログに保存せず、自動許可もしません。').grid(row=4,column=1,sticky='w')
        self.held_display=tk.StringVar(value='（未検出）')
        ttk.Label(inputs,text='保留GET（端末内のみ）').grid(row=5,column=0,sticky='w',padx=3,pady=3)
        ttk.Entry(inputs,textvariable=self.held_display,state='readonly').grid(row=5,column=1,sticky='ew',padx=3,pady=3)
        self.source_display=tk.StringVar(value='（未検出）')
        ttk.Label(inputs,text='別窓要求時の接続先（端末内のみ）').grid(row=6,column=0,sticky='w',padx=3,pady=3)
        ttk.Entry(inputs,textvariable=self.source_display,state='readonly').grid(row=6,column=1,sticky='ew',padx=3,pady=3)
        ttk.Label(inputs,text='実遷移と別窓要求は異なる場合があります。正規PDF配信先を確認。クエリ非表示・既知のPDF表示指定のみ分離・再送なし。').grid(row=7,column=1,sticky='w')
        self.get_button=ttk.Button(inputs,text='保留GETを1回実行',command=self.execute_direct,state='disabled'); self.get_button.grid(row=8,column=1,sticky='w',padx=3,pady=4)
        controls=ttk.Frame(root,padding=(10,0)); controls.pack(fill='x')
        self.status=tk.StringVar(value='試験を選択してください')
        ttk.Label(controls,textvariable=self.status).pack(side='left')
        self.mode_button=ttk.Button(controls,text='文書モードを別途調査',command=self.manual_docmode,state='disabled'); self.mode_button.pack(side='right')
        self.pdf_button=ttk.Button(controls,text='PDF表示を目視確認',command=self.mark_pdf,state='disabled'); self.pdf_button.pack(side='right',padx=4)
        self.text=tk.Text(root,wrap='none',font=('Consolas',10)); self.text.pack(fill='both',expand=True,padx=10,pady=5)
        ttk.Label(root,text='ログ: startup_diag.txt（EXEと同じフォルダ）').pack(anchor='w',padx=10,pady=5)
        self.trace('APP_READY arch=%d'%(C.sizeof(P)*8)); root.after(150,self.refresh); root.after(100,self.show_pending)
    def trace(self,s):
        with self.lock:
            self.log.write('[%.2fs] %s\n'%(time.monotonic()-self.start_time,s)); self.log.flush()
    def note_blocked(self,u):
        # Only retain sanitized origin in RAM; no Tk operations inside COM event.
        if self.stage!=5 or not u: return
        item=origin_display(u)
        if item is None: self.blocked_other=True
        elif item not in self.blocked_origins: self.blocked_origins.append(item)
    def execute_direct(self):
        if not self.held or self.direct_busy or self.direct_done or self.direct_failed: return
        held=self.held; token=self.test_token; u,_=held; local=self.stage==6; path=None
        request_url=u
        if not local:
            try: request_url=drawing_request_url(u)
            except DirectError:
                self.direct_failed=True; self.trace('DIRECT_STOP UNSUPPORTED_FRAGMENT'); return
            fk,keys=fragment_info(u)
            fragment_notice='\nPDF表示指定（'+','.join(keys)+'）はHTTP送信対象外です。' if fk=='viewer' else ''
            if fk=='viewer' and page_fragment_class(u) in ('empty','zero','leading_zero','numeric_spaces','signed_integer'):
                fragment_notice+='\npage指定が通常の正整数形式ではありません。PDF表示指定だけであることを確認し、不明なら中止してください。'
            difference='\n別窓要求時と実遷移のURLが異なります。通常閲覧の正規PDF配信先と確認できない場合は中止してください。' if u!=self.direct_expected else ''
            if not messagebox.askyesno('GET確認','実遷移先（クエリ非表示）：\n'+local_endpoint_display(u)+difference+fragment_notice+'\n正規PDF配信先であり、この取得方法が社内で許可されていますか？\nブラウザ遷移は中止済みです。GETを1回だけ試し、失敗時は再送しません。',default='no'): return
            name=filedialog.asksaveasfilename(title='PDF保存先（上書きしません）',defaultextension='.pdf',filetypes=[('PDF','*.pdf')])
            if not name: return
            path=Path(name)
            if path.exists() or path.suffix.lower()!='.pdf': messagebox.showerror('保存先','存在しないPDFファイル名を指定してください。'); return
        if self.test_token!=token or self.held!=held or self.direct_failed or self.direct_done or self.direct_busy: return
        if local:
            with self.server.count_lock: already=self.server.get_count
            if already:
                self.direct_failed=True; self.trace('LOCAL_GET_ALREADY_RECEIVED count=%d'%already); return
        origins=set(self.origins) if not local else {web_origin(self.base)}
        self.direct_busy=True; self.direct_done=True; self.get_button.configure(state='disabled'); self.status.set('WinINet GET実行中（再送なし）')
        def worker():
            result='失敗：ログを確認してください'
            try:
                data=direct_get(request_url,origins,self.trace)
                if local:
                    with self.server.count_lock: ok=self.server.get_count==1 and self.server.cookie_ok and data==LOCAL_PDF
                    self.trace('LOCAL_HANDOFF_RESULT='+('PASS' if ok else 'FAIL'))
                    result='ローカルGET引継ぎ成功' if ok else 'ローカルGET引継ぎ失敗'
                else:
                    exclusive_save(path,data); self.trace('DIRECT_SAVE_OK'); result='保存成功。図番・ページ数・スタンプを確認してください'
            except DirectError as e:
                self.trace('DIRECT_STOP '+str(e))
                if local: self.trace('LOCAL_HANDOFF_RESULT=FAIL')
            except Exception as e:
                self.trace('DIRECT_STOP type='+type(e).__name__)
                if local: self.trace('LOCAL_HANDOFF_RESULT=FAIL')
            finally: self.direct_result=result
        threading.Thread(target=worker,daemon=True).start()
    def refresh(self):
        if self.direct_result is not None:
            self.status.set(self.direct_result); self.direct_result=None; self.direct_busy=False
        self.source_display.set(local_endpoint_display(self.direct_expected))
        if self.held:
            u,_=self.held
            self.held_display.set(local_endpoint_display(u)+(' [PDF表示指定あり]' if fragment_info(u)[0]=='viewer' else ''))
            if not self.direct_done and not self.direct_failed:
                self.get_button.configure(state='normal'); self.status.set('GET保留中。正規配信先を確認してください')
        else: self.held_display.set('（未検出）')
        if self.stage==6 and self.server and not self.held and not self.direct_failed:
            if self.local_watch_start is not None and not self.local_watch_reported and time.monotonic()-self.local_watch_start>=8:
                self.local_watch_reported=True
                with self.server.count_lock: count=self.server.get_count
                self.trace('LOCAL_HOLD_NOT_OBSERVED count=%d variant=%s'%(count,self.test_kind))
                self.status.set('GET未保留。再クリックせず停止してください（6A/6Bで切り分け）')
        if self.direct_failed:
            self.get_button.configure(state='disabled'); self.status.set('GET候補の安全確認に失敗。ログを確認してください')
        display='  '.join(self.blocked_origins)
        if self.blocked_other: display+=( '  ' if display else '')+'（HTTP/HTTPS以外または不正形式）'
        self.blocked_display.set(display or '（未検出）')
        try:
            with self.lock: raw=LOG.read_text(encoding='utf-8',errors='replace')
            if len(raw)!=self.shown: self.text.delete('1.0','end'); self.text.insert('end',raw); self.text.see('end'); self.shown=len(raw)
        except OSError: pass
        self.root.after(200,self.refresh)
    def show_pending(self):
        # Tk operations run from the normal GUI loop, outside COM callbacks.
        pending,self.pending_show=self.pending_show,[]
        for b in pending:
            if not b.closed and b in self.browsers:
                self.trace('POPUP_SHOW_BEGIN W%d'%b.id)
                try:
                    b.show()
                    self.trace('POPUP_SHOW_RETURN W%d'%b.id)
                except Exception as e:
                    self.trace('POPUP_SHOW_ERROR W%d type=%s'%(b.id,type(e).__name__))
        self.root.after(100,self.show_pending)
    def check_post(self,token):
        if token!=self.test_token or not self.server or self.stage not in (3,4): return
        if self.server.post_ok.is_set() and not self.post_reported:
            self.post_reported=True
            self.trace('POST_SERVER_CONFIRMED '+self.test_kind)
            self.status.set('POST受信・内容一致。画面表示を確認してください')
            if self.stage==3: self.mode_button.configure(state='normal')
        if self.stage==4 and self.pool_exhausted and not self.page3_reported:
            self.status.set('別窓上限に達しました。POPUPログを確認してください')
        if self.stage==4 and self.server.post_ok.is_set() and self.server.page3_ok.is_set() and self.page3_doc and not self.page3_reported:
            self.page3_reported=True
            self.trace('STAGE4_PAGE3_CONFIRMED')
            self.trace(stage4_summary(self.popup_assignments,self.post_windows,self.page3_windows))
            self.status.set('ステージ4：2回目の別窓読み込み完了。画面を確認してください')
        self.root.after(300,lambda: self.check_post(token))
    def manual_docmode(self):
        if not self.browsers: return
        if not messagebox.askyesno('追加調査','文書モード取得は別のCOM試験です。異常終了する可能性があります。実行しますか？'): return
        self.trace('MANUAL_DOCMODE_REQUEST')
        self.browsers[0].docmode()
    def copy(self):
        self.root.clipboard_clear(); self.root.clipboard_append(self.text.get('1.0','end-1c'))
    def allowed(self,u):
        if self.stage!=5: return local_url(u,self.base)
        if not u: return False
        if u.lower()=='about:blank': return True
        # Normal script navigation from a page is left to MSHTML's own security policy.
        if u.lower().startswith('javascript:'): return True
        return web_origin(u) in self.origins
    def mark_pdf(self):
        if self.stage!=5: return
        if messagebox.askyesno('目視確認','目的の図面PDFが表示されていますか？（スタンプは別途確認）'):
            self.trace('DRAWING_PDF_VISUALLY_CONFIRMED')
            self.status.set('PDF目視確認済み。必要なら正規の保存操作でスタンプを確認してください')
    def route(self,u):
        if not u or u.lower()=='about:blank': return 'BLANK'
        if self.stage==5:
            if u.lower().startswith('javascript:'): return 'SCRIPT'
            if not self.allowed(u): return 'OUTSIDE_APPROVED_ORIGIN'
            if u not in self.url_ids: self.url_ids[u]='U%d'%(len(self.url_ids)+1)
            return self.url_ids[u]
        if local_url(u,self.base):
            p=urlsplit(u).path
            return p if p in ('/stage2','/stage3','/stage4','/post3','/post4','/page3','/stage6','/localpdf') else 'LOCAL_OTHER'
        return 'NONLOCAL'
    def open_browser(self,events,popup=False):
        # Keep partially-created object reachable for cleanup on errors.
        b=Browser.__new__(Browser); self.browsers.append(b)
        try: Browser.__init__(b,self,len(self.browsers),events,popup)
        except BaseException:
            self.trace('BROWSER_CREATE_FAILED'); raise
        return b
    def run(self):
        if self.direct_busy: return
        self.stop(); self.test_kind=self.choice.get().split(':',1)[0]
        start_url=''; approved=set()
        if self.test_kind in ('5','7'):
            start_url=self.url.get().strip(); origin=web_origin(start_url)
            if not origin:
                messagebox.showerror('URL確認','許可済みのHTTP/HTTPS図面URLを入力してください。'); return
            approved.add(origin)
            for item in self.extra.get().split():
                extra_origin=web_origin(item)
                if not extra_origin or urlsplit(item).path not in ('','/') or urlsplit(item).query or urlsplit(item).fragment:
                    messagebox.showerror('追加許可先','追加許可先はHTTP/HTTPSのオリジンのみ指定してください。'); return
                approved.add(extra_origin)
            if not messagebox.askyesno('図面1件の確認','社内で許可された図面と閲覧方法ですか？通常の認証・スタンプ処理を変更せずに1件だけ開きます。'): return
        self.blocked_origins=[]; self.blocked_other=False; self.origins=approved; self.url_ids={}; self.stage=5 if self.test_kind=='7' else int(self.test_kind[0]); self.direct=self.test_kind in ('6A','6B','6C','7'); self.direct_window=None; self.direct_expected=''; self.held=None; self.direct_done=False; self.direct_failed=False; self.direct_result=None; self.post_reported=False; self.page3_doc=False; self.page3_reported=False; self.popup_requests=0; self.popup_assignments=[]; self.post_windows=set(); self.page3_windows=set(); self.pool_exhausted=False; self.status.set('試験中 '+self.test_kind); self.trace(('DRAWING_TEST_START' if self.stage==5 else 'LOCAL_TEST_START')+' stage='+self.test_kind)
        try:
            if self.win is None:
                self.trace('ATL_LOAD_BEGIN'); w=Win()
                try: w.start()
                except BaseException:
                    w.close(); raise
                self.win=w; self.trace('ATL_INIT_OK')
            if 2<=self.stage<=4 or self.stage==6:
                self.trace('LOCAL_SERVER_START_BEGIN'); self.server=ThreadingHTTPServer(('127.0.0.1',0),LocalHandler); self.server.trace=self.trace; self.server.post_ok=threading.Event(); self.server.page3_ok=threading.Event(); self.server.local_variant=self.test_kind; self.server.cookie=uuid.uuid4().hex; self.server.count_lock=threading.Lock(); self.server.get_count=0; self.server.cookie_ok=False; self.base='http://127.0.0.1:%d'%self.server.server_port
                self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start(); self.trace('LOCAL_SERVER_READY')
            events=self.test_kind in ('3B','4','5','6A','6B','6C','7')
            self.trace('EVENTS_ENABLED='+str(int(events)))
            b=self.open_browser(events)
            if self.stage in (4,5) or self.test_kind=='6C':
                for _ in range(POPUP_CAPACITY):
                    self.trace('POPUP_PREPARE_BEGIN')
                    child=self.open_browser(True,popup=True)
                    self.popup_pool.append(child)
                    self.trace('POPUP_PREPARE_OK W%d'%child.id)
                self.trace('POPUP_POOL_READY count=%d'%len(self.popup_pool))
            if self.test_kind=='6A':
                self.direct_window=b.id; self.direct_expected=self.base+'/localpdf'
                self.trace('DIRECT_TARGET_WINDOW W%d same_window=1'%b.id)
            self.local_watch_reported=False; self.local_watch_start=None
            b.navigate(start_url if self.stage==5 else ('about:blank' if self.stage==1 else self.base+'/stage%d'%self.stage))
            self.trace('STAGE_START_RETURN')
            if self.stage in (3,4): self.root.after(300,lambda token=self.test_token: self.check_post(token))
            elif self.stage==6:
                self.status.set('W1のローカルGET引継ぎを1回押してください。保留後は白い窓でも正常です')
            elif self.stage==5:
                self.pdf_button.configure(state='normal'); self.status.set('2回目の別窓GETを保留します' if self.direct else '通常の閲覧操作を行い、PDFが表示されるか確認してください')
            elif self.stage==2: self.status.set('STAGE 2: HTML OK の表示を確認してください'); self.mode_button.configure(state='normal')
            else: self.status.set('白い窓が表示されれば正常です')
        except Exception as e:
            self.trace('STAGE_ERROR type='+type(e).__name__+((' '+str(e)[:180]) if self.stage!=5 else '')); messagebox.showerror('試験エラー','初期化または起動に失敗しました。startup_diag.txt を確認してください。'); self.stop()
    def stop(self):
        if self.direct_busy:
            self.status.set('GET処理中は停止できません。通信終了後に停止してください'); return
        self.direct=False; self.held=None; self.direct_failed=False; self.direct_done=False; self.direct_window=None; self.direct_expected=''; self.get_button.configure(state='disabled')
        self.test_token+=1; self.popup_pool=[]; self.pending_show=[]; self.mode_button.configure(state='disabled'); self.pdf_button.configure(state='disabled'); self.status.set('停止中')
        if self.browsers or self.server: self.trace('STOP_BEGIN')
        for b in reversed(self.browsers):
            try: b.close()
            except Exception: self.trace('CLEANUP_ERROR')
        self.retired.extend(self.browsers); self.browsers=[]
        if self.server:
            if self.thread and self.thread.is_alive(): self.server.shutdown()
            self.server.server_close(); self.server=None; self.thread=None
        self.base=''; self.stage=0; self.origins=set(); self.url_ids={}; self.status.set('停止済み')
    def quit(self):
        if self.direct_busy: return
        self.stop()
        if self.win: self.win.close()
        self.trace('APP_EXIT'); self.root.destroy()

def main():
    if os.name!='nt': raise SystemExit('Windows only')
    # Retain prior crash trace instead of silently replacing it.
    try:
        if LOG.exists(): LOG.replace(BASE/'startup_diag_previous.txt')
        log=LOG.open('w',encoding='utf-8',buffering=1)
    except OSError:
        r=tk.Tk(); r.withdraw(); messagebox.showerror('起動失敗','EXEと同じフォルダにログを書き込めません。'); r.destroy(); return
    with log:
        log.write('START v'+VERSION+'\n'); log.flush(); faulthandler.enable(file=log,all_threads=True)
        try:
            root=tk.Tk(); app=App(root,log); root.mainloop()
        except BaseException as e:
            log.write('FATAL '+type(e).__name__+'\n'); log.flush(); raise
        finally: faulthandler.disable()

if __name__=='__main__': main()
