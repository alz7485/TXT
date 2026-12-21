# -*- coding: utf-8 -*-
"""Read-only Windows UIA / Win32 probe. Python 3.11+, optional comtypes."""
import ctypes as C
from ctypes import wintypes as W
import datetime
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time

VERSION = 'Trial01'
MAX_PARENTS = 12
UIA_TIMEOUT = 25

def dump(data):
    return json.dumps(data, ensure_ascii=False, indent=2)

def error_text(exc):
    return f'{type(exc).__name__}: {exc}'

def safe(fn, default=None):
    try:
        return fn()
    except Exception:
        return default

def winapi():
    u=C.WinDLL('user32',use_last_error=True)
    k=C.WinDLL('kernel32',use_last_error=True)
    def bind(dll,name,ret,*args):
        f=getattr(dll,name);f.restype=ret;f.argtypes=args;return f
    return u,k,bind

def dpi_aware():
    if sys.platform=='win32':
        u,_,bind=winapi()
        try:bind(u,'SetProcessDpiAwarenessContext',W.BOOL,C.c_void_p)(C.c_void_p(-4))
        except (AttributeError,OSError):safe(lambda:u.SetProcessDPIAware())

def foreground_hwnd():
    u,_,bind=winapi()
    return int(bind(u,'GetForegroundWindow',W.HWND)() or 0)

def native_snapshot():
    u,k,b=winapi()
    get_fg=b(u,'GetForegroundWindow',W.HWND)
    cursor=b(u,'GetCursorPos',W.BOOL,C.POINTER(W.POINT))
    point_window=b(u,'WindowFromPoint',W.HWND,W.POINT)
    get_pid=b(u,'GetWindowThreadProcessId',W.DWORD,W.HWND,C.POINTER(W.DWORD))
    get_cls=b(u,'GetClassNameW',C.c_int,W.HWND,W.LPWSTR,C.c_int)
    get_title=b(u,'GetWindowTextW',C.c_int,W.HWND,W.LPWSTR,C.c_int)
    parent=b(u,'GetAncestor',W.HWND,W.HWND,W.UINT)
    ctrl_id=b(u,'GetDlgCtrlID',C.c_int,W.HWND)
    rect=b(u,'GetWindowRect',W.BOOL,W.HWND,C.POINTER(W.RECT))
    op=b(k,'OpenProcess',W.HANDLE,W.DWORD,W.BOOL,W.DWORD)
    query=b(k,'QueryFullProcessImageNameW',W.BOOL,W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD))
    close=b(k,'CloseHandle',W.BOOL,W.HANDLE)
    class GUIINFO(C.Structure):
        _fields_=[('cbSize',W.DWORD),('flags',W.DWORD),('hwndActive',W.HWND),
                  ('hwndFocus',W.HWND),('hwndCapture',W.HWND),('hwndMenuOwner',W.HWND),
                  ('hwndMoveSize',W.HWND),('hwndCaret',W.HWND),('rcCaret',W.RECT)]
    gui_info=b(u,'GetGUIThreadInfo',W.BOOL,W.DWORD,C.POINTER(GUIINFO))
    cache={}
    def exe(pid):
        if pid not in cache:
            path=None;h=op(0x1000,False,pid)
            if h:
                try:
                    buf=C.create_unicode_buffer(32768);size=W.DWORD(len(buf))
                    if query(h,0,buf,C.byref(size)):path=os.path.basename(buf.value)
                finally:close(h)
            cache[pid]=path
        return cache[pid]
    def describe(hwnd):
        pid=W.DWORD();get_pid(hwnd,C.byref(pid));buf=C.create_unicode_buffer(512)
        get_cls(hwnd,buf,len(buf));r=W.RECT();valid=rect(hwnd,C.byref(r))
        data={'hwnd':int(hwnd),'process_id':pid.value,'exe':exe(pid.value),
              'class_name':buf.value,'control_id':ctrl_id(hwnd),
              'rect':[r.left,r.top,r.right,r.bottom] if valid else None}
        if int(parent(hwnd,2) or 0)==int(hwnd):
            title=C.create_unicode_buffer(1024);get_title(hwnd,title,len(title))
            data['window_title']=title.value
        return data
    def chain(hwnd):
        out=[];seen=set()
        while hwnd and int(hwnd) not in seen and len(out)<MAX_PARENTS:
            seen.add(int(hwnd));out.append(describe(hwnd));hwnd=parent(hwnd,1)
        return out
    pt=W.POINT()
    if not cursor(C.byref(pt)):raise OSError('GetCursorPos failed')
    fg=get_fg();pid=W.DWORD();tid=get_pid(fg,C.byref(pid)) if fg else 0
    gi=GUIINFO();gi.cbSize=C.sizeof(gi)
    focus=gi.hwndFocus if tid and gui_info(tid,C.byref(gi)) else None
    under=point_window(pt)
    return {'cursor':[pt.x,pt.y],'foreground':describe(fg) if fg else None,
            'win32_focus_chain':chain(focus),'win32_point_chain':chain(under)}

def control_types(module):
    result={}
    for name in dir(module):
        if name.startswith('UIA_') and name.endswith('ControlTypeId'):
            value=getattr(module,name)
            if isinstance(value,int):result[value]=name[4:-13]
    return result

def element_info(element, module, types):
    fields={'automation_id':'CurrentAutomationId','name':'CurrentName',
            'class_name':'CurrentClassName','framework_id':'CurrentFrameworkId',
            'control_type_id':'CurrentControlType','localized_control_type':'CurrentLocalizedControlType',
            'process_id':'CurrentProcessId','native_window_handle':'CurrentNativeWindowHandle',
            'is_keyboard_focusable':'CurrentIsKeyboardFocusable','has_keyboard_focus':'CurrentHasKeyboardFocus',
            'is_enabled':'CurrentIsEnabled','is_offscreen':'CurrentIsOffscreen',
            'is_password':'CurrentIsPassword'}
    info={};errors={}
    for label,attr in fields.items():
        try:
            value=getattr(element,attr)
            if isinstance(value,C._SimpleCData):value=value.value
            if label in ('control_type_id','process_id','native_window_handle') and value is not None:value=int(value)
            elif label.startswith('is_') or label=='has_keyboard_focus':value=bool(value)
            info[label]=value
        except Exception as exc:errors[label]=error_text(exc)
    info['control_type']=types.get(info.get('control_type_id'))
    if info.get('is_password'):info['name']='[password control: hidden]'
    def bounds():
        r=element.CurrentBoundingRectangle
        return [r.left,r.top,r.right,r.bottom]
    info['rect']=safe(bounds)
    patterns={}
    for name in ('Value','Text','LegacyIAccessible','Invoke','TextEdit'):
        prop=getattr(module,f'UIA_Is{name}PatternAvailablePropertyId',None)
        if prop is not None:
            try:
                value=element.GetCurrentPropertyValue(prop)
                patterns[name]=value if type(value) is bool else bool(value) if isinstance(value,int) else None
            except Exception:patterns[name]=None
    info['pattern_available']=patterns
    # Runtime IDs and native HWNDs are diagnostic, not persistent selectors.
    if errors:info['property_errors']=errors
    return info

def ui_chain(element,walker,module,types):
    out=[]
    for _ in range(MAX_PARENTS):
        if not element:break
        row=element_info(element,module,types);out.append(row)
        try:element=walker.GetParentElement(element)
        except Exception as exc:
            row['parent_error']=error_text(exc);break
    return out

def probe_uia(x,y,expected):
    result={'backend':'UIAutomation/comtypes','expected_foreground_hwnd':expected,'captured_point':[x,y]}
    try:
        # comtypes loads the Windows UIAutomation type library on demand.
        import comtypes.client
        module=comtypes.client.GetModule('UIAutomationCore.dll')
        automation=comtypes.client.CreateObject(module.CUIAutomation._reg_clsid_,interface=module.IUIAutomation)
        types=control_types(module);walker=automation.RawViewWalker
        result['foreground_before']=foreground_hwnd()
        # Avoid mistaking another app's focused control for the target.
        if result['foreground_before']==expected and expected:
            try:result['focused_chain']=ui_chain(automation.GetFocusedElement(),walker,module,types)
            except Exception as exc:result['focused_error']=error_text(exc)
        else:result['focused_error']='Foreground changed before UIA capture; retry.'
        try:result['point_chain']=ui_chain(automation.ElementFromPoint(W.POINT(x,y)),walker,module,types)
        except Exception as exc:result['point_error']=error_text(exc)
        result['foreground_after']=foreground_hwnd()
        result['foreground_stable']=result['foreground_before']==expected==result['foreground_after']
    except ImportError as exc:
        result['error']='comtypes が利用できません。許可された環境で python -m pip install comtypes を実行してください。 '+error_text(exc)
    except Exception as exc:result['error']=error_text(exc)
    return result

def worker_mode(args):
    dpi_aware()
    data=probe_uia(*map(int,args))
    # A binary stream avoids Windows console code-page issues.
    sys.stdout.buffer.write(dump(data).encode('utf-8'));sys.stdout.buffer.flush()

def run_child(native, cancel):
    fg=(native.get('foreground') or {}).get('hwnd',0)
    x,y=native['cursor']
    executable=Path(sys.executable)
    if not getattr(sys,'frozen',False) and executable.name.casefold()=='pythonw.exe' and executable.with_name('python.exe').is_file():
        executable=executable.with_name('python.exe')
    cmd=[str(executable)]
    if not getattr(sys,'frozen',False):cmd.append(str(Path(__file__).resolve()))
    cmd+=['--probe-uia',str(x),str(y),str(fg)]
    proc=None
    try:
        proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        deadline=time.monotonic()+UIA_TIMEOUT
        while True:
            if cancel.is_set():return {'error':'ユーザーが採取を中止しました。','cancelled':True}
            if time.monotonic()>=deadline:return {'error':f'UIAが{UIA_TIMEOUT}秒以内に応答しませんでした。','timeout':True}
            try:
                out,err=proc.communicate(timeout=.20);break
            except subprocess.TimeoutExpired:pass
        if proc.returncode!=0:return {'error':f'UIA検証子プロセス終了コード {proc.returncode}','stderr':err.decode('utf-8',errors='replace')[:2000]}
        return json.loads(out.decode('utf-8'))
    except Exception as exc:return {'error':error_text(exc)}
    finally:
        if proc is not None and proc.poll() is None:
            # Only terminate this diagnostic child; never touch E3D.
            safe(proc.kill);safe(lambda:proc.communicate(timeout=2))

def report_for(captures):
    return {'tool':'E3D UIA Probe','version':VERSION,
            'notes':['UIA chains are leaf to root.','HWND/PID are session-specific; use AutomationId/ClassName/ControlType and parent chain.',
                     'No Value/Text pattern contents were requested. Name/title may contain project information.'],
            'captures':captures}

def gui():
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    dpi_aware()
    root=tk.Tk();root.title(f'E3D 識別子検証 — {VERSION}');root.geometry('800x600');root.minsize(590,400)
    frame=ttk.Frame(root,padding=12);frame.pack(fill='both',expand=True)
    ttk.Label(frame,text='E3D コマンド入力欄の識別子採取',font=('Yu Gothic UI',14,'bold')).pack(anchor='w')
    ttk.Label(frame,text='採取開始後、E3Dのコマンド入力欄をクリックし、マウスをその位置に置いたまま待ちます。コマンドは入力しません。',wraplength=690).pack(anchor='w',pady=(5,10))
    row=ttk.Frame(frame);row.pack(fill='x')
    seconds=tk.StringVar(value='5');ttk.Label(row,text='待機秒数').pack(side='left')
    ttk.Combobox(row,textvariable=seconds,values=('3','5','10'),width=4,state='readonly').pack(side='left',padx=(4,12))
    start=ttk.Button(row,text='採取開始');start.pack(side='left')
    stop=ttk.Button(row,text='中止',state='disabled');stop.pack(side='left',padx=5)
    status=tk.StringVar(value='待機中');ttk.Label(frame,textvariable=status,wraplength=690).pack(fill='x',pady=(8,4))
    body=ttk.Frame(frame);body.pack(fill='both',expand=True)
    box=tk.Text(body,wrap='none',font=('Consolas',10),state='disabled')
    ybar=ttk.Scrollbar(body,command=box.yview);ybar.pack(side='right',fill='y')
    xbar=ttk.Scrollbar(body,orient='horizontal',command=box.xview);xbar.pack(side='bottom',fill='x')
    box.configure(yscrollcommand=ybar.set,xscrollcommand=xbar.set);box.pack(fill='both',expand=True)
    bottom=ttk.Frame(frame);bottom.pack(fill='x',pady=(8,0))
    captures=[];results=queue.Queue();active={'phase':None,'cancel':None,'timer':None,'worker':None}
    def render():
        box.configure(state='normal');box.delete('1.0','end');box.insert('1.0',dump(report_for(captures)));box.configure(state='disabled')
    def idle(message):
        active.update(phase=None,cancel=None,timer=None,worker=None)
        start.configure(state='normal');stop.configure(state='disabled');status.set(message)
    def poll():
        try:record=results.get_nowait()
        except queue.Empty:
            active['timer']=root.after(150,poll);return
        captures.append(record);render()
        data=record['uia'];message=('UIA情報を採取しました。' if data.get('focused_chain') or data.get('point_chain') else 'UIA情報なし／エラー。Win32情報と理由を確認してください。')
        if data.get('foreground_stable') is False:message+=' フォーカスが変化したため再採取推奨。'
        idle(f'{len(captures)}件 — {message}')
    def capture():
        active['phase']='capture';active['timer']=None;status.set('採取中 — E3Dの画面・マウスをそのままにしてください。')
        try:native=native_snapshot()
        except Exception as exc:idle('Win32採取失敗: '+error_text(exc));return
        if (native.get('foreground') or {}).get('process_id')==os.getpid():
            idle('検証ツールが前面です。E3D入力欄をクリックして再採取してください。');return
        cancel=active['cancel']
        def work():
            result={'captured_at':datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
                    'native':native,'uia':run_child(native,cancel)}
            results.put(result)
        t=threading.Thread(target=work,daemon=True);active['worker']=t;t.start();poll()
    def countdown(n):
        if n<=0:capture();return
        status.set(f'{n}秒後に採取します。E3Dへ切り替えてください。');active['timer']=root.after(1000,lambda:countdown(n-1))
    def begin():
        if active['phase']:return
        active.update(phase='countdown',cancel=threading.Event())
        start.configure(state='disabled');stop.configure(state='normal');countdown(int(seconds.get()))
    def abort():
        if active['phase']=='countdown':
            root.after_cancel(active['timer']);idle('採取を中止しました。')
        elif active['phase']=='capture':
            active['cancel'].set();stop.configure(state='disabled');status.set('中止処理中…')
    def copy():
        if not captures:return
        root.clipboard_clear();root.clipboard_append(dump(report_for(captures)));status.set('結果をコピーしました。共有前に機密情報を確認してください。')
    def save():
        if not captures:return
        path=filedialog.asksaveasfilename(parent=root,defaultextension='.json',filetypes=[('JSON','*.json')],initialfile='E3D_UIAProbe_result.json')
        if path:
            try:Path(path).write_text(dump(report_for(captures)),encoding='utf-8');status.set('保存しました。共有前に機密情報を確認してください。')
            except OSError as exc:messagebox.showerror('保存エラー',str(exc),parent=root)
    def clear():
        if active['phase']:return
        captures.clear();render();status.set('待機中')
    def exit_gui():
        if active['cancel']:active['cancel'].set()
        worker=active['worker']
        if worker and worker.is_alive():
            status.set('終了処理中…');root.after(100,exit_gui);return
        root.destroy()
    start.configure(command=begin);stop.configure(command=abort)
    ttk.Button(bottom,text='結果をコピー',command=copy).pack(side='left')
    ttk.Button(bottom,text='JSON保存',command=save).pack(side='left',padx=6)
    ttk.Button(bottom,text='クリア',command=clear).pack(side='right')
    root.protocol('WM_DELETE_WINDOW',exit_gui);render();root.mainloop()

if __name__=='__main__':
    if sys.platform!='win32':
        raise SystemExit('Windows専用ツールです。')
    if len(sys.argv)==5 and sys.argv[1]=='--probe-uia':worker_mode(sys.argv[2:])
    else:gui()
