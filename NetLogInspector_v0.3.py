# -*- coding: utf-8 -*-
"""Offline Edge NetLog inspector. Python 3.11+, standard library only."""
import json
import re
from collections import Counter
from urllib.parse import urlsplit

METHODS = {'GET','POST','HEAD','PUT','PATCH','DELETE','OPTIONS','CONNECT','TRACE'}
AUTH = {'negotiate','ntlm','basic','digest','bearer'}

def analyze(data):
    constants = data.get('constants', {})
    types = {str(v): k for k,v in constants.get('logEventTypes', {}).items()}
    sources = {str(v): k for k,v in constants.get('logSourceType', {}).items()}
    phases = {str(v): k for k,v in constants.get('logEventPhase', {}).items()}
    hosts, urls, reqs = {}, {}, {}
    counts = Counter()
    rows = []
    inventory = Counter()
    source_inventory = Counter()
    unknown_types = 0
    def alias(mapping, key, prefix):
        if key not in mapping: mapping[key] = f'{prefix}{len(mapping)+1:03d}'
        return mapping[key]
    def url_alias(value):
        if not isinstance(value, str): return ''
        try:
            p = urlsplit(value)
            if p.scheme not in ('http','https') or not p.hostname: return 'URL(その他)' if value else ''
            return alias(hosts,p.hostname,'H') + '/' + alias(urls,value,'U')
        except ValueError: return 'URL(解析不可)'
    def header_items(headers):
        if isinstance(headers, dict): return [f'{k}: {v}' for k,v in headers.items()]
        if isinstance(headers, list): return [x for x in headers if isinstance(x,str)]
        if isinstance(headers,str): return headers.splitlines()
        return []
    events = data.get('events')
    if not isinstance(events,list): raise ValueError('NetLog events missing')
    t0 = None
    for e in events:
        if not isinstance(e,dict): continue
        try: t = int(e.get('time',0)); t0 = t if t0 is None else t0
        except (ValueError,TypeError): t = t0 or 0
        typ = types.get(str(e.get('type')),e.get('type'))
        if not isinstance(typ,str):
            unknown_types += 1
            continue
        if re.fullmatch(r'[A-Z][A-Z0-9_]{0,100}', typ): inventory[typ] += 1
        else: unknown_types += 1
        s = e.get('source',{}) or {}; p = e.get('params',{}) or {}
        if not isinstance(s,dict) or not isinstance(p,dict): continue
        st = sources.get(str(s.get('type')),s.get('type'))
        if isinstance(st,str) and re.fullmatch(r'[A-Z][A-Z0-9_]{0,100}', st): source_inventory[st] += 1
        sid = (s.get('type'),s.get('id'))
        phase = phases.get(str(e.get('phase')),e.get('phase'))
        out = []
        if typ in ('URL_REQUEST_START_JOB','REQUEST_ALIVE') and 'url' in p:
            u = url_alias(p['url']); m = str(p.get('method','')).upper()
            out = ['開始',m if m in METHODS else '',u]; counts['開始'] += 1
        elif typ == 'URL_REQUEST_REDIRECTED':
            out = ['転送',url_alias(p.get('location',p.get('new_url',p.get('url',''))))]; counts['転送'] += 1
        elif typ in ('HTTP_TRANSACTION_SEND_REQUEST_HEADERS','HTTP_TRANSACTION_SEND_REQUEST','HTTP_TRANSACTION_HTTP2_SEND_REQUEST_HEADERS','HTTP_TRANSACTION_QUIC_SEND_REQUEST_HEADERS','HTTP2_SESSION_SEND_HEADERS'):
            m = str(p.get('method','')).upper()
            line = p.get('line','')
            if isinstance(line,str) and line.split(): m = line.split()[0].upper()
            headers = header_items(p.get('headers'))
            for h in headers:
                match = re.match(r'(?i)^:method\s*:\s*(\w+)',h)
                if match: m = match.group(1).upper()
            out = ['送信',m if m in METHODS else '']
            if any(re.match(r'(?i)^authorization\s*:',h) for h in headers): out.append('認証ヘッダーあり')
            counts['送信'] += 1
        elif typ in ('HTTP_TRANSACTION_READ_RESPONSE_HEADERS','HTTP_TRANSACTION_READ_TUNNEL_RESPONSE_HEADERS','URL_REQUEST_FAKE_RESPONSE_HEADERS_CREATED','HTTP2_SESSION_RECV_HEADERS','QUIC_CHROMIUM_CLIENT_STREAM_READ_RESPONSE_HEADERS','HTTP_CACHE_READ_INFO'):
            out = ['キャッシュ応答候補' if typ == 'HTTP_CACHE_READ_INFO' else '応答' if 'TUNNEL' not in typ else 'プロキシ応答']
            for h in header_items(p.get('headers',p.get('response_headers'))):
                a = re.match(r'(?i)^(?:HTTP/\S+\s+|:status\s*:\s*)([1-5][0-9]{2})(?:\s|$)',h)
                if a: out.append(a.group(1)); counts['HTTP '+a.group(1)] += 1
                k, sep, v = h.partition(':'); k=k.lower().strip(); v=v.strip()
                if not sep: continue
                if k=='content-type':
                    mime=v.split(';')[0].strip().lower()
                    kind={'application/pdf':'PDF','text/html':'HTML','application/json':'JSON','application/octet-stream':'バイナリ'}.get(mime,'その他')
                    out.append(kind); counts[kind]+=1
                elif k=='location': out.extend(['Locationあり',url_alias(v) or '相対URL等'])
                elif k in ('www-authenticate','proxy-authenticate'):
                    schemes=[x for x in sorted(AUTH) if re.search(r'(?:^|,\s*)'+x+r'(?:\s|,|$)',v,re.I)]
                    out.append(('プロキシ認証:' if k=='proxy-authenticate' else '認証要求:')+(','.join(schemes) or '方式不明'))
                    counts['認証要求']+=1
                elif k=='set-cookie': out.append('Cookie設定あり')
                elif k=='content-disposition': out.append('添付' if v.lower().startswith('attachment') else '表示指定あり')
            counts['応答']+=1
        elif typ.startswith('HTTP_CACHE_'):
            counts['キャッシュ関連'] += 1
        elif typ.startswith('AUTH_') or typ.startswith('HTTP_AUTH_'):
            if typ in ('AUTH_CONTROLLER','AUTH_HANDLER_INIT','AUTH_GENERATE_TOKEN','AUTH_HANDLE_CHALLENGE','AUTH_BOUND_TO_CONTROLLER','AUTH_HANDLER_CREATE_RESULT'):
                out=['認証関連イベント']; counts['認証関連']+=1
        if out:
            r = alias(reqs,sid,'R'); dt = max(0,t-(t0 or 0))
            rows.append(f'{dt/1000:8.3f}s  {r}  '+ ' '.join(x for x in out if x))
    lines=['Edge NetLog 匿名化概要 v0.3','※全タブの候補を時系列表示。Rは通信元IDの別名で、同一タブとは限りません。',f'全イベント: {len(events)} / 抽出: {len(rows)} / ホスト別名: {len(hosts)}','集計: '+ ' / '.join(f'{k}={v}' for k,v in sorted(counts.items())),'','--- 時系列 ---']
    lines.extend(rows or ['該当イベントなし。ログ形式または記録範囲を確認してください。'])
    lines.extend(['', '--- 診断 ---', f'イベント種類: {len(inventory)} / 種類不明: {unknown_types}', 'PDF応答: '+str(counts['PDF']), '転送: '+str(counts['転送']), 'キャッシュ関連: '+str(sum(v for k,v in inventory.items() if k.startswith('HTTP_CACHE_'))), '', '--- 通信元の種類（件数） ---'])
    lines.extend(f'{k}: {v}' for k,v in source_inventory.most_common())
    lines.append('')
    lines.append('--- 全イベント種類（件数） ---')
    lines.extend(f'{k}: {v}' for k,v in inventory.most_common())
    return '\n'.join(lines)


def diagnose(data):
    constants = data.get('constants', {})
    types = {str(v): k for k,v in constants.get('logEventTypes', {}).items()}
    sources = {str(v): k for k,v in constants.get('logSourceType', {}).items()}
    events = data.get('events', [])
    request_ids, starts, http_urls, pdf_urls, hosts = set(), set(), set(), set(), set()
    event_counts, status_counts, mime_counts, key_counts = Counter(), Counter(), Counter(), Counter()
    times = []
    def inspect_url(value):
        if not isinstance(value, str): return
        try:
            u = urlsplit(value)
            if u.scheme in ('http','https') and u.hostname:
                http_urls.add(value); hosts.add(u.hostname)
                if u.path.lower().endswith('.pdf'): pdf_urls.add(value)
        except ValueError: pass
    def status(v):
        if isinstance(v, (int,str)) and re.fullmatch(r'[1-5][0-9]{2}', str(v)):
            status_counts[str(v)] += 1
    def mime(v):
        if not isinstance(v,str): return
        v = v.split(';')[0].strip().lower()
        mime_counts[{'application/pdf':'PDF','text/html':'HTML','application/octet-stream':'バイナリ','application/json':'JSON'}.get(v,'その他')] += 1
    def scan(obj, depth=0):
        if depth > 12: return
        if isinstance(obj,dict):
            for k,v in obj.items():
                kl = str(k).lower().replace('_','-')
                if kl in ('url','new-url','redirect-url','location','original-url'): inspect_url(v)
                elif kl in ('status-code','response-code','http-status-code',':status'): status(v)
                elif kl in ('content-type','mime-type'): mime(v)
                if isinstance(v,(dict,list)): scan(v,depth+1)
                elif kl in ('headers','response-headers') and isinstance(v,str): scan(v.splitlines(),depth+1)
        elif isinstance(obj,list):
            for item in obj:
                if isinstance(item,str):
                    a=re.match(r'(?i)^(?:HTTP/\S+\s+|:status\s*:\s*)([1-5][0-9]{2})(?:\s|$)',item)
                    if a: status(a.group(1))
                    a=re.match(r'(?i)^content-type\s*:\s*(.*)',item)
                    if a: mime(a.group(1))
                    a=re.match(r'(?i)^location\s*:\s*(.*)',item)
                    if a: inspect_url(a.group(1).strip())
                elif isinstance(item,(dict,list)): scan(item,depth+1)
    for e in events:
        if not isinstance(e,dict): continue
        try: times.append(int(e['time']))
        except (KeyError,ValueError,TypeError): pass
        typ=types.get(str(e.get('type')),e.get('type'))
        if not isinstance(typ,str): continue
        src=e.get('source') or {}; params=e.get('params') or {}
        if not isinstance(src,dict) or not isinstance(params,dict): continue
        st=sources.get(str(src.get('type')),src.get('type'))
        sid=(src.get('type'),src.get('id'))
        if st=='URL_REQUEST': request_ids.add(sid)
        if typ=='URL_REQUEST_START_JOB': starts.add(sid)
        if typ.startswith(('URL_REQUEST','HTTP_CACHE','HTTP_TRANSACTION','HTTP2_SESSION','QUIC','NETWORK_DELEGATE')):
            if re.fullmatch(r'[A-Z][A-Z0-9_]{0,100}',typ): event_counts[typ]+=1
        scan(params)
    duration=(max(times)-min(times))/1000 if times else 0
    lines=['','--- 追加診断（全イベントのパラメータ横断） ---',f'記録時間: {duration:.1f} 秒',f'URL_REQUEST通信元数: {len(request_ids)}',f'開始JOB通信元数: {len(starts)}',f'HTTP(S) URL種類数: {len(http_urls)}',f'ホスト種類数: {len(hosts)}',f'PDF拡張子URL種類数: {len(pdf_urls)}',f'PDF形式検出回数: {mime_counts["PDF"]}', '全形式検出: '+(' / '.join(f'{k}={v}' for k,v in sorted(mime_counts.items())) or 'なし'), '全HTTP状態検出: '+(' / '.join(f'{k}={v}' for k,v in sorted(status_counts.items())) or 'なし'),'※検出回数は重複を含み、ダウンロード件数とは異なります。PDF拡張子のないURLもあります。','','--- 関連イベント件数 ---']
    lines.extend(f'{k}: {v}' for k,v in event_counts.most_common())
    return '\n'.join(lines)

def main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    from tkinter.scrolledtext import ScrolledText
    root=tk.Tk(); root.title('NetLog Inspector v0.3'); root.geometry('850x560')
    bar=ttk.Frame(root,padding=8); bar.pack(fill='x')
    result=ScrolledText(root,wrap='none',font=('Consolas',10)); result.pack(fill='both',expand=True,padx=8,pady=(0,8))
    status=tk.StringVar(value='ログを選択してください。通信・外部送信は行いません。')
    ttk.Label(root,textvariable=status,padding=8).pack(fill='x')
    def open_log():
        p=filedialog.askopenfilename(filetypes=[('NetLog JSON','*.json'),('All files','*.*')]);
        if not p: return
        try:
            with open(p,encoding='utf-8-sig') as f: data=json.load(f)
            summary=analyze(data)+diagnose(data)
        except Exception as e:
            messagebox.showerror('解析失敗','JSON形式またはファイルの読み込みを確認してください。詳細種別: '+type(e).__name__); return
        result.delete('1.0','end'); result.insert('1.0',summary); status.set('解析完了。共有前に内容と社内規則を確認してください。')
    def copy():
        root.clipboard_clear(); root.clipboard_append(result.get('1.0','end-1c')); status.set('表示中の概要をコピーしました。')
    def save():
        p=filedialog.asksaveasfilename(defaultextension='.txt',initialfile='NetLog_summary.txt',filetypes=[('Text','*.txt')]);
        if p:
            try:
                with open(p,'w',encoding='utf-8-sig') as f: f.write(result.get('1.0','end-1c'))
                status.set('概要を保存しました。')
            except OSError: messagebox.showerror('保存失敗','保存先を確認してください。')
    for name,fn in [('JSONを開く',open_log),('概要コピー',copy),('TXT保存',save)]: ttk.Button(bar,text=name,command=fn).pack(side='left',padx=4)
    root.mainloop()

if __name__=='__main__': main()
