#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
社内図面PDF 直接取得プローブ GUI v0.7 (研究用・ExLauncherとは別系統)

目的:
  元の図面URLから、Edge/IEモードと同じ WinINet スタックで
  認証・Cookie・プロキシ・セキュリティゾーンの通常処理を通し、
  リダイレクトとHTML遷移を1段ずつ観測しながらPDFに到達できるか試す。

安全側の設計:
  - URLは引数に書かず、対話入力(非表示)または --url-file で読む。
  - ログにはURLの値・クエリ名/値・Cookie名/値・hidden値・本文を出さない。
    ホストは host1/host2... に置換し、パスは段数と拡張子だけ残す。
  - HTMLフォーム送信は hidden のみ対応（有効な非hidden入力は停止）。
  - オプションのローカル確認画面にページタイトルと送信ボタン表示値を表示する。ログには出力しない。
  - JS_DIAG/TEXT_DIAG はインラインコードの静的な件数のみ。外部JSの取得・実行はしない。
  - HTMLフォーム送信・JS遷移先への移動は、内容を伏せた表示で
    ユーザーが y と答えた場合だけ行う。password/file入力があれば停止。
  - PDFは --save 指定時だけ全量読み取り保存する(上書き禁止)。
    未指定なら先頭だけ確認して停止する。
  - 認証情報の抽出、Cookie DB読み取り、ポリシー回避はしない。
    WinINetの通常の統合認証・Cookie処理に任せる。

使い方(Windows / Edgeと同じCitrixセッション):
  GUI: python PdfDirectProbe_GUI_v0.7.py
  CLI: python PdfDirectProbe_GUI_v0.7.py --save probe1.pdf --log probe1.log
  -> URL貼り付けを求められる(画面には表示されない)

終了コード: 0=PDF保存成功 / 2=PDF検出だが未保存 / 3=途中で停止 / 4=エラー
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import html.parser
import os
import re
import sys
import urllib.parse

MAX_STEPS = 12
MAX_HTML_BYTES = 2 * 1024 * 1024
MAX_PDF_BYTES = 200 * 1024 * 1024

UA_IE11 = ("Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko")
UA_PROBE = "ExLauncher-PDF-Probe/0.7"


# ---------------------------------------------------------------- redaction
class HostMapper:
    def __init__(self, show_host=False):
        self.show = show_host
        self.map = {}

    def name(self, host):
        if self.show:
            return host or "?"
        key = (host or "").casefold()
        if key not in self.map:
            self.map[key] = "host%d" % (len(self.map) + 1)
        return self.map[key]


def redact_url(url, hosts):
    try:
        p = urllib.parse.urlsplit(url)
        segs = [v for v in p.path.split("/") if v]
        ext = ""
        if segs and "." in segs[-1]:
            e = segs[-1].rsplit(".", 1)[-1].lower()
            if e in ("pdf", "html", "htm", "aspx", "asp", "jsp", "php", "cgi", "do", "ashx"):
                ext = "." + e
        q = len(urllib.parse.parse_qsl(p.query, keep_blank_values=True))
        scheme = p.scheme.lower() if p.scheme.lower() in ("http", "https") else "other"
        return "%s://%s/<%dseg%s>?params=%d" % (scheme, hosts.name(p.hostname), len(segs), ext, q)
    except (ValueError, UnicodeError):
        return "<unparsable-url>"


def parse_raw_headers(raw):
    """HttpQueryInfo RAW_HEADERS_CRLF の文字列 -> (status, [(name, value), ...])"""
    lines = raw.replace("\r\n", "\n").split("\n")
    status = None
    headers = []
    for i, line in enumerate(lines):
        if i == 0:
            m = re.match(r"HTTP/[\d.]+\s+(\d{3})", line)
            if m:
                status = int(m.group(1))
            continue
        if ":" in line:
            name, value = line.split(":", 1)
            headers.append((name.strip().lower(), value.strip()))
    return status, headers


def header_values(headers, name):
    return [v for n, v in headers if n == name]


def safe_mime(value):
    v = value.split(";", 1)[0].strip().lower()
    return v if v in ("application/pdf", "text/html", "application/xhtml+xml", "application/octet-stream", "text/plain", "application/json", "text/xml", "application/xml") else "other"


def summarize_headers(headers):
    out = []
    ct = header_values(headers, "content-type")
    if ct: out.append("Content-Type=" + safe_mime(ct[0]))
    cl = header_values(headers, "content-length")
    if cl and re.fullmatch(r"[0-9]{1,15}", cl[0]): out.append("Content-Length=" + cl[0])
    for name in ("www-authenticate", "proxy-authenticate"):
        vals = header_values(headers, name)
        if vals:
            known = sorted({m.lower() for v in vals for m in re.findall(r"(?:^|,)\s*(Negotiate|NTLM|Basic|Digest|Bearer)(?=\s|,|$)", v, re.I)})
            out.append(name + " schemes=" + (",".join(known) or "other"))
    cookies = header_values(headers, "set-cookie")
    if cookies: out.append("Set-Cookie count=%d" % len(cookies))
    disp = header_values(headers, "content-disposition")
    if disp:
        kind = disp[0].split(";", 1)[0].strip().lower()
        out.append("Content-Disposition=%s filename=%s" % (kind if kind in ("inline", "attachment") else "other", "yes" if "filename" in disp[0].lower() else "no"))
    if header_values(headers, "cache-control"): out.append("Cache-Control present")
    return " ".join(out)


# ---------------------------------------------------------------- HTML sniff
class _Sniffer(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []          # {method, action, target, inputs:[(name,type,value)]}
        self._form = None
        self.meta_refresh = []   # (delay, url or None)
        self.embeds = []         # (tag, src, type, classid_present)
        self.scripts = []
        self._in_script = False
        self.title_present = False
        self._in_title = False
        self.title_text = []
        self.script_tags = 0
        self.external_scripts = 0
        self.onload_handlers = 0
        self.event_submit_handlers = 0
        self.buttons = 0
        self.inline_handlers = []
        self._select = None      # {name, multiple, disabled, options:[(value,selected,disabled)]}
        self._textarea = None    # {name, disabled, text:[]}
        self._option = None      # [value_or_None, selected, disabled, text:[]]

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        self.inline_handlers.extend(v for k, v in a.items() if k.startswith("on") and v)
        if "onload" in a:
            self.onload_handlers += 1
        if "onsubmit" in a:
            self.event_submit_handlers += 1
        if tag == "button":
            self.buttons += 1
        if tag == "form":
            self._form = {"method": (a.get("method") or "get").lower(),
                          "action": a.get("action", ""),
                          "target": a.get("target", ""),
                          "inputs": []}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append(
                (a.get("name", ""), (a.get("type") or "text").lower(),
                 a.get("value", "on" if (a.get("type") or "").lower()
                       in ("checkbox", "radio") else ""),
                 "checked" in a, "disabled" in a))
        elif tag == "select" and self._form is not None:
            self._select = {"name": a.get("name", ""), "multiple": "multiple" in a,
                            "disabled": "disabled" in a, "options": []}
            self._form.setdefault("selects", []).append(self._select)
        elif tag == "option" and self._select is not None:
            self._option = [a.get("value"), "selected" in a, "disabled" in a, []]
            self._select["options"].append(self._option)
        elif tag == "textarea" and self._form is not None:
            self._textarea = {"name": a.get("name", ""), "disabled": "disabled" in a,
                              "text": []}
            self._form.setdefault("textareas", []).append(self._textarea)
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.match(r"\s*([\d.]+)\s*(?:;\s*url\s*=\s*(.+))?$", a.get("content", ""), re.I)
            if m:
                url = (m.group(2) or "").strip().strip("'\"") or None
                self.meta_refresh.append((m.group(1), url))
        elif tag in ("iframe", "frame", "object", "embed"):
            src = a.get("src") or a.get("data") or ""
            self.embeds.append((tag, src, a.get("type", ""), bool(a.get("classid"))))
        elif tag == "script":
            self.script_tags += 1
            self.external_scripts += int(bool(a.get("src")))
            self._in_script = True
        elif tag == "title":
            self.title_present = True
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "form":
            self._form = None
            self._select = self._textarea = self._option = None
        elif tag == "select":
            self._select = self._option = None
        elif tag == "option":
            self._option = None
        elif tag == "textarea":
            self._textarea = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_title:
            self.title_text.append(data)
        if self._in_script:
            self.scripts.append(data)
        if self._option is not None:
            self._option[3].append(data)
        if self._textarea is not None:
            self._textarea["text"].append(data)


_JS_PATTERNS = [
    ("location=", re.compile(r"(?:window\.|document\.|top\.|parent\.)?location(?:\.href)?\s*=\s*['\"]([^'\"]+)['\"]")),
    ("location.replace/assign", re.compile(r"location\.(?:replace|assign)\s*\(\s*['\"]([^'\"]+)['\"]")),
    ("window.open", re.compile(r"window\.open\s*\(\s*['\"]([^'\"]+)['\"]")),
    ("form.submit", re.compile(r"\.submit\s*\(\s*\)")),
]



# Static diagnostic only. No script evaluation; names and values never leave memory.
_OPEN_CALL = re.compile(r"\bwindow\s*\.\s*open\s*\(", re.I)
_LITERAL_ARG = re.compile(r"\s*(?P<q>['\"])(?P<value>[^'\"\\\r\n]*)(?P=q)\s*(?P<end>[,)])")

def popup_diagnostic(sniffer):
    code = "\n".join(sniffer.scripts + sniffer.inline_handlers)
    counts = dict(open=0, literal=0, expression_or_unknown=0, blank=0,
                  named_target=0, form_target_match=0, submit=0, target_write=0,
                  action_write=0, close=0)
    targets = {f["target"] for f in sniffer.forms if f["target"]}
    for m in _OPEN_CALL.finditer(code):
        counts["open"] += 1
        a = _LITERAL_ARG.match(code, m.end())
        if not a:
            counts["expression_or_unknown"] += 1
            continue
        counts["literal"] += 1
        if not a["value"] or a["value"].lower() == "about:blank":
            counts["blank"] += 1
        if a["end"] == ",":
            b = _LITERAL_ARG.match(code, a.end())
            if b and b["value"] and not b["value"].startswith("_"):
                counts["named_target"] += 1
                if b["value"] in targets:
                    counts["form_target_match"] += 1
    for key, pattern in (("submit", r"\.submit\s*\("),
                         ("target_write", r"\.target\s*=(?!=)"),
                         ("action_write", r"\.action\s*=(?!=)"),
                         ("close", r"\bwindow\s*\.\s*close\s*\(")):
        counts[key] = len(re.findall(pattern, code, re.I))
    return "POPUP_DIAG " + " ".join(f"{k}={v}" for k,v in counts.items())


def javascript_diagnostic(sniffer):
    """Static hints only; never execute or fetch scripts, never expose source or values."""
    code = "\n".join(sniffer.scripts + sniffer.inline_handlers)
    patterns = {
        "submit": r"\.submit\s*\(|\.requestSubmit\s*\(",
        "open": r"\b(?:window\s*\.\s*)?open\s*\(",
        "value_write": r"(?:\.value|\[\s*['\"]value['\"]\s*\])\s*=(?!=)",
        "jquery_val": r"\.val\s*\(\s*[^)\s]",
        "ready": r"DOMContentLoaded|\.ready\s*\(|\b(?:window|document)\s*\.\s*onload\s*=",
        "activex": r"\bActiveXObject\b",
        "xhr_fetch": r"\bXMLHttpRequest\b|\bfetch\s*\(|\.ajax\s*\(",
        "timer": r"\b(?:setTimeout|setInterval)\s*\(",
        "close": r"\b(?:window\s*\.\s*)?close\s*\(",
    }
    vals = {key: len(re.findall(pat, code, re.I)) for key, pat in patterns.items()}
    vals["handlers"] = len(sniffer.inline_handlers)
    vals["external_uninspected"] = sniffer.external_scripts
    return "JS_DIAG " + " ".join("%s=%d" % (k, v) for k,v in vals.items())


def form_reference_diagnostic(form, sniffer):
    """Count named text controls literally referenced by inline JS; not proof of assignment."""
    code = "\n".join(sniffer.scripts + sniffer.inline_handlers)
    total = empty = nonempty = refs = empty_refs = 0
    for name, typ, value, *flags in form["inputs"]:
        if not name or typ != "text" or (len(flags) > 1 and flags[1]):
            continue
        total += 1
        empty += not bool(value)
        nonempty += bool(value)
        # Avoid false matches within longer identifiers.
        found = bool(re.search(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])", code))
        refs += found
        empty_refs += found and not bool(value)
    return "TEXT_DIAG total=%d empty=%d nonempty=%d inline_ref=%d empty_inline_ref=%d" % (total, empty, nonempty, refs, empty_refs)

def sniff_html(body, content_type, base_url, hosts, local_preview=None):
    """本文を保存・表示せず、遷移候補の構造だけ返す。"""
    charset = "utf-8"
    m = re.search(r"charset=([\w-]+)", content_type or "", re.I)
    if m:
        charset = m.group(1)
    try:
        text = body.decode(charset, errors="replace")
    except LookupError:
        text = body.decode("utf-8", errors="replace")
    s = _Sniffer()
    try:
        s.feed(text)
    except Exception:
        pass
    lines = ["HTML_DIAG forms=%d scripts=%d external_scripts=%d onload=%d onsubmit=%d buttons=%d" % (len(s.forms), s.script_tags, s.external_scripts, s.onload_handlers, s.event_submit_handlers, s.buttons)]
    lines.append(javascript_diagnostic(s))
    lines.append(popup_diagnostic(s))
    candidates = []  # (kind, absolute_url, form_or_None, describe)
    for delay, url in s.meta_refresh:
        if url:
            absu = urllib.parse.urljoin(base_url, url)
            lines.append("meta-refresh delay=%s -> %s" % (delay, redact_url(absu, hosts)))
            candidates.append(("meta-refresh", absu, None))
        else:
            lines.append("meta-refresh delay=%s (self)" % delay)
    for i, f in enumerate(s.forms):
        absu = urllib.parse.urljoin(base_url, f["action"] or base_url)
        fields = ",".join("field%d:%s" % (j+1, t if t in ("hidden", "text", "submit", "password", "file", "button", "checkbox", "radio", "image", "reset") else "other") for j, (n, t, *_) in enumerate(f["inputs"]))
        extra = ["select%d" % (j+1) for j, _ in enumerate(f.get("selects", []))]
        extra += ["textarea%d" % (j+1) for j, _ in enumerate(f.get("textareas", []))]
        if extra:
            fields = ",".join(([fields] if fields else []) + extra)
        lines.append("form[%d] method=%s target=%s action=%s fields=[%s]"
                     % (i, f["method"] if f["method"] in ("get", "post") else "other", f["target"] if f["target"] in ("_blank", "_self", "_parent", "_top") else ("named" if f["target"] else "-"), redact_url(absu, hosts), fields))
        lines.append("  FORM_DIAG[%d] %s" % (i, form_diagnostic(f)))
        lines.append("  " + form_reference_diagnostic(f, s))
        candidates.append(("form", absu, f))
    for tag, src, typ, classid in s.embeds:
        absu = urllib.parse.urljoin(base_url, src) if src else ""
        lines.append("%s type=%s classid=%s src=%s"
                     % (tag, safe_mime(typ) if typ else "-", "yes" if classid else "no",
                        redact_url(absu, hosts) if absu else "-"))
        if absu:
            candidates.append((tag, absu, None))
    script_text = "\n".join(s.scripts)
    for label, pat in _JS_PATTERNS:
        for m in pat.finditer(script_text):
            if m.groups() and m.group(1):
                if label == "window.open" and not re.match(r"\s*[,)]", script_text[m.end():]):
                    lines.append("script window.open (expression or unknown; not offered)")
                    continue
                absu = urllib.parse.urljoin(base_url, m.group(1))
                lines.append("script %s -> %s" % (label, redact_url(absu, hosts)))
                candidates.append(("script:" + label, absu, None))
            else:
                lines.append("script %s (present)" % label)
    if len(lines) == 2:
        lines.append("(no form/meta/embed/script-redirect structure found; "
                     "title=%s, bytes=%d)" % ("yes" if s.title_present else "no", len(body)))
    if local_preview is not None:
        local_preview(local_page_summary(s, candidates))
    return lines, candidates


def local_page_summary(sniffer, candidates):
    # Local display only. Never pass this string to logs, disk, or clipboard.
    def short(value):
        return " ".join(value.split())[:100] or "（空欄）"
    out = ["社内画面のみ・ログには含みません。", "ページタイトル: " + short("".join(sniffer.title_text))]
    for i, f in enumerate(sniffer.forms):
        out.append("フォーム %d: 送信ボタンの表示値" % i)
        for j, item in enumerate(f["inputs"]):
            if item[1] in ("submit", "button", "reset"):
                out.append("  %d: %s (%s)" % (j+1, short(item[2]), item[1]))
    out.append("遷移候補（番号はこのページ内だけで有効）")
    for i, (kind, url, form) in enumerate(candidates):
        out.append("  %d: %s%s" % (i, kind, " [送信制限あり]" if form is not None and form_submission(form, url) is None else ""))
    return "\n".join(out)


def form_diagnostic(form):
    """Only allowlisted type labels and counts. Never reveal field names/values."""
    from collections import Counter
    counts = Counter()
    blockers = Counter()
    if form["method"] not in ("get", "post"):
        blockers["unsupported_method"] += 1
    known = {"hidden", "text", "submit", "password", "file", "button", "checkbox",
             "radio", "image", "reset", "email", "number", "search", "tel", "url", "date"}
    for item in form["inputs"]:
        name, typ, value = item[:3]
        checked = item[3] if len(item) > 3 else False
        disabled = item[4] if len(item) > 4 else False
        kind = typ if typ in known else "other"
        if typ in ("password", "file"):
            blockers[kind] += 1
        if disabled or not name:
            counts["inactive"] += 1
            continue
        if typ in ("submit", "button", "image", "reset"):
            counts[kind] += 1
            continue
        if typ in ("checkbox", "radio") and not checked:
            counts[kind + "_unchecked"] += 1
            continue
        counts[kind] += 1
        if typ not in ("hidden", "password", "file"):
            blockers[kind] += 1
            counts[kind + ("_nonempty" if value else "_empty")] += 1
    for key, kind in (("selects", "select"), ("textareas", "textarea")):
        n = sum(bool(x["name"]) and not x["disabled"] for x in form.get(key, []))
        if n:
            counts[kind] += n
            blockers[kind] += n
    def fmt(c):
        return ",".join("%s:%d" % (k, v) for k, v in sorted(c.items())) or "none"
    return "fields=" + fmt(counts) + " blockers=" + fmt(blockers)


def form_submission(form, action_url):
    """ブラウザの通常送信を再現する。password/file があれば None。"""
    if form["method"] not in ("get", "post"):
        return None
    pairs = []
    for item in form["inputs"]:
        name, typ, value = item[:3]
        checked = item[3] if len(item) > 3 else False
        disabled = item[4] if len(item) > 4 else False
        if typ in ("password", "file"):
            return None
        if typ in ("submit", "button", "image", "reset"):
            continue
        if not name or disabled:
            continue
        if typ in ("checkbox", "radio") and not checked:
            continue
        if typ != "hidden":
            return None
        pairs.append((name, value))
    if any(x["name"] and not x["disabled"] for x in form.get("selects", []) + form.get("textareas", [])):
        return None
    encoded = urllib.parse.urlencode(pairs)
    if form["method"] == "post":
        return "POST", action_url, encoded.encode("utf-8"), \
            "application/x-www-form-urlencoded"
    parts = urllib.parse.urlsplit(action_url)
    return "GET", urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, encoded, "")), None, None


def redirect_method(status, method):
    if status in (301, 302, 303) and method not in ("GET", "HEAD"):
        return "GET"
    return method


# ---------------------------------------------------------------- WinINet
class WinINetError(Exception):
    def __init__(self, what, code):
        super().__init__(what)
        self.what = what
        self.code = code


class WinINet:
    INTERNET_OPEN_TYPE_PRECONFIG = 0
    INTERNET_SERVICE_HTTP = 3
    FLAG_RELOAD = 0x80000000
    FLAG_NO_CACHE_WRITE = 0x04000000
    FLAG_KEEP_CONNECTION = 0x00400000
    FLAG_NO_AUTO_REDIRECT = 0x00200000
    FLAG_SECURE = 0x00800000
    FLAG_NO_UI = 0x00000200
    QUERY_RAW_HEADERS_CRLF = 22
    OPT_CONNECT_TIMEOUT = 2
    OPT_RECEIVE_TIMEOUT = 6
    OPT_SEND_TIMEOUT = 5

    def __init__(self, user_agent):
        if os.name != "nt":
            raise RuntimeError("このプローブはWindows専用です(WinINet使用)。")
        import ctypes
        self.c = ctypes
        self.w = ctypes.WinDLL("wininet", use_last_error=True)
        w = self.w
        w.InternetOpenW.restype = ctypes.c_void_p
        w.InternetOpenW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32,
                                    ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        w.InternetConnectW.restype = ctypes.c_void_p
        w.InternetConnectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint16,
                                       ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32,
                                       ctypes.c_uint32, ctypes.c_size_t]
        w.HttpOpenRequestW.restype = ctypes.c_void_p
        w.HttpOpenRequestW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                       ctypes.c_wchar_p, ctypes.c_wchar_p,
                                       ctypes.POINTER(ctypes.c_wchar_p),
                                       ctypes.c_uint32, ctypes.c_size_t]
        w.HttpSendRequestW.restype = ctypes.c_int
        w.HttpSendRequestW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32,
                                       ctypes.c_void_p, ctypes.c_uint32]
        w.HttpQueryInfoW.restype = ctypes.c_int
        w.HttpQueryInfoW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
                                     ctypes.POINTER(ctypes.c_uint32),
                                     ctypes.POINTER(ctypes.c_uint32)]
        w.InternetReadFile.restype = ctypes.c_int
        w.InternetReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
        w.InternetSetOptionW.restype = ctypes.c_int
        w.InternetSetOptionW.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                         ctypes.c_void_p, ctypes.c_uint32]
        w.InternetCloseHandle.restype = ctypes.c_int
        w.InternetCloseHandle.argtypes = [ctypes.c_void_p]
        self.session = w.InternetOpenW(user_agent, self.INTERNET_OPEN_TYPE_PRECONFIG,
                                       None, None, 0)
        if not self.session:
            raise WinINetError("InternetOpen", ctypes.get_last_error())
        for opt, ms in ((self.OPT_CONNECT_TIMEOUT, 15000),
                        (self.OPT_SEND_TIMEOUT, 15000),
                        (self.OPT_RECEIVE_TIMEOUT, 60000)):
            v = ctypes.c_uint32(ms)
            w.InternetSetOptionW(self.session, opt, ctypes.byref(v), 4)

    def close(self):
        if getattr(self, "session", None):
            self.w.InternetCloseHandle(self.session)
            self.session = None

    def request(self, method, url, body=None, content_type=None, referer=None):
        """1回だけ送る(自動リダイレクトなし)。戻り値: (status, headers, read_fn, close_fn)"""
        c, w = self.c, self.w
        p = urllib.parse.urlsplit(url)
        secure = p.scheme.lower() == "https"
        port = p.port or (443 if secure else 80)
        obj = p.path or "/"
        if p.query:
            obj += "?" + p.query
        conn = w.InternetConnectW(self.session, p.hostname, port, None, None,
                                  self.INTERNET_SERVICE_HTTP, 0, 0)
        if not conn:
            raise WinINetError("InternetConnect", c.get_last_error())
        flags = (self.FLAG_NO_AUTO_REDIRECT | self.FLAG_KEEP_CONNECTION |
                 self.FLAG_RELOAD | self.FLAG_NO_CACHE_WRITE | self.FLAG_NO_UI)
        if secure:
            flags |= self.FLAG_SECURE
        req = w.HttpOpenRequestW(conn, method, obj, "HTTP/1.1", referer, None, flags, 0)
        if not req:
            err = c.get_last_error()
            w.InternetCloseHandle(conn)
            raise WinINetError("HttpOpenRequest", err)
        headers = ("Accept: text/html,application/xhtml+xml,application/pdf,*/*;q=0.8\r\n"
                   "Accept-Language: ja-JP,ja;q=0.9,en;q=0.5\r\n")
        if content_type:
            headers += "Content-Type: %s\r\n" % content_type
        body_buf = c.create_string_buffer(body, len(body)) if body else None
        ok = w.HttpSendRequestW(req, headers, len(headers),
                                body_buf, len(body) if body else 0)
        if not ok:
            err = c.get_last_error()
            w.InternetCloseHandle(req)
            w.InternetCloseHandle(conn)
            raise WinINetError("HttpSendRequest", err)
        # raw headers
        size = c.c_uint32(0)
        w.HttpQueryInfoW(req, self.QUERY_RAW_HEADERS_CRLF, None, c.byref(size), None)
        buf = c.create_unicode_buffer(max(size.value // 2 + 2, 1024))
        size = c.c_uint32(c.sizeof(buf))
        if not w.HttpQueryInfoW(req, self.QUERY_RAW_HEADERS_CRLF, buf, c.byref(size), None):
            err = c.get_last_error()
            w.InternetCloseHandle(req)
            w.InternetCloseHandle(conn)
            raise WinINetError("HttpQueryInfo", err)
        status, hdrs = parse_raw_headers(buf.value)

        def read_chunk(n=65536):
            data = c.create_string_buffer(n)
            got = c.c_uint32(0)
            if not w.InternetReadFile(req, data, n, c.byref(got)):
                raise WinINetError("InternetReadFile", c.get_last_error())
            return data.raw[:got.value]

        def close():
            w.InternetCloseHandle(req)
            w.InternetCloseHandle(conn)

        return status, hdrs, read_chunk, close


# ---------------------------------------------------------------- main flow
class Logger:
    def __init__(self, path=None):
        self.lines = []
        self.path = path

    def __call__(self, line=""):
        print(line, flush=True)
        self.lines.append(line)

    def flush(self):
        if self.path:
            with open(self.path, "w", encoding="utf-8") as f:
                f.write("\n".join(self.lines) + "\n")


def read_upto(read_chunk, limit):
    chunks, total = [], 0
    while total < limit:
        chunk = read_chunk(min(65536, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def save_pdf(read_chunk, first, dest, log, cancelled=None):
    cancelled = cancelled or (lambda: False)
    if os.path.exists(dest):
        log("STOP: 保存先が既にあります(上書きしません)。")
        return False
    tmp = dest + ".part"
    if os.path.exists(tmp):
        log("STOP: 一時ファイルが既にあります。")
        return False
    size = 0
    tail = b""
    sha = hashlib.sha256()
    try:
        with open(tmp, "xb") as f:
            chunk = first
            while chunk:
                if cancelled():
                    raise InterruptedError("cancelled")
                size += len(chunk)
                if size > MAX_PDF_BYTES:
                    raise ValueError("PDFが上限サイズを超えました")
                sha.update(chunk)
                tail = (tail + chunk)[-4096:]
                f.write(chunk)
                chunk = read_chunk()
        if not tail.rstrip().endswith(b"%%EOF"):
            raise ValueError("%%EOF が確認できません(不完全な可能性)")
        os.rename(tmp, dest)  # Windowsでは既存ファイルがあると失敗する
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    log("SAVED: size=%d" % size)
    log("次に手動保存PDFと、図番・ページ数・スタンプ・内容を目視比較してください。")
    return True


def ask_yes(prompt):
    try:
        return input(prompt + " [y/N] ").strip().lower() == "y"
    except EOFError:
        return False


def run(url, save_dest, log, hosts, user_agent, confirm=None, choose=None, cancelled=None, local_preview=None):
    confirm = confirm or ask_yes
    choose = choose or (lambda prompt, options: input(prompt).strip())
    cancelled = cancelled or (lambda: False)
    p = urllib.parse.urlsplit(url)
    if p.scheme.lower() not in ("http", "https") or not p.hostname \
            or p.username or p.password:
        log("STOP: http/https のURLのみ対応します(認証情報付きURL不可)。")
        return 4
    net = WinINet(user_agent)
    method, body, ctype, referer = "GET", None, None, None
    visited = set()
    try:
        for step in range(1, MAX_STEPS + 1):
            if cancelled():
                log("STOP: 中止しました。")
                return 3
            p = urllib.parse.urlsplit(url)
            if p.scheme.lower() not in ("http", "https") or not p.hostname or p.username or p.password:
                log("STOP: 安全なHTTP(S) URLではありません。")
                return 3
            key = hashlib.sha256((method + " " + url).encode() + b"\0" + (body or b"")).hexdigest()
            if key in visited:
                log("STOP: 同じ遷移の繰り返しを検出しました。")
                return 3
            visited.add(key)
            log("STEP %d %s %s" % (step, method, redact_url(url, hosts)))
            try:
                status, hdrs, read_chunk, close = net.request(
                    method, url, body, ctype, referer)
            except WinINetError as e:
                log("ERROR: %s failed, WinINet error=%d" % (e.what, e.code))
                log("  (12029=接続不可 12007=名前解決 12152=応答不正 "
                    "12030=接続切断 12002=タイムアウト 等)")
                return 4
            try:
                log("  -> HTTP %s %s" % (status, summarize_headers(hdrs)))
                locations = header_values(hdrs, "location")
                if status in (301, 302, 303, 307, 308) and locations:
                    nxt = urllib.parse.urljoin(url, locations[0])
                    if urllib.parse.urlsplit(url).scheme == "https" \
                            and urllib.parse.urlsplit(nxt).scheme == "http":
                        log("  NOTE: https -> http への転送です(元の流れ通りか確認)。")
                    log("  redirect -> %s" % redact_url(nxt, hosts))
                    a, b = urllib.parse.urlsplit(url), urllib.parse.urlsplit(nxt)
                    if (a.scheme.lower(), a.hostname, a.port) != (b.scheme.lower(), b.hostname, b.port):
                        if not confirm("別の接続先へのHTTP転送を続けますか？\n" + redact_url(nxt, hosts)):
                            log("STOP: 接続先変更を承認しなかったため停止。")
                            return 3
                    referer, url = url, nxt
                    method = redirect_method(status, method)
                    if method == "GET":
                        body, ctype = None, None
                    continue
                if status in (401, 407):
                    log("STOP: WinINetの自動認証でも %d が返りました。" % status)
                    log("  認証方式は上の schemes を参照。ゾーン設定で自動ログオンが"
                        "無効、またはブラウザ側だけが持つセッションが前提の可能性。")
                    return 3
                if status != 200:
                    log("STOP: HTTP %s で停止します。" % status)
                    return 3
                ctype_h = (header_values(hdrs, "content-type") or [""])[0]
                first = read_upto(read_chunk, 16)
                is_pdf = first.startswith(b"%PDF-")
                if is_pdf:
                    log("  PDF detected: signature=1")
                    if not save_dest:
                        log("STOP: 保存指定なしのため全量は読みません。")
                        log("  PDF保存を有効にして再試験し、手動保存と比較してください。")
                        return 2
                    return 0 if save_pdf(read_chunk, first, save_dest, log, cancelled) else 3
                body_bytes = first + read_upto(read_chunk, MAX_HTML_BYTES - len(first))
                looks_html = b"<html" in body_bytes[:4096].lower() or \
                    b"<!doctype" in body_bytes[:4096].lower() or \
                    "text/html" in ctype_h.lower()
                if not looks_html:
                    log("STOP: HTMLでもPDFでもない応答です。本文は出力しません。")
                    return 3
                lines, candidates = sniff_html(body_bytes, ctype_h, url, hosts, local_preview)
                for line in lines:
                    log("  " + line)
                if not candidates:
                    log("STOP: 追える遷移候補がありません。JS実行が必須の可能性。")
                    return 3
                for i, (kind, absu, form) in enumerate(candidates):
                    log("  CANDIDATE step=%d index=%d kind=%s form_blocked=%d" % (step, i, kind, form is not None and form_submission(form, absu) is None))
                # 候補選択: 1件なら確認、複数なら番号選択
                chosen = None
                if len(candidates) == 1:
                    kind, absu, form = candidates[0]
                    if confirm("この遷移を続けますか? %s -> %s"
                               % (kind, redact_url(absu, hosts))):
                        chosen = candidates[0]
                else:
                    for i, (kind, absu, form) in enumerate(candidates):
                        log("  candidate[%d] %s -> %s"
                            % (i, kind, redact_url(absu, hosts)))
                    try:
                        sel = choose("続ける候補番号(空欄で停止): ",
                                 ["%s -> %s" % (k, redact_url(u, hosts)) for k,u,f in candidates]).strip()
                    except EOFError:
                        sel = ""
                    if sel.isdigit() and int(sel) < len(candidates):
                        chosen = candidates[int(sel)]
                if not chosen:
                    log("STOP: ユーザー判断で停止しました。")
                    return 3
                kind, absu, form = chosen
                log("  SELECTED step=%d index=%d kind=%s" % (step, next(i for i,c in enumerate(candidates) if c is chosen), kind))
                referer = url
                if form is not None:
                    sub = form_submission(form, absu)
                    if sub is None:
                        log("BLOCKED_FORM " + form_diagnostic(form))
                        log("STOP: 有効なhidden以外の入力を含むフォーム、または未対応方式は送信しません。")
                        return 3
                    if not confirm("フォーム送信を実行しますか？ 正規の図面取得処理と確認できる場合のみ続けてください。\n" + redact_url(absu, hosts)):
                        log("STOP: フォーム送信を中止しました。")
                        return 3
                    method, url, body, ctype = sub
                else:
                    method, url, body, ctype = "GET", absu, None, None
            finally:
                close()
        log("STOP: 最大ステップ数に達しました。")
        return 3
    finally:
        net.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="WinINet直接取得プローブ(研究用)")
    ap.add_argument("--save", metavar="FILE",
                    help="PDFに到達したらこのファイルへ保存(上書き禁止)")
    ap.add_argument("--log", metavar="FILE", help="伏せ字済みログの保存先")
    ap.add_argument("--url-file", metavar="FILE",
                    help="URLを書いたローカルファイル(1行目)。未指定なら非表示入力")
    ap.add_argument("--ua", choices=("ie11", "probe"), default="ie11",
                    help="User-Agent。既定はIE11互換(サーバー側分岐の再現)")
    args = ap.parse_args(argv)
    log = Logger(args.log)
    try:
        if args.url_file:
            with open(args.url_file, encoding="utf-8") as f:
                url = f.readline().strip()
        else:
            url = getpass.getpass("元の図面URLを貼り付けてEnter(表示されません): ").strip()
        if not url:
            log("STOP: URLが空です。")
            return 4
        log("PdfDirectProbe v0.7 ua=%s save=%s" % (args.ua, bool(args.save)))
        return run(url, args.save, log, HostMapper(False),
                   UA_IE11 if args.ua == "ie11" else UA_PROBE)
    except Exception as e:  # URLや本文を含む例外文は出さない
        log("ERROR: %s" % type(e).__name__)
        return 4
    finally:
        log.flush()



# ---------------------------------------------------------------- GUI v0.7
# All widget access is on the Tk main thread. WinINet runs on a worker.
def gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, simpledialog
    import queue, threading
    from pathlib import Path

    root = tk.Tk()
    root.title("PDF Direct Probe v0.7 — 直接取得研究")
    root.geometry("800x620")
    root.minsize(660, 480)
    q = queue.Queue()
    stop = threading.Event()
    running = False
    lines = []
    url_var = tk.StringVar()
    reveal = tk.BooleanVar(value=False)
    save_var = tk.BooleanVar(value=True)
    dest = tk.StringVar(value=str(Path.home() / "probe1.pdf"))
    ua = tk.StringVar(value="ie11")
    preview_var = tk.BooleanVar(value=True)
    status = tk.StringVar(value="待機中 — 許可された図面1件のみ")
    outer = ttk.Frame(root, padding=12)
    outer.pack(fill="both", expand=True)
    ttk.Label(outer, text="PDF直接取得プローブ", font=("Segoe UI", 15, "bold")).pack(anchor="w")
    ttk.Label(outer, text="WinINetによる1件試験 / Edgeと同じCitrix環境で実行").pack(anchor="w", pady=(0,10))
    fields = ttk.Frame(outer)
    fields.pack(fill="x")
    fields.columnconfigure(1, weight=1)
    ttk.Label(fields, text="元の図面URL").grid(row=0,column=0,sticky="w",padx=(0,8))
    entry = ttk.Entry(fields, textvariable=url_var, show="*")
    entry.grid(row=0,column=1,sticky="ew")
    ttk.Checkbutton(fields,text="表示",variable=reveal,command=lambda:entry.configure(show="" if reveal.get() else "*")).grid(row=0,column=2,padx=4)
    ttk.Checkbutton(fields,text="PDFを保存",variable=save_var).grid(row=1,column=0,sticky="w",pady=8)
    dest_entry=ttk.Entry(fields,textvariable=dest)
    dest_entry.grid(row=1,column=1,sticky="ew",pady=8)
    def browse():
        x=filedialog.asksaveasfilename(parent=root,defaultextension=".pdf",initialfile="probe1.pdf",filetypes=[("PDF","*.pdf")])
        if x: dest.set(x)
    browse_btn=ttk.Button(fields,text="参照…",command=browse)
    browse_btn.grid(row=1,column=2,padx=4)
    ttk.Label(fields,text="User-Agent").grid(row=2,column=0,sticky="w")
    ua_box=ttk.Combobox(fields,textvariable=ua,values=("ie11","probe"),state="readonly",width=12)
    ua_box.grid(row=2,column=1,sticky="w")
    ttk.Checkbutton(outer,text="ページタイトル・送信ボタン名を社内画面だけで確認（ログ非出力）",variable=preview_var).pack(anchor="w",pady=(6,0))
    ttk.Label(outer,text="認証・スタンプを維持し、HTML遷移は確認してから実行。既存PDFは上書きしません。",wraplength=720).pack(anchor="w",pady=8)
    bar=ttk.Frame(outer);bar.pack(fill="x",pady=(0,6))
    def append(line):
        lines.append(line)
        output.configure(state="normal"); output.insert("end",line+"\n");output.see("end");output.configure(state="disabled")
    def set_busy(busy):
        nonlocal running
        running=busy
        for w in (entry,dest_entry,browse_btn,start_btn): w.configure(state="disabled" if busy else "normal")
        ua_box.configure(state="disabled" if busy else "readonly")
        cancel_btn.configure(state="normal" if busy else "disabled")
    def worker(url,target,agent,preview):
        def log(line=""): q.put(("log",line))
        def ask(kind,prompt,opts=None):
            if stop.is_set(): return False if kind=="confirm" else ""
            reply=queue.Queue(maxsize=1)
            q.put(("ask",kind,prompt,opts,reply))
            while not stop.is_set():
                try: return reply.get(timeout=.15)
                except queue.Empty: pass
            return False if kind=="confirm" else ""
        code=4
        try:
            log("PdfDirectProbe GUI v0.7 ua=%s save=%s"%(agent,bool(target)))
            code=run(url,target,log,HostMapper(False),UA_IE11 if agent=="ie11" else UA_PROBE,
                     confirm=lambda prompt:ask("confirm",prompt),choose=lambda prompt,opts:ask("choose",prompt,opts),cancelled=stop.is_set,
                     local_preview=(lambda summary:ask("preview",summary)) if preview else None)
        except WinINetError as exc: log("ERROR: %s WinINet error=%d"%(exc.what,exc.code))
        except InterruptedError: log("STOP: 中止しました。")
        except Exception as exc: log("ERROR: "+type(exc).__name__)
        finally: q.put(("done",code))
    def start():
        if running: return
        url=url_var.get().strip()
        try:
            p=urllib.parse.urlsplit(url)
            if p.scheme.lower() not in ("http","https") or not p.hostname or p.username or p.password: raise ValueError
            _=p.port
        except ValueError:
            messagebox.showerror("入力確認","認証情報を含まないHTTP(S)の元URLを入力してください。",parent=root);return
        target=None
        if save_var.get():
            raw=dest.get().strip()
            if not raw:
                messagebox.showerror("入力確認","PDF保存先を指定してください。",parent=root);return
            target=str(Path(raw).expanduser().absolute())
            if Path(target).suffix.lower()!=".pdf" or not Path(target).parent.is_dir() or Path(target).exists() or Path(target+".part").exists():
                messagebox.showerror("保存先確認","存在するフォルダ内の未使用PDFファイル名を指定してください。",parent=root);return
        if os.name!="nt":
            messagebox.showerror("実行環境","Windows専用です。",parent=root);return
        if not messagebox.askyesno("試験開始","社内規則で許可された図面1件を、元URLから正規の認証経路で取得する試験を開始しますか？",parent=root):return
        lines.clear();output.configure(state="normal");output.delete("1.0","end");output.configure(state="disabled")
        stop.clear();set_busy(True);status.set("通信中…")
        threading.Thread(target=worker,args=(url,target,ua.get(),preview_var.get()),daemon=True).start()
    def cancel():
        stop.set();status.set("中止要求済み — 現在の通信の終了を待っています")
    def export():
        if not lines:return
        path=filedialog.asksaveasfilename(parent=root,defaultextension=".log",initialfile="probe1.log",filetypes=[("ログ","*.log"),("テキスト","*.txt")])
        if path:
            try:
                with open(path,"x",encoding="utf-8") as f:f.write("\n".join(lines)+"\n")
            except FileExistsError:messagebox.showwarning("保存先","既存ログは上書きしません。別名を指定してください。",parent=root)
            except OSError:messagebox.showerror("保存失敗","ログを書き込めませんでした。",parent=root)
    start_btn=ttk.Button(bar,text="1件の取得試験を開始",command=start);start_btn.pack(side="left")
    cancel_btn=ttk.Button(bar,text="中止",command=cancel,state="disabled");cancel_btn.pack(side="left",padx=6)
    ttk.Button(bar,text="ログ保存…",command=export).pack(side="right")
    def copy():
        root.clipboard_clear();root.clipboard_append("\n".join(lines))
    ttk.Button(bar,text="ログコピー",command=copy).pack(side="right",padx=6)
    frame=ttk.Frame(outer);frame.pack(fill="both",expand=True)
    scrollbar=ttk.Scrollbar(frame);scrollbar.pack(side="right",fill="y")
    output=tk.Text(frame,wrap="word",state="disabled",font=("Consolas",10),yscrollcommand=scrollbar.set)
    output.pack(side="left",fill="both",expand=True);scrollbar.configure(command=output.yview)
    ttk.Label(outer,textvariable=status).pack(anchor="w",pady=(8,2))
    ttk.Label(outer,text="ログは伏せ字ですが、社外共有前に確認してください。PDFの図番・ページ数・スタンプは手動保存と比較してください。",wraplength=720).pack(anchor="w")
    def pump():
        try:
            while True:
                m=q.get_nowait()
                if m[0]=="log":append(m[1])
                elif m[0]=="ask":
                    _,kind,prompt,opts,reply=m
                    result=False if kind=="confirm" else ""
                    if not stop.is_set():
                        if kind=="confirm":result=messagebox.askyesno("遷移の確認",prompt,parent=root)
                        elif kind=="preview":messagebox.showinfo("社内確認のみ（ログ非出力）",prompt,parent=root)
                        else:
                            opts_text="\n".join("%d: %s"%(i,x) for i,x in enumerate(opts))
                            result=simpledialog.askstring("遷移候補",prompt+"\n\n"+opts_text,parent=root) or ""
                    reply.put(result)
                elif m[0]=="done":
                    set_busy(False)
                    label={0:"PDF保存成功 — 内容の目視比較が必要",2:"PDF検出・未保存",3:"停止 — ログを確認",4:"エラー — ログを確認"}.get(m[1],"終了")
                    if stop.is_set() and m[1]!=0:label="中止 — ログを確認"
                    status.set(label);append("RESULT code=%s"%m[1])
        except queue.Empty: pass
        root.after(80,pump)
    def closing():
        if running:
            cancel();messagebox.showinfo("通信中","中止を要求しました。通信の終了後に閉じてください。",parent=root)
        else:root.destroy()
    root.protocol("WM_DELETE_WINDOW",closing)
    root.after(80,pump);entry.focus_set();root.mainloop()

if __name__ == "__main__":
    if len(sys.argv)>1:
        sys.exit(main())
    gui()
