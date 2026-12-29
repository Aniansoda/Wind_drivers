#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wind 驱动 授权后台 · 单文件 · 只用标准库（兼容 Python 3.6+）

功能：
  · 登录鉴权（PBKDF2-SHA256，登录失败锁定）
  · 生成授权串：档位 1/3/6/12 个月 + 自定义天数，可指定生效时间、绑定设备、备注客户
  · 批量生成、列表搜索、状态筛选、剩余天数
  · 续费/延长：追加到原到期日 或 从今天重算
  · 吊销 / 恢复 / 删除 / 导出 CSV / 审计日志
  · HTTP API：/api/issue（签发，给 CI）、/api/verify（校验）、/api/report（刷入上报）
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.parse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lic

APP_DIR = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.path.join(APP_DIR, "config.json")
DB_PATH = os.path.join(APP_DIR, "windlic.db")

STATE = {"cfg": None, "sessions": {}, "lock": threading.Lock(), "fails": {}}

TIER_CHOICES = [(1, "1 个月 · 30 天"), (3, "3 个月 · 90 天"),
                (6, "6 个月 · 180 天"), (12, "12 个月 · 365 天")]

CSS = """
*{box-sizing:border-box}
body{margin:0;padding:14px;font:15px/1.55 -apple-system,system-ui,"PingFang SC",sans-serif;
     background:#0f1216;color:#dfe6ee}
h1{font-size:19px;margin:0 0 12px}
h2{font-size:15px;margin:20px 0 8px;color:#8fb7e8}
a{color:#6cb6ff;text-decoration:none}
.card{background:#161b22;border:1px solid #232c37;border-radius:10px;padding:14px;margin-bottom:14px}
.row{display:flex;gap:10px;flex-wrap:wrap}
.row>*{flex:1 1 150px}
label{display:block;font-size:12px;color:#8b98a8;margin:8px 0 3px}
input,select,button,textarea{width:100%;padding:9px 10px;border-radius:8px;border:1px solid #2b3644;
     background:#0d1117;color:#e6edf3;font-size:15px}
input[type=checkbox]{width:auto}
button{background:#1f6feb;border-color:#1f6feb;font-weight:600;cursor:pointer;margin-top:12px}
button.ghost{background:#21262d;border-color:#30363d;font-weight:500}
button.danger{background:#8b2c2c;border-color:#8b2c2c}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:7px 6px;border-bottom:1px solid #21262d;text-align:left;vertical-align:top}
th{color:#8b98a8;font-weight:500;font-size:12px}
code,.tok{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}
.tok{display:block;background:#0d1117;border:1px dashed #2b3644;border-radius:8px;padding:10px;margin:8px 0}
.badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:11px}
.ok{background:#1b3a24;color:#5ddc8a}.warn{background:#3d3115;color:#e3b341}
.bad{background:#3d1a1a;color:#f47c7c}.mute{background:#232a33;color:#93a1b1}
.metric{display:flex;gap:10px;flex-wrap:wrap}
.metric div{flex:1 1 80px;background:#0d1117;border:1px solid #232c37;border-radius:8px;padding:9px}
.metric b{display:block;font-size:19px}
.metric span{font-size:11px;color:#8b98a8}
.msg{padding:9px 12px;border-radius:8px;margin-bottom:12px;font-size:13px}
.msg.e{background:#3d1a1a;color:#ffb4b4}.msg.i{background:#16324a;color:#a8d5ff}
form.inline{display:inline}
.tiny{font-size:11px;color:#7d8a99}
"""


# ---------------------------------------------------------------- 配置/存储
def load_cfg():
    with open(CFG_PATH, "r") as f:
        return json.load(f)


def save_cfg(cfg):
    tmp = CFG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CFG_PATH)


_TL = threading.local()


def db():
    """每线程记账：请求结束统一回滚+关闭，任何异常路径都不会把写锁留在库上"""
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=20000")
    lst = getattr(_TL, "conns", None)
    if lst is None:
        lst = _TL.conns = []
    lst.append(conn)
    return conn


@contextmanager
def dbc():
    """db() 的事务包装：正常提交、异常回滚（关闭交给请求收尾的 _close_all）"""
    conn = db()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def _close_all():
    for c in getattr(_TL, "conns", []) or []:
        try:
            c.rollback()
        except Exception:
            pass
        try:
            c.close()
        except Exception:
            pass
    _TL.conns = []


def init_db():
    conn = db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS keys(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key_id INTEGER UNIQUE NOT NULL,
      token TEXT NOT NULL,
      tier INTEGER NOT NULL,
      days INTEGER NOT NULL,
      issue_ts INTEGER NOT NULL,
      expire_ts INTEGER NOT NULL,
      hwid TEXT DEFAULT '',
      customer TEXT DEFAULT '',
      note TEXT DEFAULT '',
      status TEXT DEFAULT 'active',
      created_ts INTEGER NOT NULL,
      revoked_ts INTEGER DEFAULT 0,
      extend_cnt INTEGER DEFAULT 0,
      report_cnt INTEGER DEFAULT 0,
      last_report_ts INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ts INTEGER NOT NULL, who TEXT, action TEXT, detail TEXT
    );
    CREATE TABLE IF NOT EXISTS reports(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key_id INTEGER, ts INTEGER, ip TEXT, hwid TEXT, action TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_keys_exp ON keys(expire_ts);
    """)
    conn.commit()
    conn.close()


def audit(action, detail="", who="admin"):
    conn = db()
    conn.execute("INSERT INTO audit(ts,who,action,detail) VALUES(?,?,?,?)",
                 (int(time.time()), who, action, detail))
    conn.commit()
    conn.close()


def pw_hash(password, salt_hex):
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 120000)
    return dk.hex()


# ---------------------------------------------------------------- HTML
def esc(s):
    return (str(s if s is not None else "")
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def fmt_ts(ts):
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def days_left(expire_ts):
    return int((expire_ts - time.time()) // 86400)


def status_of(r):
    if r["status"] == "revoked":
        return ("已吊销", "bad")
    if r["expire_ts"] <= time.time():
        return ("已到期", "mute")
    d = days_left(r["expire_ts"])
    if d <= 7:
        return ("%d 天后到期" % d, "warn")
    return ("生效中 · %d 天" % d, "ok")


def page(title, body, msg="", user=""):
    head = """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title><style>%s</style></head><body>
""" % (esc(title), CSS)
    bar = ""
    if user:
        bar = """<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
<b>wind 授权后台</b><span class="tiny">%s ·
<form class="inline" method="post" action="/logout"><button class="ghost" style="width:auto;margin:0;padding:4px 10px">退出</button></form>
</span></div>""" % esc(user)
    m = ('<div class="msg %s">%s</div>' % ("e" if msg.startswith("!") else "i", esc(msg.lstrip("!")))) if msg else ""
    return head + bar + m + body + "</body></html>"


def cur_user(h):
    c = h.headers.get("Cookie", "")
    for part in c.split(";"):
        if "=" not in part:
            continue
        k, v = part.strip().split("=", 1)
        if k != "windlic_sid":
            continue
        with STATE["lock"]:
            s = STATE["sessions"].get(v)
            if s and s["exp"] > time.time():
                return v, s
    return None, None


# ---------------------------------------------------------------- 业务
def create_keys(cfg, start_ts, days, tier, count, customer, note, hwid):
    secret = bytes.fromhex(cfg["lic_secret"])
    out = []
    conn = db()
    now = int(time.time())
    for _ in range(count):
        while True:
            key_id = secrets.randbelow(0xFFFFFFFF - 1) + 1
            if not conn.execute("SELECT 1 FROM keys WHERE key_id=?", (key_id,)).fetchone():
                break
        hh = lic.hwid_hash(hwid) if hwid else 0
        expire = start_ts + days * 86400
        tok = lic.build_token(secret, key_id, start_ts, expire, tier, hh)
        conn.execute("""INSERT INTO keys(key_id,token,tier,days,issue_ts,expire_ts,hwid,
                        customer,note,status,created_ts) VALUES(?,?,?,?,?,?,?,?,?, 'active', ?)""",
                     (key_id, tok, tier, days, start_ts, expire, hwid or "", customer or "", note or "", now))
        out.append((key_id, tok, expire))
    conn.commit()
    conn.close()
    audit("generate", "count=%d tier=%d days=%d customer=%s" % (count, tier, days, customer or "-"))
    return out


def list_keys(q="", status="all"):
    conn = db()
    sql = "SELECT * FROM keys WHERE 1=1"
    args = []
    if q:
        sql += " AND (customer LIKE ? OR note LIKE ? OR hwid LIKE ? OR CAST(key_id AS TEXT) LIKE ? OR token LIKE ?)"
        like = "%" + q + "%"
        args += [like] * 5
    rows = conn.execute(sql + " ORDER BY id DESC LIMIT 500", args).fetchall()
    conn.close()
    out = []
    now = time.time()
    for r in rows:
        st = "revoked" if r["status"] == "revoked" else ("expired" if r["expire_ts"] <= now else "active")
        if status != "all" and st != status:
            continue
        out.append(r)
    return out


def extend_key(key_id, days, mode):
    cfg = STATE["cfg"]
    secret = bytes.fromhex(cfg["lic_secret"])
    conn = db()
    r = conn.execute("SELECT * FROM keys WHERE key_id=?", (key_id,)).fetchone()
    if not r:
        conn.close()
        return None, "密钥不存在"
    now = int(time.time())
    base = r["expire_ts"] if (mode == "append" and r["expire_ts"] > now) else now
    expire = base + days * 86400
    hh = lic.hwid_hash(r["hwid"]) if r["hwid"] else 0
    tok = lic.build_token(secret, key_id, r["issue_ts"], expire, r["tier"], hh)
    conn.execute("UPDATE keys SET token=?, expire_ts=?, days=days+?, extend_cnt=extend_cnt+1,"
                 " status='active', revoked_ts=0 WHERE key_id=?",
                 (tok, expire, days, key_id))
    conn.commit()
    conn.close()
    audit("extend", "key_id=%d +%dd mode=%s -> %s" % (key_id, days, mode, fmt_ts(expire)))
    return (key_id, tok, expire), None


# ---------------------------------------------------------------- 路由
class Handler(BaseHTTPRequestHandler):
    server_version = "windlic/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # ---------- 基础
    def send_html(self, body, code=200, cookie=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def redirect(self, to, cookie=None):
        # HTTP 头只能是 latin-1；中文一律 percent-encode，别让它抛 UnicodeEncodeError
        try:
            to.encode("latin-1")
        except UnicodeEncodeError:
            parts = urllib.parse.urlsplit(to)
            to = urllib.parse.urlunsplit((
                parts.scheme, parts.netloc, urllib.parse.quote(parts.path),
                urllib.parse.quote(parts.query, safe="=&"), parts.fragment))
        self.send_response(303)
        self.send_header("Location", to)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    def authed(self):
        sid, s = cur_user(self)
        if not s:
            self.redirect("/login")
            return None
        return s

    def csrf_ok(self, f):
        sid, s = cur_user(self)
        return bool(s) and hmac.compare_digest(str(f.get("csrf", "")), s["csrf"])

    # ---------- GET
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        path, qs = u.path, urllib.parse.parse_qs(u.query)
        try:
            if path == "/login":
                return self.send_html(page("登录", """<div class="card"><h1>wind 授权后台</h1>
<form method="post" action="/login">
<label>账号</label><input name="u" autocomplete="username">
<label>密码</label><input name="p" type="password" autocomplete="current-password">
<button>登录</button></form></div>""", qs.get("m", [""])[0]))
            if path == "/api/verify":
                return self.api_verify(qs)
            if path in ("/admin.html", "/admin"):
                return self.serve_static("admin.html")
            if path == "/api/keys":
                return self.api_keys(qs)
            if path == "/api/stats":
                return self.api_stats()
            s = self.authed()
            if not s:
                return
            if path == "/":
                return self.page_dashboard(s, qs)
            if path == "/export.csv":
                return self.export_csv()
            if path == "/audit":
                return self.page_audit(s)
            self.send_html(page("404", "<div class='card'>页面不存在</div>", "", s["user"]), 404)
        except BrokenPipeError:
            pass
        except Exception as e:  # noqa
            self.send_html(page("错误", "<div class='card'>内部错误：%s</div>" % esc(e)), 500)
        finally:
            _close_all()

    # ---------- POST
    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        try:
            if u.path == "/login":
                return self.do_login()
            if u.path == "/api/issue":
                return self.api_issue()
            if u.path == "/api/report":
                return self.api_report()
            if u.path in ("/api/extend", "/api/revoke", "/api/restore", "/api/delete", "/api/new"):
                return self.api_op(u.path)
            s = self.authed()
            if not s:
                return
            f = self.form()
            if not self.csrf_ok(f):
                return self.send_html(page("拒绝", "<div class='card'>CSRF 校验失败，请刷新重试</div>", "", s["user"]), 400)
            if u.path == "/logout":
                sid, _ = cur_user(self)
                with STATE["lock"]:
                    STATE["sessions"].pop(sid, None)
                return self.redirect("/login", "windlic_sid=; Path=/; Max-Age=0; HttpOnly")
            if u.path == "/new":
                return self.do_new(s, f)
            if u.path == "/extend":
                return self.do_extend(s, f)
            if u.path == "/op":
                return self.do_op(s, f)
            self.send_html(page("404", "<div class='card'>页面不存在</div>", "", s["user"]), 404)
        except BrokenPipeError:
            pass
        except Exception as e:  # noqa
            self.send_html(page("错误", "<div class='card'>内部错误：%s</div>" % esc(e)), 500)
        finally:
            _close_all()

    # ---------- 登录
    def do_login(self):
        f = self.form()
        ip = self.client_address[0]
        with STATE["lock"]:
            fails, until = STATE["fails"].get(ip, (0, 0))
            if time.time() < until:
                return self.send_html(page("锁定", "<div class='card'>尝试过多，请 5 分钟后再试</div>",
                                           "!登录已临时锁定"), 429)
        cfg = STATE["cfg"]
        ok = (f.get("u") == cfg["user"] and
              hmac.compare_digest(pw_hash(f.get("p", ""), cfg["salt"]), cfg["pw_hash"]))
        if not ok:
            with STATE["lock"]:
                fails = STATE["fails"].get(ip, (0, 0))[0] + 1
                STATE["fails"][ip] = (fails, time.time() + 300 if fails >= 5 else 0)
            audit("login_fail", "ip=%s user=%s" % (ip, f.get("u", "")), who="anon")
            return self.redirect("/login?m=" + urllib.parse.quote("!账号或密码错误"))
        with STATE["lock"]:
            STATE["fails"].pop(ip, None)
        sid = secrets.token_hex(24)
        csrf = secrets.token_hex(16)
        with STATE["lock"]:
            STATE["sessions"][sid] = {"user": cfg["user"], "csrf": csrf, "exp": time.time() + 8 * 3600}
        audit("login", "ip=%s" % ip)
        self.redirect("/", "windlic_sid=%s; Path=/; HttpOnly; SameSite=Lax" % sid)

    # ---------- 仪表盘
    def page_dashboard(self, s, qs):
        q = qs.get("q", [""])[0]
        st = qs.get("st", ["all"])[0]
        flash = qs.get("m", [""])[0]
        rows = list_keys(q, st)
        conn = db()
        tot = conn.execute("SELECT COUNT(*) c FROM keys").fetchone()["c"]
        act = conn.execute("SELECT COUNT(*) c FROM keys WHERE status='active' AND expire_ts>?",
                           (int(time.time()),)).fetchone()["c"]
        soon = conn.execute("SELECT COUNT(*) c FROM keys WHERE status='active' AND expire_ts>? "
                            "AND expire_ts<=?", (int(time.time()), int(time.time()) + 7 * 86400)).fetchone()["c"]
        rev = conn.execute("SELECT COUNT(*) c FROM keys WHERE status='revoked'").fetchone()["c"]
        conn.close()

        opt_tier = "".join('<option value="%d">%s</option>' % (t, esc(n)) for t, n in TIER_CHOICES)
        opt_tier += '<option value="custom">自定义天数</option>'
        opt_ext = "".join('<option value="%d">%s</option>' % (t, esc(n)) for t, n in TIER_CHOICES)
        opt_ext += '<option value="custom">自定义天数</option>'
        opt_st = "".join('<option value="%s"%s>%s</option>' % (v, " selected" if st == v else "", n)
                         for v, n in [("all", "全部"), ("active", "生效中"), ("expired", "已到期"), ("revoked", "已吊销")])

        trs = []
        for r in rows:
            label, cls = status_of(r)
            trs.append("""<tr>
<td><code>%s</code><br><span class="tiny">#%d · %s</span></td>
<td><span class="badge %s">%s</span><br><span class="tiny">到期 %s</span></td>
<td>%s<br><span class="tiny">%s</span></td>
<td><span class="tok" style="margin:0">%s</span></td>
<td style="white-space:nowrap">
<form class="inline" method="post" action="/extend">
<input type="hidden" name="csrf" value="%s"><input type="hidden" name="key_id" value="%d">
<select name="tier" style="width:auto;padding:5px;font-size:12px">%s</select>
<input name="days" placeholder="天数" style="width:64px;padding:5px;font-size:12px">
<select name="mode" style="width:auto;padding:5px;font-size:12px">
<option value="append">叠加</option><option value="now">从今天</option></select>
<button class="ghost" style="width:auto;margin:0;padding:5px 8px;font-size:12px">续费</button></form>
<form class="inline" method="post" action="/op">
<input type="hidden" name="csrf" value="%s"><input type="hidden" name="key_id" value="%d">
<input type="hidden" name="op" value="%s">
<button class="%s" style="width:auto;margin:0;padding:5px 8px;font-size:12px">%s</button></form>
</td></tr>""" % (esc(r["customer"] or "-"), r["key_id"], esc(r["hwid"] or "未绑定"),
                 cls, label, fmt_ts(r["expire_ts"]),
                 ("%s 天" % r["days"]), "续费 %d 次" % r["extend_cnt"] if r["extend_cnt"] else "未续费",
                 esc(r["token"]), s["csrf"], r["key_id"], opt_ext, s["csrf"], r["key_id"],
                 "restore" if r["status"] == "revoked" else "revoke",
                 "ghost" if r["status"] == "revoked" else "danger",
                 "恢复" if r["status"] == "revoked" else "吊销"))

        body = """<div class="card"><div class="metric">
<div><b>%d</b><span>总密钥</span></div><div><b>%d</b><span>生效中</span></div>
<div><b>%d</b><span>7 天内到期</span></div><div><b>%d</b><span>已吊销</span></div></div></div>

<div class="card"><h2>生成授权</h2>
<form method="post" action="/new">
<input type="hidden" name="csrf" value="%s">
<div class="row">
<div><label>时长档位</label><select name="tier" id="t1" onchange="d1()">%s</select></div>
<div><label>自定义天数</label><input name="days" id="d1" placeholder="仅自定义时填" inputmode="numeric"></div>
<div><label>生效时间</label><select name="start_mode" id="sm" onchange="sm()">
<option value="now">立即生效</option><option value="at">指定时间</option></select></div>
<div><label>指定生效时间</label><input type="datetime-local" name="start_at"></div>
</div>
<div class="row">
<div><label>数量</label><input name="count" value="1" inputmode="numeric"></div>
<div><label>客户 / 备注名</label><input name="customer" placeholder="例如 张三-小米14"></div>
<div><label>绑定设备码（可选）</label><input name="hwid" placeholder="机器码 / 序列号"></div>
</div>
<label>内部备注（可选）</label><input name="note" placeholder="渠道、付款方式等">
<button>生成</button></form>
<div class="tiny" style="margin-top:8px">档位：1 个月=30 天 · 3 个月=90 天 · 6 个月=180 天 · 12 个月=365 天；
到期后驱动拒绝加载、刷入器直接报 <code>[KEY] -&gt; 授权已到期请告知作者续费</code>。</div></div>

<div class="card"><h2>密钥列表</h2>
<form method="get" action="/"><div class="row">
<div><input name="q" value="%s" placeholder="搜索 客户/备注/设备码/key_id/授权串"></div>
<div><select name="st">%s</select></div><div style="flex:0 0 90px"><button style="margin:0">筛选</button></div>
</div></form>
<table><tr><th>客户 / ID</th><th>状态</th><th>时长</th><th>授权串</th><th>操作</th></tr>
%s</table>
<div class="tiny" style="margin-top:8px"><a href="/export.csv">导出 CSV</a> · <a href="/audit">审计日志</a></div></div>
<script>
function d1(){var s=document.getElementById('t1');document.getElementById('d1').placeholder=
  s.value==='custom'?'例如 45':'仅自定义时填';}
function sm(){}
</script>""" % (tot, act, soon, rev, s["csrf"], opt_tier, esc(q), opt_st,
                 "".join(trs) if trs else "<tr><td colspan='5' class='tiny'>没有记录</td></tr>")
        self.send_html(page("授权后台", body, flash, s["user"]))

    def do_new(self, s, f):
        cfg = STATE["cfg"]
        tier_raw = f.get("tier", "1")
        try:
            count = max(1, min(200, int(f.get("count") or 1)))
        except ValueError:
            count = 1
        if tier_raw == "custom":
            try:
                days = int(f.get("days") or 0)
            except ValueError:
                days = 0
            tier = 0
        else:
            tier = int(tier_raw)
            days = lic.TIERS.get(tier, (30, ""))[0]
        if days <= 0 or days > 3650:
            return self.redirect("/?m=!" + urllib.parse.quote("天数不合法"))
        if f.get("start_mode") == "at" and f.get("start_at"):
            try:
                st = int(time.mktime(time.strptime(f["start_at"], "%Y-%m-%dT%H:%M")))
            except ValueError:
                return self.redirect("/?m=!" + urllib.parse.quote("时间格式不对"))
        else:
            st = int(time.time())
        made = create_keys(cfg, st, days, tier, count, f.get("customer"), f.get("note"), f.get("hwid"))
        body = """<div class="card"><h2>已生成 %d 个授权</h2>""" % len(made)
        for kid, tok, exp in made:
            body += """<div class="tiny">#%d · 到期 %s</div><span class="tok">%s</span>""" % (
                kid, fmt_ts(exp), esc(tok))
        body += """<div class="tiny">复制上面字符串，用 <code>python3 tools/lic_inject.py --token ...</code>
写入驱动预设后编译，或在 CI 用 <code>/api/issue</code> 自动签发。</div>
<a href="/"><button class="ghost">返回</button></a></div>"""
        self.send_html(page("生成结果", body, "", s["user"]))

    def do_extend(self, s, f):
        tier_raw = f.get("tier", "1")
        if tier_raw == "custom":
            try:
                days = int(f.get("days") or 0)
            except ValueError:
                days = 0
        else:
            days = lic.TIERS.get(int(tier_raw), (30, ""))[0]
        if days <= 0 or days > 3650:
            return self.redirect("/?m=!" + urllib.parse.quote("天数不合法"))
        try:
            kid = int(f.get("key_id"))
        except (TypeError, ValueError):
            return self.redirect("/?m=!" + urllib.parse.quote("key_id 不合法"))
        res, err = extend_key(kid, days, f.get("mode", "append"))
        if err:
            return self.redirect("/?m=!" + urllib.parse.quote(err))
        return self.redirect("/?m=" + urllib.parse.quote("已续费 #%d，新到期 %s" % (kid, fmt_ts(res[2]))))

    def do_op(self, s, f):
        try:
            kid = int(f.get("key_id"))
        except (TypeError, ValueError):
            return self.redirect("/?m=!" + urllib.parse.quote("key_id 不合法"))
        op = f.get("op")
        conn = db()
        do_audit = True
        if op == "revoke":
            conn.execute("UPDATE keys SET status='revoked', revoked_ts=? WHERE key_id=?",
                         (int(time.time()), kid))
            msg = "已吊销 #%d" % kid
        elif op == "restore":
            conn.execute("UPDATE keys SET status='active', revoked_ts=0 WHERE key_id=?", (kid,))
            msg = "已恢复 #%d" % kid
        elif op == "delete":
            conn.execute("DELETE FROM keys WHERE key_id=?", (kid,))
            msg = "已删除 #%d" % kid
        else:
            conn.close()
            return self.redirect("/?m=!" + urllib.parse.quote("未知操作"))
        conn.commit()
        conn.close()
        if do_audit:
            audit(op, "key_id=%d" % kid)
        return self.redirect("/?m=" + urllib.parse.quote(msg))

    def page_audit(self, s):
        conn = db()
        rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 300").fetchall()
        conn.close()
        trs = "".join("<tr><td class='tiny'>%s</td><td>%s</td><td class='tiny'>%s</td></tr>" % (
            fmt_ts(r["ts"]), esc(r["action"]), esc(r["detail"])) for r in rows)
        body = """<div class="card"><h2>审计日志（最近 300 条）</h2>
<table><tr><th>时间</th><th>动作</th><th>详情</th></tr>%s</table>
<a href="/"><button class="ghost">返回</button></a></div>""" % trs
        self.send_html(page("审计日志", body, "", s["user"]))

    # ---------- 静态页
    def serve_static(self, name):
        path = os.path.join(APP_DIR, name)
        if not os.path.exists(path):
            return self.send_json({"ok": False, "error": "not found"}, 404)
        with open(path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    # ---------- 单页后台用 JSON 接口（Bearer 鉴权）
    def api_keys(self, qs):
        if not self.api_auth():
            return self.send_json({"ok": False, "error": "unauthorized"}, 401)
        q = (qs.get("q") or [""])[0]
        st = (qs.get("st") or ["all"])[0]
        now = time.time()
        out = []
        with dbc() as conn:
            sql = "SELECT * FROM keys WHERE 1=1"
            args = []
            if q:
                like = "%" + q + "%"
                sql += (" AND (customer LIKE ? OR note LIKE ? OR hwid LIKE ?"
                        " OR CAST(key_id AS TEXT) LIKE ? OR token LIKE ?)")
                args += [like] * 5
            for r in conn.execute(sql + " ORDER BY id DESC LIMIT 500", args).fetchall():
                if r["status"] == "revoked":
                    s_ = "revoked"
                elif r["expire_ts"] <= now:
                    s_ = "expired"
                else:
                    s_ = "active"
                if st != "all" and st != s_:
                    continue
                out.append({
                    "key_id": r["key_id"], "token": r["token"], "tier": r["tier"],
                    "days": r["days"], "issue_ts": r["issue_ts"],
                    "expire_ts": r["expire_ts"],
                    "expire_local": fmt_ts(r["expire_ts"]),
                    "issue_local": fmt_ts(r["issue_ts"]),
                    "remaining_days": max(0, int((r["expire_ts"] - now) // 86400)),
                    "customer": r["customer"], "note": r["note"], "hwid": r["hwid"],
                    "state": s_, "extend_cnt": r["extend_cnt"],
                    "report_cnt": r["report_cnt"],
                })
        return self.send_json({"ok": True, "keys": out})

    def api_stats(self):
        if not self.api_auth():
            return self.send_json({"ok": False, "error": "unauthorized"}, 401)
        now = int(time.time())
        with dbc() as conn:
            tot = conn.execute("SELECT COUNT(*) c FROM keys").fetchone()["c"]
            act = conn.execute("SELECT COUNT(*) c FROM keys WHERE status='active' AND expire_ts>?",
                               (now,)).fetchone()["c"]
            soon = conn.execute("SELECT COUNT(*) c FROM keys WHERE status='active' AND expire_ts>? "
                                "AND expire_ts<=?", (now, now + 7 * 86400)).fetchone()["c"]
            exp = conn.execute("SELECT COUNT(*) c FROM keys WHERE status!='revoked' AND expire_ts<=?",
                               (now,)).fetchone()["c"]
            rev = conn.execute("SELECT COUNT(*) c FROM keys WHERE status='revoked'").fetchone()["c"]
        return self.send_json({"ok": True, "total": tot, "active": act,
                               "expiring7": soon, "expired": exp, "revoked": rev})

    def api_op(self, path):
        if not self.api_auth():
            return self.send_json({"ok": False, "error": "unauthorized"}, 401)
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n).decode() or "{}") if n else {}
        except ValueError:
            return self.send_json({"ok": False, "error": "bad json"}, 400)
        if path == "/api/new":
            days = int(req.get("days") or 0)
            tier = int(req.get("tier") or 0)
            if not days:
                days = lic.TIERS.get(tier, (30, ""))[0]
            st = int(req.get("start_ts") or time.time())
            cnt = max(1, min(200, int(req.get("count", 1) or 1)))
            made = create_keys(STATE["cfg"], st, days, tier, cnt,
                               req.get("customer", ""), req.get("note", "spa"),
                               req.get("hwid", ""))
            return self.send_json({"ok": True, "keys": [
                {"key_id": k, "token": t, "expire_ts": e, "expire_local": fmt_ts(e),
                 "days": days, "tier": tier} for k, t, e in made]})
        try:
            kid = int(req.get("key_id") or 0)
        except (TypeError, ValueError):
            return self.send_json({"ok": False, "error": "bad key_id"}, 400)
        if path == "/api/extend":
            days = int(req.get("days") or 0)
            tier = int(req.get("tier") or 0)
            if not days:
                days = lic.TIERS.get(tier, (30, ""))[0]
            res, err = extend_key(kid, days, req.get("mode", "append"))
            if err:
                return self.send_json({"ok": False, "error": err}, 404)
            return self.send_json({"ok": True, "key_id": res[0], "token": res[1],
                                   "expire_ts": res[2], "expire_local": fmt_ts(res[2])})
        with dbc() as conn:
            if path == "/api/revoke":
                conn.execute("UPDATE keys SET status='revoked', revoked_ts=? WHERE key_id=?",
                             (int(time.time()), kid))
            elif path == "/api/restore":
                conn.execute("UPDATE keys SET status='active', revoked_ts=0 WHERE key_id=?", (kid,))
            elif path == "/api/delete":
                conn.execute("DELETE FROM keys WHERE key_id=?", (kid,))
        audit(path.rsplit("/", 1)[-1], "key_id=%d via=api" % kid)
        return self.send_json({"ok": True})

    def export_csv(self):
        conn = db()
        rows = conn.execute("SELECT * FROM keys ORDER BY id DESC").fetchall()
        conn.close()
        lines = ["key_id,token,tier,days,issue_ts,expire_ts,expire_local,customer,hwid,note,status,extend_cnt"]
        for r in rows:
            lines.append(",".join('"%s"' % str(x).replace('"', '""') for x in (
                r["key_id"], r["token"], r["tier"], r["days"], r["issue_ts"], r["expire_ts"],
                fmt_ts(r["expire_ts"]), r["customer"], r["hwid"], r["note"],
                r["status"], r["extend_cnt"])))
        data = ("\ufeff" + "\n".join(lines)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", "attachment; filename=windlic.csv")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ---------- API
    def api_auth(self):
        cfg = STATE["cfg"]
        h = self.headers.get("Authorization", "")
        tok = h[7:] if h.startswith("Bearer ") else ""
        return tok and hmac.compare_digest(tok, cfg.get("api_token", ""))

    def api_issue(self):
        if not self.api_auth():
            return self.send_json({"ok": False, "error": "unauthorized"}, 401)
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n).decode() or "{}") if n else {}
        except ValueError:
            return self.send_json({"ok": False, "error": "bad json"}, 400)
        tier = int(req.get("tier", 1) or 0)
        days = int(req.get("days", 0) or 0)
        if not days:
            days = lic.TIERS.get(tier, (30, ""))[0]
        if days <= 0 or days > 3650:
            return self.send_json({"ok": False, "error": "bad days"}, 400)
        st = int(req.get("start_ts") or time.time())
        cnt = max(1, min(200, int(req.get("count", 1) or 1)))
        made = create_keys(STATE["cfg"], st, days, tier, cnt,
                           req.get("customer", ""), req.get("note", "auto-ci"), req.get("hwid", ""))
        return self.send_json({"ok": True, "keys": [
            {"key_id": k, "token": t, "expire_ts": e,
             "expire_local": fmt_ts(e), "days": days, "tier": tier} for k, t, e in made]})

    def api_verify(self, qs):
        tok = (qs.get("token") or [""])[0]
        if not tok:
            return self.send_json({"ok": False, "error": "no token"}, 400)
        res = lic.parse_token(bytes.fromhex(STATE["cfg"]["lic_secret"]), tok)
        conn = db()
        r = conn.execute("SELECT status FROM keys WHERE token=?", (tok,)).fetchone()
        conn.close()
        if r and r["status"] == "revoked":
            res["valid"] = False
            res["reason"] = "已吊销"
        return self.send_json({"ok": True, "result": res})

    def api_report(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n).decode() or "{}") if n else {}
        except ValueError:
            return self.send_json({"ok": False, "error": "bad json"}, 400)
        kid = int(req.get("key_id") or 0)
        conn = db()
        conn.execute("INSERT INTO reports(key_id,ts,ip,hwid,action) VALUES(?,?,?,?,?)",
                     (kid, int(time.time()), self.client_address[0],
                      req.get("hwid", ""), req.get("action", "flash")))
        cur = conn.execute("UPDATE keys SET report_cnt=report_cnt+1, last_report_ts=? WHERE key_id=?",
                           (int(time.time()), kid))
        conn.commit()
        found = cur.rowcount
        conn.close()
        return self.send_json({"ok": bool(found)})


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=17860)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--tls", action="store_true", help="用自签证书跑 HTTPS")
    ap.add_argument("--set-password", metavar="NEW", help="设置/重置后台密码后退出")
    ap.add_argument("--set-user", default=None)
    ap.add_argument("--show-api-token", action="store_true")
    ap.add_argument("--reset-api-token", action="store_true")
    args = ap.parse_args()

    if not os.path.exists(CFG_PATH):
        cfg = {"user": "admin", "salt": secrets.token_hex(16), "pw_hash": "",
               "lic_secret": secrets.token_hex(32), "api_token": secrets.token_hex(24),
               "port": args.port}
        save_cfg(cfg)
        print("已生成配置文件；请用 --set-password 设置密码")
    cfg = load_cfg()

    if args.set_user:
        cfg["user"] = args.set_user
    if args.set_password:
        cfg["salt"] = secrets.token_hex(16)
        cfg["pw_hash"] = pw_hash(args.set_password, cfg["salt"])
        save_cfg(cfg)
        print("密码已更新")
        return
    if args.reset_api_token:
        cfg["api_token"] = secrets.token_hex(24)
        save_cfg(cfg)
        print("API token:", cfg["api_token"])
        return
    if args.show_api_token:
        print(cfg.get("api_token", ""))
        return
    if not cfg.get("pw_hash"):
        print("尚未设置密码，先执行：python3 app.py --set-password '你的密码'")
        return

    init_db()
    STATE["cfg"] = cfg
    srv = ThreadedHTTPServer((args.bind, args.port), Handler)
    if args.tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert = os.path.join(APP_DIR, "cert.pem")
        key = os.path.join(APP_DIR, "key.pem")
        if not (os.path.exists(cert) and os.path.exists(key)):
            os.system("openssl req -x509 -newkey rsa:2048 -nodes -days 3650 "
                      "-keyout %s -out %s -subj '/CN=windlic'" % (key, cert))
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("listening on %s:%d  (tls=%s)" % (args.bind, args.port, args.tls))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
