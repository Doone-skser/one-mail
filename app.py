#!/usr/bin/env python3
"""OneMail - 邮件取件小服务 (只读访问 MIAB Maildir)"""
import base64
import functools
import grp
import html as html_mod
import json
import logging
import mimetypes
import os
import pwd
import re
import secrets
import smtplib
import socket
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formataddr, formatdate, make_msgid, parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from zoneinfo import ZoneInfo

from flask import (Flask, abort, g, redirect, render_template, request,
                   Response, session, url_for)
from markupsafe import Markup

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, 'onemail.db')
MAILBOX_ROOT = '/home/user-data/mail/mailboxes'
MIAB_API = 'https://127.0.0.1/admin/mail/users?format=json'
MIAB_ADD_API = 'https://127.0.0.1/admin/mail/users/add'
TZ = ZoneInfo('Asia/Shanghai')
PER_PAGE = 20
DEV_HOST = '127.0.0.1'   # 本地调试用;生产监听地址在 deploy/onemail.service 里
DEV_PORT = 8200

# 发信 SMTP 配置:MIAB 本机 Postfix 监听 127.0.0.1:25(mynetworks 放行并自动 DKIM 签名),
# 无需每个发件邮箱的单独密码;如需走 587/外部中继可改下方常量或通过环境变量覆盖。
SMTP_HOST = os.environ.get('ONEMAIL_SMTP_HOST', '127.0.0.1')
SMTP_PORT = int(os.environ.get('ONEMAIL_SMTP_PORT', '25'))
SMTP_TIMEOUT = 15
SMTP_STARTTLS = os.environ.get('ONEMAIL_SMTP_STARTTLS', '0') == '1'
SMTP_USER = os.environ.get('ONEMAIL_SMTP_USER', '')
SMTP_PASS = os.environ.get('ONEMAIL_SMTP_PASS', '')
SEND_ATTACHMENT_MAX = 10 * 1024 * 1024   # 附件总大小上限(默认 10 MB)
SEND_ATTACHMENT_COUNT_MAX = 10           # 单封最多附件数
SEND_RECIPIENTS_MAX = 50                 # 单封收件人(含抄送/密送)上限
SEND_SAVE_MAILDIR_SENT = True            # 发信成功后同步一份到发件邮箱的 Maildir .Sent

# 失效提示页(过期/撤销)上需要打码显示的邮箱集合,链接有效时始终显示完整地址。
# 用法:把要保护的完整邮箱地址加进集合即可,如 "masked@example.com"
# 会显示为 "ma**@example.com"(本地部分前 2 字符 + **);管理端永远显示完整地址。
MASKED_MAILBOXES = {"masked@example.com"}


def mask_email(addr):
    """失效提示页(过期/撤销)上打码显示邮箱:本地部分 ≤2 字符显示首字符+*,
    >2 字符显示前 2 字符+**;域名原样保留。不在集合内原样返回。
    注意:链接有效时的收件箱/详情页显示完整地址,打码只在失效页生效。"""
    if not addr or addr not in MASKED_MAILBOXES:
        return addr
    local, _, domain = addr.partition('@')
    if not local:
        return addr
    if len(local) <= 2:
        return '%s*@%s' % (local[0], domain)
    return '%s**@%s' % (local[:2], domain)

app = Flask(__name__)

_keyfile = os.path.join(BASE, 'secret_key')
if os.path.exists(_keyfile):
    with open(_keyfile, 'r') as f:
        app.secret_key = f.read().strip()
else:
    app.secret_key = secrets.token_hex(32)
    with open(_keyfile, 'w') as f:
        f.write(app.secret_key)
    os.chmod(_keyfile, 0o600)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=12)
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['MAX_CONTENT_LENGTH'] = 20 * 1024 * 1024

# 安全事件日志(fail2ban 读取):登录失败/锁定/无效 token
_sec_log = logging.getLogger('onemail.security')
_sec_log.setLevel(logging.INFO)
_sec_handler = logging.FileHandler(os.path.join(BASE, 'security.log'))
_sec_handler.setFormatter(logging.Formatter('%(asctime)s %(message)s',
                                            '%Y-%m-%dT%H:%M:%S'))
_sec_log.addHandler(_sec_handler)
os.chmod(_sec_handler.baseFilename, 0o600)  # 含来源 IP 和登录邮箱
_sec_log.propagate = False

_ssl_ctx = ssl.create_default_context()
_ssl_ctx.check_hostname = False
_ssl_ctx.verify_mode = ssl.CERT_NONE


# ---------- 数据库 ----------

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS links (
            id INTEGER PRIMARY KEY,
            token TEXT UNIQUE,
            email TEXT,
            created_at REAL,
            active INTEGER
        );
        CREATE TABLE IF NOT EXISTS access_log (
            id INTEGER PRIMARY KEY,
            link_id INTEGER,
            ts REAL,
            ip TEXT,
            user_agent TEXT
        );
        CREATE TABLE IF NOT EXISTS attempts (
            id INTEGER PRIMARY KEY,
            kind TEXT,
            key TEXT,
            ts REAL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            sid TEXT PRIMARY KEY,
            email TEXT,
            pw TEXT,
            expires REAL
        );
        CREATE TABLE IF NOT EXISTS one_shot (
            id INTEGER PRIMARY KEY,
            sid TEXT,
            kind TEXT,
            data TEXT,
            expires REAL
        );
        CREATE TABLE IF NOT EXISTS mailbox_notes (
            email TEXT PRIMARY KEY,
            note TEXT,
            updated_at REAL
        );
        CREATE TABLE IF NOT EXISTS sent_mails (
            id INTEGER PRIMARY KEY,
            from_addr TEXT NOT NULL,
            to_addr TEXT NOT NULL,
            cc_addr TEXT NOT NULL DEFAULT '',
            bcc_addr TEXT NOT NULL DEFAULT '',
            subject TEXT NOT NULL DEFAULT '',
            body_text TEXT NOT NULL DEFAULT '',
            body_html TEXT NOT NULL DEFAULT '',
            message_id TEXT NOT NULL DEFAULT '',
            in_reply_to TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'sent',
            error TEXT NOT NULL DEFAULT '',
            sent_by TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sent_attachments (
            id INTEGER PRIMARY KEY,
            sent_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            content_type TEXT NOT NULL,
            size INTEGER NOT NULL,
            data BLOB NOT NULL
        );
    ''')
    # 迁移:为 links 增加 expires_at(NULL = 永久),已有行默认 NULL
    # 索引:访问日志按链接聚合/取最近一次、限速计数都靠它们,没有索引时每次全表扫
    db.executescript('''
        CREATE INDEX IF NOT EXISTS idx_access_log_link ON access_log (link_id, ts);
        CREATE INDEX IF NOT EXISTS idx_access_log_ts ON access_log (ts);
        CREATE INDEX IF NOT EXISTS idx_attempts_kind_key ON attempts (kind, key, ts);
        CREATE INDEX IF NOT EXISTS idx_sent_mails_created ON sent_mails (created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_sent_mails_from ON sent_mails (from_addr, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_sent_att_sent ON sent_attachments (sent_id);
        CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT, ts REAL);
    ''')
    cols = [r[1] for r in db.execute('PRAGMA table_info(links)')]
    if 'expires_at' not in cols:
        db.execute('ALTER TABLE links ADD COLUMN expires_at REAL')
    db.commit()
    db.close()
    # 库里有管理员会话(含 MIAB 密码)和全部取件 token,只许属主读写;
    # 每次启动都收一遍,顺带修正已部署环境里的 644
    os.chmod(DB_PATH, 0o600)


init_db()


# ---------- MIAB API ----------

def miab_query(email, password):
    """返回 (status, data)。200 表示合法管理员。"""
    req = urllib.request.Request(MIAB_API)
    cred = base64.b64encode(('%s:%s' % (email, password)).encode()).decode()
    req.add_header('Authorization', 'Basic ' + cred)
    try:
        with urllib.request.urlopen(req, context=_ssl_ctx, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return 0, None


_users_cache = {'ts': 0, 'data': None}
_users_lock = threading.Lock()


USERS_CACHE_SEC = 300


def _fetch_users(email, password):
    """同步调 MIAB 拉邮箱列表并写入缓存(内存 + sqlite);失败返回 None。"""
    status, data = miab_query(email, password)
    if status != 200:
        return None
    boxes = sorted(u.get('email', '') for domain in data
                   for u in domain.get('users', []))
    now = time.time()
    with _users_lock:
        _users_cache['ts'] = now
        _users_cache['data'] = boxes
    try:
        db = sqlite3.connect(DB_PATH)
        db.execute('INSERT OR REPLACE INTO kv (k, v, ts) VALUES (?,?,?)',
                   ('miab_users', json.dumps(boxes), now))
        db.commit()
        db.close()
    except sqlite3.Error:
        pass
    return boxes


def _refresh_users_bg(email, password):
    with _users_lock:
        if _users_cache.get('refreshing'):
            return
        _users_cache['refreshing'] = True

    def run():
        try:
            _fetch_users(email, password)
        finally:
            with _users_lock:
                _users_cache['refreshing'] = False
    threading.Thread(target=run, name='onemail-users', daemon=True).start()


def miab_users(email, password):
    """邮箱列表。MIAB 接口要走一次 HTTPS + 管理守护进程,较慢,所以:
    - 5 分钟内直接用缓存;
    - 过期后先返回旧数据,后台线程刷新(stale-while-revalidate);
    - 列表同时存进 sqlite,服务重启后也不用等这一次接口调用。
    只有完全没有缓存(首次部署 / 添加邮箱后主动失效)时才同步调接口。"""
    with _users_lock:
        data, ts = _users_cache['data'], _users_cache['ts']
    if data is None:
        try:
            db = sqlite3.connect(DB_PATH)
            row = db.execute("SELECT v, ts FROM kv WHERE k = 'miab_users'").fetchone()
            db.close()
        except sqlite3.Error:
            row = None
        if row is not None:
            data, ts = json.loads(row[0]), row[1]
            with _users_lock:
                _users_cache['data'], _users_cache['ts'] = data, ts
    if data is None:
        return _fetch_users(email, password)
    if time.time() - ts >= USERS_CACHE_SEC:
        _refresh_users_bg(email, password)
    return data


def invalidate_users_cache():
    """新增邮箱后清掉列表缓存(含 sqlite 里的副本),让下拉框立刻出现新地址。"""
    with _users_lock:
        _users_cache['data'] = None
    try:
        db = sqlite3.connect(DB_PATH)
        db.execute("DELETE FROM kv WHERE k = 'miab_users'")
        db.commit()
        db.close()
    except sqlite3.Error:
        pass


def miab_add_user(admin_email, admin_password, new_email, new_password):
    """调 MIAB 管理 API 创建邮箱。返回 (ok, msg):ok=True 时 msg 为成功文本
    ('OK' 或 'mail user added'),否则为 MIAB 返回的错误文本(或网络错误描述)。"""
    body = urllib.parse.urlencode(
        {'email': new_email, 'password': new_password}).encode()
    req = urllib.request.Request(MIAB_ADD_API, data=body)
    cred = base64.b64encode(
        ('%s:%s' % (admin_email, admin_password)).encode()).decode()
    req.add_header('Authorization', 'Basic ' + cred)
    try:
        with urllib.request.urlopen(req, context=_ssl_ctx, timeout=15) as r:
            text = r.read().decode('utf-8', 'replace').strip()
    except urllib.error.HTTPError as e:
        text = e.read().decode('utf-8', 'replace').strip() or str(e)
        return False, text
    except Exception as e:
        return False, str(e)
    # MIAB 不同版本成功文案不同:旧版 'OK',新版 'mail user added'
    return (text in ('OK', 'mail user added')), text


# ---------- 邮箱创建时间 ----------
# MIAB 的用户表和 API 都没有创建时间,这里用邮箱目录的真实创建时间(birth time):
# 邮箱目录在建号时由 OneMail(ensure_maildir)或 dovecot 首次投递/登录时创建。
# 拿不到时退回 dovecot-uidvalidity.<十六进制时间戳>(dovecot 初始化邮箱的时间)。
_created_cache = {}


def _statx_btime(path):
    """Linux:用 statx 取 birth time(Python 3.12 前 os.stat 不提供)。取不到返回 None。"""
    try:
        import ctypes
        import struct
        fn = getattr(ctypes.CDLL(None, use_errno=True), 'statx', None)
        if fn is None:
            return None
        buf = ctypes.create_string_buffer(256)   # struct statx 固定 256 字节
        # statx(AT_FDCWD, path, 0, STATX_BTIME, buf)
        if fn(ctypes.c_int(-100), os.fsencode(path), ctypes.c_int(0),
              ctypes.c_uint(0x800), buf) != 0:
            return None
        mask = struct.unpack_from('I', buf, 0)[0]
        if not mask & 0x800:                     # 文件系统不支持 birth time
            return None
        sec = struct.unpack_from('q', buf, 80)[0]  # stx_btime.tv_sec
        return float(sec) if sec > 0 else None
    except Exception:
        return None


def mailbox_created(email_addr):
    """邮箱创建时间戳,未知返回 None(结果缓存,创建时间不会变)。"""
    if email_addr in _created_cache:
        return _created_cache[email_addr]
    local, _, domain = email_addr.partition('@')
    base = os.path.normpath(os.path.join(MAILBOX_ROOT, domain, local))
    if not local or not domain or \
            not base.startswith(os.path.normpath(MAILBOX_ROOT) + os.sep):
        return None
    ts = None
    try:
        ts = getattr(os.stat(base), 'st_birthtime', None) or _statx_btime(base)
    except OSError:
        return None    # 目录还不存在:不缓存,建好后再取
    if not ts:
        try:
            for name in os.listdir(base):
                if name.startswith('dovecot-uidvalidity.'):
                    ts = float(int(name.rsplit('.', 1)[1], 16))
                    break
        except (OSError, ValueError):
            pass
    if ts:
        _created_cache[email_addr] = ts
    return ts


def created_str(email_addr, fmt='%Y-%m-%d %H:%M'):
    ts = mailbox_created(email_addr)
    return datetime.fromtimestamp(ts, TZ).strftime(fmt) if ts else ''


def ensure_maildir(email_addr):
    """为新邮箱直接创建 Maildir 结构(cur/new/tmp,属主 mail:mail,700)。
    dovecot 只在首次登录/收信时才建这些目录,提前建好取件链接立即可用。
    需要对本目录的写权限(systemd 里配了 ReadWritePaths);失败返回 False。"""
    local, _, domain = email_addr.partition('@')
    if not local or not domain:
        return False
    base = os.path.normpath(os.path.join(MAILBOX_ROOT, domain, local))
    if not base.startswith(os.path.normpath(MAILBOX_ROOT) + os.sep):
        return False
    try:
        uid = pwd.getpwnam('mail').pw_uid
        gid = grp.getgrnam('mail').gr_gid
        for sub in ('cur', 'new', 'tmp'):
            d = os.path.join(base, sub)
            os.makedirs(d, exist_ok=True)
            os.chown(d, uid, gid)
            os.chmod(d, 0o700)
        return True
    except Exception:
        return False


# ---------- Maildir 只读解析 ----------

_maildir_cache = {}


def maildir_path(email_addr):
    """邮箱的 Maildir 目录,不存在返回 None。找到的结果缓存(目录位置不会变;
    邮箱被删后缓存的路径列目录会失败,按空邮箱处理);找不到的不缓存,建好后即可见。"""
    hit = _maildir_cache.get(email_addr)
    if hit is not None:
        return hit
    path = _maildir_path(email_addr)
    if path is not None:
        _maildir_cache[email_addr] = path
    return path


def _maildir_path(email_addr):
    local, _, domain = email_addr.partition('@')
    if not local or not domain:
        return None
    base = os.path.normpath(os.path.join(MAILBOX_ROOT, domain, local))
    if not base.startswith(os.path.normpath(MAILBOX_ROOT) + os.sep):
        return None
    if os.path.isdir(os.path.join(base, 'cur')):
        return base
    if os.path.isdir(os.path.join(base, 'Maildir', 'cur')):
        return os.path.join(base, 'Maildir')
    return None


# 目录列表缓存:dir -> (目录 mtime_ns, [(文件名, 文件 mtime)])。
# Maildir 里增/删/改名(标记已读)都会改变所在目录的 mtime,目录没变就直接复用,
# 省掉逐个文件 stat(管理端一次要扫上百个邮箱、上千封信)。
_dir_cache = {}
# 目录 mtime 距今不到这么多秒时不信任缓存:内核时间戳有粒度,同一时间片内
# 先列目录、再投递新信,目录 mtime 可能不变,刚变动过的目录每次都重新列
DIR_CACHE_SETTLE_SEC = 2


def _list_dir(d):
    try:
        dmt = os.stat(d).st_mtime_ns
    except OSError:
        return []
    ent = _dir_cache.get(d)
    if ent is not None and ent[0] == dmt and \
            time.time() - dmt / 1e9 > DIR_CACHE_SETTLE_SEC:
        return ent[1]
    items = []
    try:
        with os.scandir(d) as it:
            for e in it:
                if e.name.startswith('.'):
                    continue
                try:
                    st = e.stat()
                    items.append((e.name, st.st_mtime, st.st_size))
                except OSError:
                    continue
    except OSError:
        return []
    _dir_cache[d] = (dmt, items)
    return items


def list_messages_sized(maildir):
    """返回 [(key, mtime, sub, size)],sub 为 'cur'/'new',按 mtime 倒序(最新在前)。"""
    entries = [(name, mt, sub, sz) for sub in ('cur', 'new')
               for name, mt, sz in _list_dir(os.path.join(maildir, sub))]
    entries.sort(key=lambda e: e[1], reverse=True)
    return entries


def list_messages_sub(maildir):
    """返回 [(key, mtime, sub)],sub 为 'cur'/'new',按 mtime 倒序(最新在前)。"""
    return [(k, mt, sub) for k, mt, sub, _ in list_messages_sized(maildir)]


def list_messages(maildir):
    """返回 [(key, mtime)],按 mtime 倒序(最新在前)。"""
    return [(k, mt) for k, mt, _ in list_messages_sub(maildir)]


def open_message(maildir, key):
    """按 key(文件名)打开邮件,只允许 cur/new 下的普通文件。"""
    if not key or '/' in key or '\\' in key or key.startswith('.'):
        return None
    for sub in ('cur', 'new'):
        p = os.path.join(maildir, sub, key)
        if os.path.isfile(p):
            with open(p, 'rb') as f:
                return BytesParser(policy=policy.default).parse(f)
    return None


def hdr(msg, name):
    """解码邮件头(RFC2047 / GBK / UTF-8 容错)。"""
    v = msg.get(name)
    if v is None:
        return ''
    try:
        s = str(make_header(decode_header(str(v))))
    except Exception:
        s = str(v)
    return s.encode('utf-8', 'replace').decode('utf-8')


def msg_date(msg, fallback_ts=None):
    try:
        dt = parsedate_to_datetime(str(msg.get('Date', '')))
        if dt is None:
            raise ValueError
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=ZoneInfo('UTC'))
        return dt.astimezone(TZ)
    except Exception:
        if fallback_ts:
            return datetime.fromtimestamp(fallback_ts, TZ)
        return datetime.now(TZ)


def decode_payload(part):
    data = part.get_payload(decode=True) or b''
    cs = part.get_content_charset()
    tried = []
    for enc in (cs, 'utf-8', 'gbk'):
        if not enc or enc.lower() in tried:
            continue
        tried.append(enc.lower())
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode('utf-8', 'replace')


def extract_parts(msg):
    """返回 (text_body, html_body, attachments)。
    attachments: [(index, filename, size)] — index 为附件在列表中的序号。"""
    text_body = None
    html_body = None
    atts = []

    def is_att(part):
        disp = part.get_content_disposition()
        return disp == 'attachment' or (disp is None and part.get_filename())

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            if is_att(part):
                atts.append(part)
            elif ctype == 'text/plain' and text_body is None:
                text_body = decode_payload(part)
            elif ctype == 'text/html' and html_body is None:
                html_body = decode_payload(part)
    else:
        ctype = msg.get_content_type()
        if ctype == 'text/html':
            html_body = decode_payload(msg)
        else:
            text_body = decode_payload(msg)

    att_info = []
    for i, p in enumerate(atts):
        fn = p.get_filename() or '附件%d' % (i + 1)
        try:
            fn = str(make_header(decode_header(fn)))
        except Exception:
            pass
        size = len(p.get_payload(decode=True) or b'')
        att_info.append((i, fn, size))
    return text_body, html_body, att_info


# ---------- HTML 邮件远端资源剥离 ----------

# 1px 透明 GIF,剥掉远端图片后占位用(保留布局尺寸)
_PLACEHOLDER = 'data:image/gif;base64,R0lGODlhAQABAAAAACwAAAAAAQABAAA='
# src/srcset/background 属性里的远端 URL
# 注意:这里的替换只是为了显示占位图,真正的拦截靠 message_view 页面的 CSP
# (img-src 不含 https:),正则漏掉的写法浏览器也不会加载。
# 量词都带上限,防止恶意邮件用大量未闭合片段触发平方级回溯(ReDoS)。
_REMOTE_ATTR_RE = re.compile(
    r'(\s(?:src|srcset|background)\s{0,8}=\s{0,8})("|\')(https?://[^"\']{0,4096})\2',
    re.I)
# style 属性里的 url(http...)
_REMOTE_CSS_URL_RE = re.compile(
    r'url\(\s{0,8}["\']?https?://[^)]{0,4096}\)', re.I)
# 占位图样式,追加在正文末尾让被剥的图有个浅灰底
_PLACEHOLDER_STYLE = '<style>img[data-remote]{background-color:#f3f4f6}</style>'


def strip_remote_resources(html_text):
    """剥掉 HTML 正文里的远端资源:img/source 的 src、srcset、background 属性
    和 style 里的 url(http...) 全部替换为 1px 透明占位图(图片打上
    data-remote 标记,末尾追加浅灰底样式),返回处理后的 HTML。"""
    if not html_text:
        return html_text
    if len(html_text) > 2_000_000:
        # 超大正文不做占位替换(省 CPU);远端图片仍由页面 CSP 拦截
        return html_text

    def attr_sub(m):
        prefix, q, _url = m.groups()
        if 'srcset' in prefix.lower():
            return prefix + q + q  # srcset 直接清空
        return '%s%s%s%s data-remote="1"' % (prefix, q, _PLACEHOLDER, q)

    s = _REMOTE_ATTR_RE.sub(attr_sub, html_text)
    s = _REMOTE_CSS_URL_RE.sub('url("%s")' % _PLACEHOLDER, s)
    return s + _PLACEHOLDER_STYLE


# ---------- 验证码提取 ----------

# 中文关键词 + 英文关键词(英文加词边界,避免命中 decode/spin 等)
# 只认关键词邻近命中,不做无关键词的数字兜底(兜底会误抓地址编号/型号数字等)
_CODE_KW = (r'(?:验证码|校验码|动态码|动态密码|安全码|代码|登录代码|口令'
            r'|verification\s*code|security\s*code|confirmation\s*code'
            r'|authentication\s*code|one[-\s]*time\s*(?:code|password)'
            r'|passcode|\botp\b|\bcode\b|\bpin\b)')
_CODE_KW_RE = re.compile(_CODE_KW, re.I)
# 关键词在前,数字在后(允许冒号/空格/is/为/是 等连接,间隙不超过 20 个非数字字符;
# (?!\d) 保证不会从 9 位以上的长数字段里截一段出来)
_KW_BEFORE_RE = re.compile(_CODE_KW + r'[^\d]{0,20}?(\d{4,8})(?!\d)', re.I)
# 数字在前,关键词在后(前置边界同样防长数字段)
_KW_AFTER_RE = re.compile(r'(?<![\dA-Za-z])(\d{4,8})[^\d]{0,20}?' + _CODE_KW, re.I)
_HEX_COLOR_RE = re.compile(r'#[0-9a-fA-F]{3,8}\b')
# 验证码提取只看正文前这么多字符:验证码邮件都很短,截断可挡住超大恶意邮件
CODE_SCAN_MAX = 200_000
_SKIP_BLOCKS = ('style', 'script', 'head')


def strip_html(html_text):
    """剥掉 HTML 标签,得到纯文本(用于从 HTML 邮件中提取验证码)。
    剔除 style/script/head 块和所有标签,最后去掉 #000000 之类的颜色值,
    避免 CSS 里的十六进制颜色被误识别为验证码。
    手写的单趟扫描(只用 str.find),耗时与长度成线性——早先的正则版本遇到
    大量未闭合的 <style> 会平方级回溯,一封恶意邮件就能卡死 worker。"""
    if not html_text:
        return ''
    s = html_text[:CODE_SCAN_MAX]
    low = s.lower()
    n = len(s)
    out = []
    # 已确认"后面再也没有闭合标签"的块名:每种只会失败扫描一次,保证线性
    no_close = set()
    i = 0
    while i < n:
        lt = s.find('<', i)
        if lt < 0:
            out.append(s[i:])
            break
        out.append(s[i:lt])
        gt = s.find('>', lt + 1)
        if gt < 0:
            out.append(s[lt:])  # 后面再没有 '>':不是标签,原样当文本
            break
        out.append(' ')
        i = gt + 1
        for name in _SKIP_BLOCKS:
            after = lt + 1 + len(name)
            if (name not in no_close and low.startswith(name, lt + 1)
                    and not low[after:after + 1].isalnum()):
                end = low.find('</' + name, i)
                end_gt = s.find('>', end) if end >= 0 else -1
                if end_gt < 0:
                    no_close.add(name)  # 块没闭合:按普通标签处理,内容保留
                else:
                    i = end_gt + 1      # 整块(含内容)跳过
                break
    s = html_mod.unescape(''.join(out))
    return _HEX_COLOR_RE.sub(' ', s)


def _looks_like_year(d):
    return len(d) == 4 and d[:2] in ('19', '20')


def _kw_search(src):
    """关键词邻近匹配,跳过年份(19xx/20xx,如 copyright 年份)。"""
    for rx in (_KW_BEFORE_RE, _KW_AFTER_RE):
        for m in rx.finditer(src):
            if not _looks_like_year(m.group(1)):
                return m.group(1)
    return None


_WS_RE = re.compile(r'\s+')


def extract_code(subject, text):
    """从主题+纯文本正文中提取验证码,提取不到返回 None。
    只认关键词邻近的 4~8 位数字(主题先于正文);关键词附近是年份的不算。
    匹配前先把连续空白压成单空格——HTML 邮件剥标签后关键词和数字之间
    常隔着大量换行/缩进,不压缩会漏真验证码。"""
    subject = _WS_RE.sub(' ', (subject or '')[:2000])
    text = _WS_RE.sub(' ', (text or '')[:CODE_SCAN_MAX])
    for src in (subject, text):
        hit = _kw_search(src)
        if hit:
            return hit
    return None


def msg_plain_text(msg, text_body, html_body):
    """用于验证码提取的纯文本:优先 text/plain,否则剥 HTML。"""
    if text_body:
        return text_body
    return strip_html(html_body)


# ---------- 登录链接提取 ----------

_MAGIC_URL_RE = re.compile(r'magic[-_./\s]*link|(?:sign|log)[-_./]*in', re.I)
_MAGIC_CTA_RE = re.compile(
    r'magic[-\s]*link|sign[-\s]*in|log[-\s]*in|verify(?:\s+your)?\s+email'
    r'|登录|登陆|验证邮箱|验证邮件', re.I)
_TEXT_URL_RE = re.compile(r'https?://[^\s<>"\']{1,8192}', re.I)


class _MailAnchorParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self._href = None
        self._text = []

    def _finish(self):
        if self._href:
            self.links.append((self._href.strip(), _WS_RE.sub(' ', ''.join(self._text))))
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'a':
            self._finish()
            self._href = dict(attrs).get('href')
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == 'a':
            self._finish()


def _magic_link_score(url, context=''):
    if len(url) > 8192:
        return 0
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return 0
    if parsed.scheme.lower() not in ('http', 'https') or not parsed.netloc:
        return 0
    if _MAGIC_URL_RE.search(url):
        return 3 if 'magic' in url.lower() else 2
    return 1 if _MAGIC_CTA_RE.search(context) else 0


def extract_magic_link(text_body, html_body):
    """从 HTML 按钮或纯文本正文中提取登录链接,提取不到返回 None。"""
    best_url, best_score = None, 0
    if html_body:
        parser = _MailAnchorParser()
        parser.feed(html_body[:CODE_SCAN_MAX])
        parser.close()
        parser._finish()
        for url, label in parser.links:
            score = _magic_link_score(url, label)
            if score > best_score:
                best_url, best_score = url, score
    text = text_body or strip_html(html_body)
    for match in _TEXT_URL_RE.finditer((text or '')[:CODE_SCAN_MAX]):
        url = html_mod.unescape(match.group()).rstrip('.,;:!?。，；：')
        context = (text or '')[max(0, match.start() - 120):match.start()]
        score = _magic_link_score(url, context)
        if score > best_score:
            best_url, best_score = url, score
    return best_url


_CLAUDE_MAGIC_PREFIX = 'https://claude.ai/magic-link'


def _is_claude_magic_link(url):
    if not url or len(url) > 8192:
        return False
    return url.lower().startswith(_CLAUDE_MAGIC_PREFIX)


def extract_anthropic_magic_link(from_addr, text_body, html_body):
    """只展示 Anthropic 邮件中以 https://claude.ai/magic-link 开头的登录链接。"""
    address = parseaddr(from_addr)[1].lower()
    if not address.endswith('@mail.anthropic.com'):
        return None
    if html_body:
        parser = _MailAnchorParser()
        parser.feed(html_body[:CODE_SCAN_MAX])
        parser.close()
        parser._finish()
        for url, _label in parser.links:
            if _is_claude_magic_link(url):
                return url
    text = text_body or strip_html(html_body)
    for match in _TEXT_URL_RE.finditer((text or '')[:CODE_SCAN_MAX]):
        url = html_mod.unescape(match.group()).rstrip('.,;:!?。，；：')
        if _is_claude_magic_link(url):
            return url
    return None


# ---------- 工具 ----------

def client_ip():
    return request.headers.get('X-Real-IP') or request.remote_addr or ''


_LOG_UNSAFE_RE = re.compile(r'[\s\x00-\x1f\x7f-\x9f  ]+')


def log_safe(value):
    """写进 security.log 的用户可控字段先消毒:空白/换行/控制字符一律换成 '_'
    并限长。否则在登录邮箱里夹换行就能伪造 'LOGIN_FAIL ip=<任意IP>' 行,
    借 fail2ban 封掉别人的 IP。"""
    return _LOG_UNSAFE_RE.sub('_', str(value or ''))[:200]


def fmt_size(n):
    if n < 1024:
        return '%d B' % n
    if n < 1024 * 1024:
        return '%.1f KB' % (n / 1024)
    return '%.1f MB' % (n / 1024 / 1024)


def rel_time(ts, now=None):
    """把时间戳转成简短相对时间(7 天内返回 '刚刚'/'N 分钟前'/'N 小时前'/'N 天前',更早返回 '')。"""
    if not ts:
        return ''
    delta = int((now if now is not None else time.time()) - ts)
    if delta < 0:
        return ''
    if delta < 60:
        return '刚刚'
    if delta < 3600:
        return '%d 分钟前' % (delta // 60)
    if delta < 86400:
        return '%d 小时前' % (delta // 3600)
    if delta < 7 * 86400:
        return '%d 天前' % (delta // 86400)
    return ''


app.jinja_env.filters['fmt_size'] = fmt_size
app.jinja_env.filters['rel_time'] = rel_time


# 线性图标(Lucide 路径,ISC 协议)。模板里直接 {{ icon('copy') }}。
# 早先是 Jinja 宏,一个首页要调用上千次宏,占了渲染时间的大头;改成 Python 函数
# 并按 (名字, 类名) 缓存生成好的 SVG 字符串。
ICON_PATHS = {
    'key': '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6M15.5 7.5l3 3L22 7l-3-3"/>',
    'mail': '<rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>',
    'list': '<path d="M3 6h.01M3 12h.01M3 18h.01M8 6h13M8 12h13M8 18h13"/>',
    'chart': '<path d="M3 3v18h18"/><path d="M18 17V9M13 17V5M8 17v-3"/>',
    'logout': '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5M21 12H9"/>',
    'search': '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    'plus': '<path d="M5 12h14M12 5v14"/>',
    'plus-circle': '<circle cx="12" cy="12" r="10"/><path d="M8 12h8M12 8v8"/>',
    'copy': '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
    'external': '<path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
    'file': '<path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><path d="M14 2v6h6M16 13H8M16 17H8M10 9H8"/>',
    'chevron-down': '<path d="m6 9 6 6 6-6"/>',
    'ban': '<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>',
    'check': '<path d="M20 6 9 17l-5-5"/>',
    'trash': '<path d="M3 6h18M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
    'clock': '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    'calendar': '<rect width="18" height="18" x="3" y="4" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>',
    'eye': '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
    'pencil': '<path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/>',
    'link': '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
    'inbox': '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
    'x': '<path d="M18 6 6 18M6 6l12 12"/>',
    'arrow-left': '<path d="m12 19-7-7 7-7M19 12H5"/>',
    'refresh': '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 21H3v-5"/>',
    'send': '<path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/>',
    'reply': '<polyline points="9 17 4 12 9 7"/><path d="M20 18v-2a4 4 0 0 0-4-4H4"/>',
    'paperclip': '<path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l8.57-8.57A4 4 0 1 1 18 8.84l-8.59 8.57a2 2 0 0 1-2.83-2.83l8.49-8.48"/>',
    'shield': '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/>',
    'globe': '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20M2 12h20"/>',
    'hard-drive': '<line x1="22" x2="2" y1="12" y2="12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/><line x1="6" x2="6.01" y1="16" y2="16"/><line x1="10" x2="10.01" y1="16" y2="16"/>',
}


@functools.lru_cache(maxsize=512)
def icon(name, cls='size-4'):
    return Markup(
        '<svg class="%s shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor"'
        ' stroke-width="2" stroke-linecap="round" stroke-linejoin="round"'
        ' aria-hidden="true">%s</svg>' % (html_mod.escape(cls), ICON_PATHS[name]))


app.jinja_env.globals['icon'] = icon
app.jinja_env.globals['mailbox_created'] = created_str


def get_link(token):
    return get_db().execute(
        'SELECT * FROM links WHERE token = ?', (token,)).fetchone()


# ---------- 邮箱备注 ----------

NOTE_MAX = 200


def get_notes():
    """返回 {email: note}。"""
    return {r['email']: r['note'] for r in get_db().execute(
        'SELECT email, note FROM mailbox_notes')}


def set_note(email, note):
    """写入备注(不 commit);空备注即删除。"""
    db = get_db()
    note = (note or '').strip()[:NOTE_MAX]
    if note:
        db.execute('INSERT INTO mailbox_notes (email, note, updated_at) VALUES (?,?,?)'
                   ' ON CONFLICT(email) DO UPDATE SET note = excluded.note,'
                   ' updated_at = excluded.updated_at', (email, note, time.time()))
    else:
        db.execute('DELETE FROM mailbox_notes WHERE email = ?', (email,))


# ---------- 链接有效期 ----------

TTL_CHOICES = {'1': 1, '7': 7, '30': 30, '0': None}  # 天数; None = 永久


def calc_expires(ttl):
    """ttl 表单值 -> expires_at 时间戳(None = 永久)。非法值抛 ValueError。"""
    if ttl not in TTL_CHOICES:
        raise ValueError('bad ttl')
    days = TTL_CHOICES[ttl]
    return None if days is None else time.time() + days * 86400


def link_expired(link, now=None):
    exp = link['expires_at']
    return exp is not None and exp < (now if now is not None else time.time())


def remaining_str(link, now):
    exp = link['expires_at']
    if exp is None:
        return '永久'
    if exp < now:
        return '已过期'
    delta = int(exp - now)
    days, rem = divmod(delta, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return '剩 %d 天 %d 小时' % (days, hours)
    if hours:
        return '剩 %d 小时 %d 分' % (hours, minutes)
    return '剩 %d 分钟' % max(minutes, 1)


def link_view(row, host, now, visits=None, last_visit=None):
    """把 links 行加工成模板用的 dict(状态徽章/剩余时间/URL 等)。"""
    d = dict(row)
    d['url'] = 'https://%s/m/%s' % (host, row['token'])
    d['created_str'] = datetime.fromtimestamp(
        row['created_at'], TZ).strftime('%Y-%m-%d %H:%M')
    d['visits'] = visits if visits is not None else 0
    d['last_visit_str'] = (datetime.fromtimestamp(last_visit, TZ).strftime('%Y-%m-%d %H:%M')
                           if last_visit else '—')
    d['expired'] = link_expired(row, now)
    if not row['active']:
        d['status'], d['status_cls'] = '已撤销', 'chip--default'
    elif d['expired']:
        d['status'], d['status_cls'] = '已过期', 'chip--warning'
    else:
        d['status'], d['status_cls'] = '有效', 'chip--success'
    d['remaining'] = remaining_str(row, now)
    d['expires_str'] = (datetime.fromtimestamp(row['expires_at'], TZ).strftime('%Y-%m-%d %H:%M')
                        if row['expires_at'] is not None else '')
    return d


def admin_required():
    if not session.get('admin') or get_admin_creds() is None:
        return redirect(url_for('admin_login'))
    return None


# ---------- 安全:限速 / 会话存储 / CSRF / 响应头 ----------

LOGIN_FAIL_WINDOW = 600    # 10 分钟内
LOGIN_FAIL_MAX = 5         # 失败 5 次
LOGIN_LOCK_SEC = 900       # 锁 15 分钟
TOKEN404_WINDOW = 60       # 1 分钟内
TOKEN404_MAX = 20          # 无效 token 404 超过 20 次 → 429


def _prune_attempts(db):
    db.execute('DELETE FROM attempts WHERE ts < ?', (time.time() - 3600,))


def record_attempt(kind, key):
    db = get_db()
    _prune_attempts(db)
    db.execute('INSERT INTO attempts (kind, key, ts) VALUES (?,?,?)',
               (kind, key, time.time()))
    db.commit()


def attempt_count(kind, key, window):
    row = get_db().execute(
        'SELECT COUNT(*) FROM attempts WHERE kind = ? AND key = ? AND ts > ?',
        (kind, key, time.time() - window)).fetchone()
    return row[0]


def login_locked(key):
    """返回 True 表示该 IP+账号 处于锁定期。"""
    db = get_db()
    _prune_attempts(db)
    row = db.execute(
        "SELECT COUNT(*) FROM attempts WHERE kind = 'loginlock' AND key = ?"
        ' AND ts > ?', (key, time.time() - LOGIN_LOCK_SEC)).fetchone()
    if row[0]:
        return True
    if attempt_count('loginfail', key, LOGIN_FAIL_WINDOW) >= LOGIN_FAIL_MAX:
        db.execute("INSERT INTO attempts (kind, key, ts) VALUES ('loginlock', ?, ?)",
                   (key, time.time()))
        db.commit()
        return True
    return False


def clear_login_fails(key):
    db = get_db()
    db.execute("DELETE FROM attempts WHERE kind IN ('loginfail','loginlock')"
               ' AND key = ?', (key,))
    db.commit()


def save_admin_session(email, password):
    """凭据存服务端 sessions 表,cookie 里只放随机 sid。返回 sid。"""
    db = get_db()
    db.execute('DELETE FROM sessions WHERE expires < ?', (time.time(),))
    sid = secrets.token_urlsafe(24)
    db.execute('INSERT INTO sessions (sid, email, pw, expires) VALUES (?,?,?,?)',
               (sid, email, password,
                time.time() + app.config['PERMANENT_SESSION_LIFETIME'].total_seconds()))
    db.commit()
    return sid


def get_admin_creds():
    """从服务端会话表取凭据,过期/不存在返回 None。"""
    sid = session.get('sid')
    if not sid:
        return None
    row = get_db().execute(
        'SELECT email, pw, expires FROM sessions WHERE sid = ?', (sid,)).fetchone()
    if row is None or row['expires'] < time.time():
        return None
    return row['email'], row['pw']


def drop_admin_session():
    sid = session.get('sid')
    if sid:
        db = get_db()
        db.execute('DELETE FROM sessions WHERE sid = ?', (sid,))
        db.commit()


def stash_result(kind, data):
    """跨请求一次性结果(如新邮箱密码)存服务端 sqlite,避免明文进 cookie
    session(Flask session 只签名不加密)。2 分钟有效,读后即焚。"""
    sid = session.get('sid')
    if not sid:
        return
    db = get_db()
    db.execute('DELETE FROM one_shot WHERE expires < ?', (time.time(),))
    db.execute('INSERT INTO one_shot (sid, kind, data, expires) VALUES (?,?,?,?)',
               (sid, kind, json.dumps(data), time.time() + 120))
    db.commit()


def pop_result(kind):
    sid = session.get('sid')
    if not sid:
        return None
    db = get_db()
    row = db.execute(
        'SELECT id, data FROM one_shot WHERE sid = ? AND kind = ? AND expires >= ?'
        ' ORDER BY id DESC', (sid, kind, time.time())).fetchone()
    if row is None:
        return None
    db.execute('DELETE FROM one_shot WHERE id = ?', (row['id'],))
    db.commit()
    return json.loads(row['data'])


@app.before_request
def csrf_protect():
    """管理端 POST(登录除外)校验 CSRF token;已登录 GET 确保 token 存在。"""
    if not request.path.startswith('/admin/'):
        return None
    if request.path == '/admin/login':
        return None
    if not session.get('admin'):
        return None
    if request.method == 'POST':
        if request.form.get('csrf') != session.get('csrf'):
            abort(403)
    elif 'csrf' not in session:
        session['csrf'] = secrets.token_urlsafe(16)
    return None


@app.url_defaults
def static_version(endpoint, values):
    """静态文件 URL 带 ?v=<mtime>,文件一变 URL 就变,可放心长期缓存。"""
    if endpoint == 'static' and 'filename' in values and 'v' not in values:
        try:
            values['v'] = int(os.path.getmtime(
                os.path.join(app.static_folder, values['filename'])))
        except OSError:
            pass


@app.after_request
def security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    # 远端图片只在邮件详情页且用户点了"加载"(?remote=1)时才放行 https:。
    # 邮件正文在 srcdoc iframe 里,继承本页 CSP,所以"屏蔽远端图片"由浏览器
    # 强制执行,不依赖 strip_remote_resources 的正则有没有漏网。
    img_src = ("'self' data: https:" if g.get('allow_remote_img')
               else "'self' data:")
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; img-src %s; "
        "frame-ancestors 'none'; base-uri 'none'" % img_src)
    if request.headers.get('X-Forwarded-Proto') == 'https':
        resp.headers['Strict-Transport-Security'] = 'max-age=31536000'
    if request.endpoint == 'static' and request.args.get('v') and resp.status_code == 200:
        resp.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    return resp


# ---------- 客户端取件 ----------

@app.route('/')
def index():
    return redirect(url_for('admin_login'))


# 邮件展示缓存:(maildir, key) -> (mtime, entry|None),entry 为展示用 dict。
# 轮询接口每 2 秒跑一次,靠 mtime 命中缓存避免反复解析全部邮件。
_code_cache = {}


# 全文搜索用的正文纯文本缓存:(maildir, key) -> (mtime, 小写文本)。
# 和验证码提取共用一次解析;每封只留前 BODY_TEXT_MAX 字符,控制内存
_text_cache = {}
BODY_TEXT_MAX = 20000


def mail_text(maildir, key, mt):
    """邮件的小写纯文本(主题 + 正文前 BODY_TEXT_MAX 字符),带缓存。"""
    ent = _text_cache.get((maildir, key))
    if ent is None or ent[0] != mt:
        _code_cache.pop((maildir, key), None)
        _entry_for(maildir, key, mt)
        ent = _text_cache.get((maildir, key))
    return ent[1] if ent is not None and ent[0] == mt else ''


def _entry_for(maildir, key, mt):
    ck = (maildir, key)
    ent = _code_cache.get(ck)
    if ent is not None and ent[0] == mt:
        return ent[1]
    entry = None
    msg = open_message(maildir, key)
    if msg is not None:
        text_body, html_body, _atts = extract_parts(msg)
        plain = msg_plain_text(msg, text_body, html_body)
        code = extract_code(hdr(msg, 'Subject'), plain)
        if len(_text_cache) > 20000:
            _text_cache.clear()
        _text_cache[ck] = (mt, (hdr(msg, 'Subject') + '\n' +
                                (plain or '')[:BODY_TEXT_MAX]).lower())
        from_addr = hdr(msg, 'From')
        magic_link = extract_anthropic_magic_link(from_addr, text_body, html_body)
        if code is not None or magic_link is not None:
            entry = {
                'key': key,
                'from': from_addr,
                'subject': hdr(msg, 'Subject') or '(无主题)',
                'code': code,
                'magic_link': magic_link,
                'date': msg_date(msg, mt).strftime('%Y-%m-%d %H:%M'),
                'ts': mt,
            }
    if len(_code_cache) > 20000:
        _code_cache.clear()
    _code_cache[ck] = (mt, entry)
    return entry


def scan_code_mails(maildir):
    """扫描邮箱,返回验证码邮件列表(mtime 倒序)。"""
    code_mails = []
    for key, mt in list_messages(maildir):
        entry = _entry_for(maildir, key, mt)
        if entry is not None and entry['code'] is not None:
            code_mails.append(entry)
    return code_mails


LOG_THROTTLE_SEC = 60  # 同一链接 60 秒内的重复列表页访问只记第一条


def client_invalid(link):
    """客户端页面类路由的失效处理:渲染正式提示页(HTTP 404)。
    区分 token 不存在 / 已撤销 / 已过期三种情况。
    token 不存在时对来源 IP 计数限速,1 分钟内超 20 次直接 429(防枚举)。"""
    if link is None:
        ip = client_ip()
        record_attempt('t404', ip)
        n = attempt_count('t404', ip, TOKEN404_WINDOW)
        _sec_log.info('TOKEN404 ip=%s count=%d', log_safe(ip), n)
        if n > TOKEN404_MAX:
            _sec_log.info('TOKEN429 ip=%s', log_safe(ip))
            return 'Too Many Requests', 429
        kind, email = 'notfound', None
    elif not link['active']:
        kind, email = 'revoked', mask_email(link['email'])
    else:
        kind, email = 'expired', mask_email(link['email'])
    return render_template('invalid.html', kind=kind, email=email), 404


@app.route('/m/<token>')
def inbox(token):
    link = get_link(token)
    if link is None or not link['active'] or link_expired(link):
        return client_invalid(link)
    maildir = maildir_path(link['email'])
    if maildir is None:
        abort(404)

    now = time.time()
    db = get_db()
    last = db.execute(
        'SELECT MAX(ts) FROM access_log WHERE link_id = ?', (link['id'],)
    ).fetchone()[0]
    if last is None or now - last >= LOG_THROTTLE_SEC:
        db.execute(
            'INSERT INTO access_log (link_id, ts, ip, user_agent) VALUES (?,?,?,?)',
            (link['id'], now, client_ip(),
             request.headers.get('User-Agent', '')[:500]))
        db.commit()

    view = 'code' if request.args.get('view') == 'code' else 'all'
    q = request.args.get('q', '').strip()[:100]
    needle = q.lower()
    if view == 'all':
        # 全部邮件视图:不过滤;验证码和登录链接仍尝试提取(走缓存),有就展示
        entries = list_messages(maildir)
        latest = entries[0][0] if entries else None
        raw_total = len(entries)
        if needle:
            matched_entries = []
            for key, mt in entries:
                meta = _mail_meta(maildir, key, 'cur', mt) or _mail_meta(maildir, key, 'new', mt)
                if meta is None:
                    continue
                cached = _entry_for(maildir, key, mt)
                hay = ' '.join((meta['subject'], meta['from'],
                                (cached['code'] or '') if cached else '')).lower()
                if needle in hay:
                    matched_entries.append((key, mt))
            entries = matched_entries
        total = len(entries)
        try:
            page = max(1, int(request.args.get('page', 1)))
        except ValueError:
            page = 1
        pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
        page = min(page, pages)
        mails = []
        for key, mt in entries[(page - 1) * PER_PAGE: page * PER_PAGE]:
            cached = _entry_for(maildir, key, mt)
            msg = open_message(maildir, key)
            if msg is None:
                continue
            mails.append({
                'key': key,
                'from': hdr(msg, 'From'),
                'subject': hdr(msg, 'Subject') or '(无主题)',
                'code': cached['code'] if cached else None,
                'magic_link': cached['magic_link'] if cached else None,
                'date': msg_date(msg, mt).strftime('%Y-%m-%d %H:%M'),
                'ts': mt,
            })
    else:
        code_mails = scan_code_mails(maildir)
        latest = code_mails[0]['key'] if code_mails else None
        raw_total = len(code_mails)
        if needle:
            code_mails = [
                m for m in code_mails
                if needle in (' '.join((m['subject'], m['from'], m['code'] or ''))).lower()
            ]
        total = len(code_mails)
        try:
            page = max(1, int(request.args.get('page', 1)))
        except ValueError:
            page = 1
        pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
        page = min(page, pages)
        mails = code_mails[(page - 1) * PER_PAGE: page * PER_PAGE]

    return render_template('inbox.html', email=link['email'], mails=mails,
                           page=page, pages=pages, total=total, raw_total=raw_total,
                           token=token, latest=latest, view=view, q=q,
                           remaining=remaining_str(link, now))


@app.route('/m/<token>/check')
def inbox_check(token):
    """轻量轮询接口:返回邮件总数和最新一封的标识,不写访问日志。
    默认全部邮件视图;?view=code 返回验证码邮件的统计。"""
    link = get_link(token)
    if link is None or not link['active'] or link_expired(link):
        return {'error': 'invalid'}, 404
    maildir = maildir_path(link['email'])
    if maildir is None:
        return {'error': 'invalid'}, 404
    if request.args.get('view') != 'code':
        entries = list_messages(maildir)
        return {'count': len(entries),
                'latest': entries[0][0] if entries else None}
    code_mails = scan_code_mails(maildir)
    return {'count': len(code_mails),
            'latest': code_mails[0]['key'] if code_mails else None}


@app.route('/m/<token>/msg/<path:key>')
def message_view(token, key):
    link = get_link(token)
    if link is None or not link['active'] or link_expired(link):
        return client_invalid(link)
    maildir = maildir_path(link['email'])
    if maildir is None:
        abort(404)
    msg = open_message(maildir, key)
    if msg is None:
        abort(404)
    text_body, html_body, atts = extract_parts(msg)
    code = extract_code(hdr(msg, 'Subject'),
                        msg_plain_text(msg, text_body, html_body))
    from_addr = hdr(msg, 'From')
    magic_link = extract_anthropic_magic_link(from_addr, text_body, html_body)
    # 默认优先渲染 HTML(沙箱 iframe),同时有纯文本时可切换 ?mode=text
    req_mode = request.args.get('mode', '')
    if html_body and text_body:
        view_mode = 'text' if req_mode == 'text' else 'html'
    elif html_body:
        view_mode = 'html'
    elif text_body:
        view_mode = 'text'
    else:
        view_mode = 'none'
    # 远端资源默认不加载;?remote=1 且在 HTML 视图下才放行
    remote = request.args.get('remote') == '1' and view_mode == 'html'
    g.allow_remote_img = remote
    if view_mode == 'html' and html_body and not remote:
        html_body = strip_remote_resources(html_body)
    # 链接有效时完整显示邮箱地址(打码只在失效提示页生效,见 client_invalid)
    return render_template(
        'message.html', email=link['email'], token=token, key=key,
        subject=hdr(msg, 'Subject') or '(无主题)',
        from_addr=from_addr, to_addr=hdr(msg, 'To'),
        date=msg_date(msg).strftime('%Y-%m-%d %H:%M:%S'),
        code=code, magic_link=magic_link, remote=remote,
        view_mode=view_mode, has_both=bool(html_body and text_body),
        text_body=text_body, html_body=html_body, atts=atts)


@app.route('/m/<token>/msg/<path:key>/att/<int:idx>')
def attachment(token, key, idx):
    link = get_link(token)
    if link is None or not link['active'] or link_expired(link):
        return client_invalid(link)
    maildir = maildir_path(link['email'])
    if maildir is None:
        abort(404)
    msg = open_message(maildir, key)
    if msg is None:
        abort(404)
    atts = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = part.get_content_disposition()
            if disp == 'attachment' or (disp is None and part.get_filename()):
                atts.append(part)
    if idx < 0 or idx >= len(atts):
        abort(404)
    part = atts[idx]
    fn = part.get_filename() or 'attachment'
    data = part.get_payload(decode=True) or b''
    return Response(data, mimetype=part.get_content_type(), headers={
        'Content-Disposition': "attachment; filename*=utf-8''%s"
        % urllib.parse.quote(fn)})


# ---------- 管理端 ----------

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    error = None
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        ip = client_ip()
        key = '%s|%s' % (ip, email)
        if login_locked(key):
            _sec_log.info('LOGIN_LOCKED ip=%s email=%s', log_safe(ip), log_safe(email))
            error = '登录失败:邮箱或密码错误,或尝试次数过多,请 15 分钟后再试'
        else:
            status, _ = miab_query(email, password)
            if status == 200:
                clear_login_fails(key)
                drop_admin_session()
                session.clear()
                session['sid'] = save_admin_session(email, password)
                session['admin'] = email
                session['csrf'] = secrets.token_urlsafe(16)
                session.permanent = True
                return redirect(url_for('admin_home'))
            record_attempt('loginfail', key)
            _sec_log.info('LOGIN_FAIL ip=%s email=%s', log_safe(ip), log_safe(email))
            error = '登录失败:邮箱或密码错误,或该账号不是管理员'
    return render_template('login.html', error=error)


@app.route('/admin/logout')
def admin_logout():
    drop_admin_session()
    session.clear()
    return redirect(url_for('admin_login'))


@app.route('/admin/')
def admin_home():
    r = admin_required()
    if r:
        return r
    boxes = miab_users(*get_admin_creds())
    if boxes is None:
        session.clear()
        return redirect(url_for('admin_login'))
    all_boxes = boxes
    db = get_db()
    rows = db.execute('''
        SELECT l.*, COUNT(a.id) AS visits, MAX(a.ts) AS last_visit
        FROM links l LEFT JOIN access_log a ON a.link_id = l.id
        GROUP BY l.id ORDER BY l.id DESC
    ''').fetchall()
    now = time.time()
    links_by_email = {}
    for row in rows:
        links_by_email.setdefault(row['email'], []).append(
            link_view(row, request.host, now, row['visits'], row['last_visit']))
    new_url = session.pop('new_url', None)
    flash_msg = session.pop('flash_msg', None)
    flash_err = session.pop('flash_err', None)
    new_mailbox = pop_result('new_mailbox')
    # 首页只显示已创建过取件链接的邮箱;all_boxes 供"新增链接"下拉选择
    boxes = [b for b in boxes if b in links_by_email]
    revoked_count = sum(
        1 for ls in links_by_email.values() for l in ls if not l['active'])
    domains = sorted({b.split('@', 1)[1] for b in all_boxes if '@' in b})
    return render_template('admin.html', boxes=boxes, all_boxes=all_boxes,
                           new_url=new_url, new_mailbox=new_mailbox,
                           flash_msg=flash_msg,
                           flash_err=flash_err, domains=domains,
                           revoked_count=revoked_count,
                           links_by_email=links_by_email, notes=get_notes(),
                           ms=mail_stats(all_boxes), ls=link_stats(request.host, 0))


def _new_token(db):
    for _ in range(5):
        token = secrets.token_urlsafe(24)
        if not db.execute('SELECT 1 FROM links WHERE token = ?',
                          (token,)).fetchone():
            return token
    abort(500)


def _create_link(db, email, expires):
    """插入一条启用状态的取件链接,返回其 URL(调用方负责 commit)。"""
    token = _new_token(db)
    db.execute(
        'INSERT INTO links (token, email, created_at, active, expires_at)'
        ' VALUES (?,?,?,1,?)',
        (token, email, time.time(), expires))
    return 'https://%s/m/%s' % (request.host, token)


def _safe_next():
    nxt = request.form.get('next', '')
    return nxt if nxt.startswith('/admin') else url_for('admin_home')


def _back():
    """操作完成后返回。邮箱列表页内 fetch 提交(带 X-Fetch 头)直接返回渲染好的
    列表页,省掉 302 再 GET 的一次往返;普通表单提交照旧跳回 next。"""
    if request.headers.get('X-Fetch') == '1':
        return admin_home()
    return redirect(_safe_next())


@app.route('/admin/generate', methods=['POST'])
def admin_generate():
    r = admin_required()
    if r:
        return r
    email = request.form.get('email', '').strip()
    if not email or '@' not in email:
        abort(400)
    try:
        expires = calc_expires(request.form.get('ttl', '0'))
    except ValueError:
        abort(400)
    db = get_db()
    session['new_url'] = _create_link(db, email, expires)
    db.commit()
    return _back()


LOCAL_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')


@app.route('/admin/mailboxes/check')
def admin_mailbox_check():
    """检查待创建的邮箱是否可用,供添加邮箱表单实时调用。"""
    if not session.get('admin'):
        return {'error': '登录已失效'}, 401
    creds = get_admin_creds()
    if creds is None:
        return {'error': '登录已失效'}, 401
    local = request.args.get('local', '').strip().lower()
    domain = request.args.get('domain', '').strip().lower()
    if not LOCAL_RE.match(local):
        return {'available': False, 'error': '邮箱用户名格式不正确'}, 400
    boxes = miab_users(*creds)
    if boxes is None:
        return {'available': False, 'error': '暂时无法查询邮箱列表'}, 503
    domains = {b.split('@', 1)[1] for b in boxes if '@' in b}
    if domain not in domains:
        return {'available': False, 'error': '域名不受本服务器托管'}, 400
    email = '%s@%s' % (local, domain)
    return {'available': email not in boxes, 'email': email}


@app.route('/admin/mailboxes/add', methods=['POST'])
def admin_add_mailbox():
    """添加新邮箱:调 MIAB API 建号,再直接预建 Maildir(cur/new/tmp),
    使取件链接立即可用。密码留空则自动生成,仅在创建成功时展示一次。"""
    r = admin_required()
    if r:
        return r
    local = request.form.get('local', '').strip().lower()
    domain = request.form.get('domain', '').strip().lower()
    password = request.form.get('password', '')
    # 顺带创建的取件链接有效期;'none' = 不创建
    link_ttl = request.form.get('link_ttl', '30')
    if link_ttl != 'none' and link_ttl not in TTL_CHOICES:
        abort(400)
    if not LOCAL_RE.match(local):
        session['flash_err'] = '邮箱用户名只能含字母、数字、点、下划线、连字符'
        return _back()
    creds = get_admin_creds()
    boxes = miab_users(*creds)
    domains = {b.split('@', 1)[1] for b in (boxes or []) if '@' in b}
    if domain not in domains:
        session['flash_err'] = '域名 %s 不在本服务器托管范围内' % domain
        return _back()
    email = '%s@%s' % (local, domain)
    if boxes and email in boxes:
        session['flash_err'] = '邮箱 %s 已存在' % email
        return _back()
    auto_pw = not password
    if auto_pw:
        password = secrets.token_urlsafe(12)
    elif len(password) < 8:
        session['flash_err'] = '密码至少 8 位(留空则自动生成)'
        return _back()
    ok, msg = miab_add_user(creds[0], creds[1], email, password)
    if not ok:
        session['flash_err'] = '创建失败:%s' % msg
        return _back()
    invalidate_users_cache()
    db = get_db()
    note = request.form.get('note', '')
    if note.strip():
        set_note(email, note)
    url = None
    if link_ttl != 'none':
        url = _create_link(db, email, calc_expires(link_ttl))
    db.commit()
    ready = ensure_maildir(email)
    # 密码只展示一次:存服务端一次性结果,结果弹窗读取后即删
    stash_result('new_mailbox',
                 {'email': email, 'password': password, 'ready': ready,
                  'url': url, 'ttl': link_ttl})
    return _back()


@app.route('/admin/mailboxes/note', methods=['POST'])
def admin_mailbox_note():
    """设置/清除邮箱备注(留空即清除)。"""
    r = admin_required()
    if r:
        return r
    email = request.form.get('email', '').strip()
    if not email or '@' not in email:
        abort(400)
    set_note(email, request.form.get('note', ''))
    get_db().commit()
    session['flash_msg'] = '%s 的备注已更新' % email
    return _back()


@app.route('/admin/links/<int:lid>/extend', methods=['POST'])
def admin_extend(lid):
    """顺延有效期:在当前到期时间(已过期则从当前时刻)基础上加所选天数,
    不换 token、URL 不变;选"永久"则取消过期时间。不改变启用/撤销状态。"""
    r = admin_required()
    if r:
        return r
    db = get_db()
    link = db.execute('SELECT * FROM links WHERE id = ?', (lid,)).fetchone()
    if link is None:
        abort(404)
    ttl = request.form.get('ttl', '')
    if ttl not in TTL_CHOICES:
        abort(400)
    days = TTL_CHOICES[ttl]
    if days is None:
        db.execute('UPDATE links SET expires_at = NULL WHERE id = ?', (lid,))
    else:
        now = time.time()
        exp = link['expires_at']
        base = exp if exp is not None and exp > now else now
        db.execute('UPDATE links SET expires_at = ? WHERE id = ?',
                   (base + days * 86400, lid))
    db.commit()
    session['flash_msg'] = '链接 #%d 有效期已%s' % (
        lid, '改为永久' if days is None else '顺延 %d 天' % days)
    return _back()


@app.route('/admin/links')
def admin_links():
    r = admin_required()
    if r:
        return r
    db = get_db()
    rows = db.execute('''
        SELECT l.*, COUNT(a.id) AS visits, MAX(a.ts) AS last_visit
        FROM links l LEFT JOIN access_log a ON a.link_id = l.id
        GROUP BY l.id ORDER BY l.id DESC
    ''').fetchall()
    now = time.time()
    links = [link_view(row, request.host, now, row['visits'], row['last_visit'])
             for row in rows]
    return render_template('links.html', links=links,
                           flash_msg=session.pop('flash_msg', None),
                           flash_err=session.pop('flash_err', None))


@app.route('/admin/links/<int:lid>/toggle', methods=['POST'])
def admin_toggle(lid):
    r = admin_required()
    if r:
        return r
    db = get_db()
    link = db.execute('SELECT * FROM links WHERE id = ?', (lid,)).fetchone()
    if link is None:
        abort(404)
    if link_expired(link):
        # 已过期的链接不能再启用/撤销,先延期
        return _back()
    db.execute('UPDATE links SET active = 1 - active WHERE id = ?', (lid,))
    db.commit()
    return _back()


@app.route('/admin/links/<int:lid>/delete', methods=['POST'])
def admin_delete(lid):
    """彻底删除链接及其访问记录,删除后该 URL 落到"链接不存在"页。"""
    r = admin_required()
    if r:
        return r
    db = get_db()
    db.execute('DELETE FROM access_log WHERE link_id = ?', (lid,))
    db.execute('DELETE FROM links WHERE id = ?', (lid,))
    db.commit()
    session['flash_msg'] = '链接 #%d 已彻底删除' % lid
    return _back()


@app.route('/admin/links/clear-revoked', methods=['POST'])
def admin_clear_revoked():
    """一键清除所有已撤销链接及其访问记录。"""
    r = admin_required()
    if r:
        return r
    db = get_db()
    ids = [row['id'] for row in db.execute(
        'SELECT id FROM links WHERE active = 0').fetchall()]
    if ids:
        marks = ','.join('?' * len(ids))
        db.execute('DELETE FROM access_log WHERE link_id IN (%s)' % marks, ids)
        db.execute('DELETE FROM links WHERE id IN (%s)' % marks, ids)
        db.commit()
    session['flash_msg'] = '已清除 %d 条已撤销链接' % len(ids)
    return _back()


@app.route('/admin/links/<int:lid>')
def admin_link_detail(lid):
    r = admin_required()
    if r:
        return r
    db = get_db()
    link = db.execute('SELECT * FROM links WHERE id = ?', (lid,)).fetchone()
    if link is None:
        abort(404)
    logs = db.execute(
        'SELECT * FROM access_log WHERE link_id = ? ORDER BY id DESC',
        (lid,)).fetchall()
    log_list = []
    for row in logs:
        log_list.append({
            'ts': datetime.fromtimestamp(row['ts'], TZ).strftime('%Y-%m-%d %H:%M:%S'),
            'ip': row['ip'],
            'ua': row['user_agent'],
        })
    lv = link_view(link, request.host, time.time(),
                   visits=len(log_list),
                   last_visit=logs[0]['ts'] if logs else None)
    return render_template('link_detail.html', link=lv, logs=log_list)


# ---------- 管理端:全部邮件搜索与管理 ----------

MAIL_HEADER_MAX = 65536       # 列表/搜索只读邮件头,最多读文件前 64KB
MAIL_BODY_SCAN_MAX = 3000     # 全文搜索最多扫描最新的这么多封(逐封解析正文,较慢)
MAIL_BULK_MAX = 200           # 批量删除单次上限
# 邮件头缓存:(maildir, key) -> (mtime, meta);搜索每次都要遍历全部邮件,
# 靠 mtime 命中缓存避免反复读文件
_meta_cache = {}


def mail_flags(key):
    """Maildir 文件名里 ':2,' 之后的标志位,如 'S'(已读)、'F'(星标)。"""
    _, sep, flags = key.rpartition(':2,')
    return flags if sep else ''


def _mail_meta(maildir, key, sub, mt):
    """读邮件头,返回 {subject, from, to, date, ts, unread}(带缓存)。"""
    ck = (maildir, key)
    ent = _meta_cache.get(ck)
    if ent is not None and ent[0] == mt:
        return ent[1]
    try:
        with open(os.path.join(maildir, sub, key), 'rb') as f:
            raw = f.read(MAIL_HEADER_MAX)
    except OSError:
        return None
    # 只解析头部:截到第一个空行,省掉大附件的解析开销
    for sep in (b'\r\n\r\n', b'\n\n'):
        idx = raw.find(sep)
        if idx >= 0:
            raw = raw[:idx + len(sep)]
            break
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
        dt = msg_date(msg, mt)
        meta = {
            'subject': hdr(msg, 'Subject') or '(无主题)',
            'from': hdr(msg, 'From'),
            'to': hdr(msg, 'To'),
            'date': dt.strftime('%Y-%m-%d %H:%M'),
            'unread': sub == 'new' or 'S' not in mail_flags(key),
        }
    except Exception:
        meta = {'subject': '(无法解析)', 'from': '', 'to': '', 'unread': False,
                'date': datetime.fromtimestamp(mt, TZ).strftime('%Y-%m-%d %H:%M')}
    if len(_meta_cache) > 50000:
        _meta_cache.clear()
    _meta_cache[ck] = (mt, meta)
    return meta


def _valid_key(key):
    return bool(key) and '/' not in key and '\\' not in key \
        and not key.startswith('.') and '\x00' not in key


def find_message_file(maildir, key):
    """按 key 找邮件文件的完整路径。dovecot 改标志位(如标记已读)会重命名文件
    并可能从 new 挪到 cur,所以精确匹配不到时按唯一名(':2,' 之前)再找一次。"""
    if not _valid_key(key):
        return None
    for sub in ('cur', 'new'):
        p = os.path.join(maildir, sub, key)
        if os.path.isfile(p):
            return p
    base = key.split(':2,', 1)[0]
    for sub in ('cur', 'new'):
        d = os.path.join(maildir, sub)
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            if name.split(':2,', 1)[0] == base and _valid_key(name):
                p = os.path.join(d, name)
                if os.path.isfile(p):
                    return p
    return None


def _admin_boxes():
    """已登录管理员可见的全部邮箱列表;会话失效返回 None。"""
    creds = get_admin_creds()
    if creds is None:
        return None
    return miab_users(*creds)


def _admin_maildir(boxes, box):
    """只接受 MIAB 邮箱列表里的地址,防止任意路径;返回 maildir 或 abort。"""
    if not box or box not in boxes:
        abort(404)
    md = maildir_path(box)
    if md is None:
        abort(404)
    return md


def collect_mail_entries(boxes, only_box=None):
    """汇总邮箱里的邮件:返回 (entries, box_counts)。entries 为
    [(box, maildir, key, mtime, sub)],按时间倒序;only_box 只收集该邮箱的条目,
    box_counts 始终统计全部邮箱。"""
    entries = []
    box_counts = {}
    for b in boxes:
        md = maildir_path(b)
        if md is None:
            box_counts[b] = 0
            continue
        lst = list_messages_sub(md)
        box_counts[b] = len(lst)
        if only_box and b != only_box:
            continue
        entries.extend((b, md, key, mt, sub) for key, mt, sub in lst)
    entries.sort(key=lambda e: e[3], reverse=True)
    return entries, box_counts


@app.route('/admin/mails')
def admin_mails():
    """跨所有邮箱搜索邮件。q 匹配主题/发件人/收件人/所属邮箱;body=1 时同时搜正文。"""
    r = admin_required()
    if r:
        return r
    boxes = _admin_boxes()
    if boxes is None:
        session.clear()
        return redirect(url_for('admin_login'))
    q = request.args.get('q', '').strip()[:200]
    box = request.args.get('box', '').strip()
    if box and box not in boxes:
        box = ''
    body = request.args.get('body') == '1'
    unread_only = request.args.get('unread') == '1'
    code_only = request.args.get('code') == '1'
    days_filter = request.args.get('days', '').strip()
    if days_filter not in ('1', '7', '30'):
        days_filter = ''
    min_ts = 0.0
    if days_filter:
        min_ts = (_day_start() - timedelta(days=int(days_filter) - 1)).timestamp()
    try:
        page = max(1, int(request.args.get('page', 1)))
    except ValueError:
        page = 1

    t0 = time.time()
    # 汇总全部(或所选)邮箱的邮件,统一按时间倒序
    entries, box_counts = collect_mail_entries(boxes, box or None)
    total_all = sum(box_counts.values())

    needle = q.lower()
    body_truncated = False
    matched = []
    body_scanned = 0
    for b, md, key, mt, sub in entries:
        if min_ts and mt < min_ts:
            break  # entries 按 mtime 倒序,早于下限直接结束
        meta = _mail_meta(md, key, sub, mt)
        if meta is None:
            continue
        if unread_only and not meta['unread']:
            continue
        if code_only:
            ent = _entry_for(md, key, mt)
            if not ent or not ent['code']:
                continue
        if needle:
            hay = ' '.join((b, meta['subject'], meta['from'], meta['to'])).lower()
            hit = needle in hay
            if not hit and body:
                cached = _text_cache.get((md, key))
                if cached is not None and cached[0] == mt:
                    hit = needle in cached[1]   # 已缓存(预读过)的不计入扫描上限
                elif body_scanned >= MAIL_BODY_SCAN_MAX:
                    body_truncated = True
                else:
                    body_scanned += 1
                    hit = needle in mail_text(md, key, mt)
            if not hit:
                continue
        matched.append((b, md, key, mt, meta))

    total = len(matched)
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(page, pages)
    mails = []
    for b, md, key, mt, meta in matched[(page - 1) * PER_PAGE: page * PER_PAGE]:
        cached = _entry_for(md, key, mt)  # 验证码/登录链接(带缓存)
        mails.append(dict(meta, box=b, key=key, ts=mt,
                          code=cached['code'] if cached else None,
                          magic_link=cached['magic_link'] if cached else None))
    elapsed = int((time.time() - t0) * 1000)
    # 分页/返回链接复用的查询参数
    base_args = {k: v for k, v in (('q', q), ('box', box),
                                     ('body', '1' if body else ''),
                                     ('unread', '1' if unread_only else ''),
                                     ('code', '1' if code_only else ''),
                                     ('days', days_filter)) if v}
    return render_template(
        'mails.html', mails=mails, q=q, box=box, body=body, unread_only=unread_only,
        code_only=code_only, days_filter=days_filter,
        page=page, pages=pages, total=total, total_all=total_all,
        boxes=boxes, box_counts=box_counts, notes=get_notes(),
        base_args=base_args, elapsed=elapsed, body_truncated=body_truncated,
        body_scan_max=MAIL_BODY_SCAN_MAX,
        flash_msg=session.pop('flash_msg', None),
        flash_err=session.pop('flash_err', None))


def _safe_mails_back(value):
    return value if value and value.startswith('/admin/mails') else url_for('admin_mails')


@app.route('/admin/mails/view')
def admin_mail_view():
    """管理端查看任意邮箱里的一封邮件(远端图片默认屏蔽,同取件页)。"""
    r = admin_required()
    if r:
        return r
    boxes = _admin_boxes()
    if boxes is None:
        return redirect(url_for('admin_login'))
    box = request.args.get('box', '')
    key = request.args.get('key', '')
    md = _admin_maildir(boxes, box)
    path = find_message_file(md, key)
    if path is None:
        abort(404)
    key = os.path.basename(path)
    with open(path, 'rb') as f:
        msg = BytesParser(policy=policy.default).parse(f)
    text_body, html_body, atts = extract_parts(msg)
    code = extract_code(hdr(msg, 'Subject'), msg_plain_text(msg, text_body, html_body))
    from_addr = hdr(msg, 'From')
    magic_link = extract_anthropic_magic_link(from_addr, text_body, html_body)
    req_mode = request.args.get('mode', '')
    if html_body and text_body:
        view_mode = 'text' if req_mode == 'text' else 'html'
    elif html_body:
        view_mode = 'html'
    elif text_body:
        view_mode = 'text'
    else:
        view_mode = 'none'
    remote = request.args.get('remote') == '1' and view_mode == 'html'
    g.allow_remote_img = remote
    if view_mode == 'html' and html_body and not remote:
        html_body = strip_remote_resources(html_body)
    back = _safe_mails_back(request.args.get('back', ''))
    return render_template(
        'admin_message.html', box=box, key=key, back=back,
        subject=hdr(msg, 'Subject') or '(无主题)',
        from_addr=from_addr, to_addr=hdr(msg, 'To'), cc_addr=hdr(msg, 'Cc'),
        date=msg_date(msg, os.path.getmtime(path)).strftime('%Y-%m-%d %H:%M:%S'),
        size=os.path.getsize(path), code=code, magic_link=magic_link,
        remote=remote, view_mode=view_mode, has_both=bool(html_body and text_body),
        text_body=text_body, html_body=html_body, atts=atts,
        note=get_notes().get(box, ''))


@app.route('/admin/mails/att')
def admin_mail_attachment():
    r = admin_required()
    if r:
        return r
    boxes = _admin_boxes()
    if boxes is None:
        return redirect(url_for('admin_login'))
    md = _admin_maildir(boxes, request.args.get('box', ''))
    path = find_message_file(md, request.args.get('key', ''))
    if path is None:
        abort(404)
    try:
        idx = int(request.args.get('idx', -1))
    except ValueError:
        abort(400)
    with open(path, 'rb') as f:
        msg = BytesParser(policy=policy.default).parse(f)
    atts = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = part.get_content_disposition()
            if disp == 'attachment' or (disp is None and part.get_filename()):
                atts.append(part)
    if idx < 0 or idx >= len(atts):
        abort(404)
    part = atts[idx]
    fn = part.get_filename() or 'attachment'
    return Response(part.get_payload(decode=True) or b'',
                    mimetype='application/octet-stream', headers={
                        'Content-Disposition': "attachment; filename*=utf-8''%s"
                        % urllib.parse.quote(fn)})


@app.route('/admin/mails/delete', methods=['POST'])
def admin_mail_delete():
    """删除邮件(直接删 Maildir 文件,不可恢复)。item 可多值,格式 '<邮箱>|<key>'。
    dovecot 下次同步时会发现文件消失并更新索引,无需额外处理。"""
    r = admin_required()
    if r:
        return r
    boxes = _admin_boxes()
    if boxes is None:
        return redirect(url_for('admin_login'))
    items = request.form.getlist('item')[:MAIL_BULK_MAX]
    deleted = failed = 0
    for item in items:
        box, sep, key = item.partition('|')
        if not sep or box not in boxes:
            failed += 1
            continue
        md = maildir_path(box)
        path = find_message_file(md, key) if md else None
        if path is None:
            failed += 1
            continue
        try:
            os.remove(path)
            deleted += 1
            _meta_cache.pop((md, os.path.basename(path)), None)
        except OSError:
            failed += 1
    if deleted:
        _sec_log.info('MAIL_DELETE admin=%s count=%d',
                      log_safe(session.get('admin')), deleted)
        session['flash_msg'] = '已删除 %d 封邮件' % deleted + (
            ',%d 封未找到或删除失败' % failed if failed else '')
    else:
        session['flash_err'] = '没有删除任何邮件(未选中或邮件已不存在)'
    return redirect(_safe_mails_back(request.form.get('next', '')))


# ---------- 管理端:发信与已发邮件 ----------

_EMAIL_ADDR_RE = re.compile(r'^[^\s@<>()"\',;]+@[^\s@<>()"\',;]+\.[^\s@<>()"\',;]+$')
_HDR_UNSAFE_RE = re.compile(r'[\r\n\x00]+')


def _sanitize_header(value, max_len=500):
    return _HDR_UNSAFE_RE.sub(' ', (value or '')).strip()[:max_len]


def _parse_recipients(raw):
    """解析逗号/分号/换行分隔的收件人列表。
    返回 (formatted_list, bare_addrs, invalid_items)。"""
    formatted, bare, invalid = [], [], []
    if not raw:
        return formatted, bare, invalid
    for token in re.split(r'[,;\r\n]+', raw):
        token = token.strip()
        if not token:
            continue
        if '\x00' in token:
            invalid.append(token)
            continue
        name, addr = parseaddr(token)
        addr = addr.strip()
        if not addr or not _EMAIL_ADDR_RE.match(addr):
            invalid.append(token)
            continue
        name = _sanitize_header(name, 120)
        formatted.append(formataddr((name, addr)) if name else addr)
        bare.append(addr)
    return formatted, bare, invalid


def _build_email_message(from_addr, to_list, cc_list, subject, body_type,
                         body, attachments, in_reply_to='', references=''):
    """构造标准 RFC 5322 / MIME EmailMessage,返回 (msg, message_id)。
    Bcc 不写入邮件头,仅由 SMTP 信封投递。"""
    msg = EmailMessage()
    msg['From'] = from_addr
    msg['To'] = ', '.join(to_list)
    if cc_list:
        msg['Cc'] = ', '.join(cc_list)
    msg['Subject'] = subject
    msg['Date'] = formatdate(localtime=True)
    domain = from_addr.split('@', 1)[1]
    msg_id = make_msgid(domain=domain)
    msg['Message-ID'] = msg_id
    if in_reply_to:
        msg['In-Reply-To'] = in_reply_to
        msg['References'] = references or in_reply_to
    elif references:
        msg['References'] = references
    if body_type == 'html':
        plain = strip_html(body).strip() or '(HTML 邮件)'
        msg.set_content(plain)
        msg.add_alternative(body, subtype='html')
    else:
        msg.set_content(body)
    for fn, ctype, data in attachments:
        maintype, _, subtype = (ctype or '').partition('/')
        if not maintype or not subtype:
            maintype, subtype = 'application', 'octet-stream'
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=fn)
    return msg, msg_id


def _send_smtp(msg, from_addr, all_rcpts):
    """通过本地 Postfix(或配置的 SMTP 服务器)发信。"""
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT) as server:
        if SMTP_STARTTLS:
            server.ehlo()
            server.starttls()
            server.ehlo()
        if SMTP_USER:
            server.login(SMTP_USER, SMTP_PASS)
        server.send_message(msg, from_addr=from_addr, to_addrs=all_rcpts)


def _save_to_maildir_sent(from_addr, raw_bytes):
    """尽力同步一份到发件邮箱的 Maildir .Sent/cur/(已读标志 :2,S),
    让 IMAP / Roundcube 也能看到管理端发出的邮件;失败不影响主流程。"""
    if not SEND_SAVE_MAILDIR_SENT:
        return False
    md = maildir_path(from_addr)
    if md is None:
        return False
    sent_dir = os.path.join(md, '.Sent')
    try:
        try:
            uid = pwd.getpwnam('mail').pw_uid
            gid = grp.getgrnam('mail').gr_gid
        except KeyError:
            uid = gid = -1
        for d in (sent_dir,
                  os.path.join(sent_dir, 'cur'),
                  os.path.join(sent_dir, 'new'),
                  os.path.join(sent_dir, 'tmp')):
            os.makedirs(d, exist_ok=True)
            if uid >= 0:
                os.chown(d, uid, gid)
            os.chmod(d, 0o700)
        host = re.sub(r'[^A-Za-z0-9.-]', '_', socket.gethostname() or 'localhost')
        uniq = '%d.%s.%s' % (int(time.time()), secrets.token_hex(8), host)
        tmp_p = os.path.join(sent_dir, 'tmp', uniq)
        cur_p = os.path.join(sent_dir, 'cur', uniq + ':2,S')
        with open(tmp_p, 'wb') as f:
            f.write(raw_bytes)
        if uid >= 0:
            os.chown(tmp_p, uid, gid)
        os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, cur_p)
        return True
    except Exception:
        return False


def _sent_total():
    return get_db().execute('SELECT COUNT(*) FROM sent_mails').fetchone()[0]


def _safe_sent_back(value):
    return value if value and value.startswith('/admin/sent') else url_for('admin_sent')


def _reply_info_from_file(box, path):
    """解析收到的邮件,生成回复所需的 To / Subject / In-Reply-To / References / 引用正文。"""
    with open(path, 'rb') as f:
        orig = BytesParser(policy=policy.default).parse(f)
    reply_to = hdr(orig, 'Reply-To') or hdr(orig, 'From')
    to_addr = parseaddr(reply_to)[1] or reply_to
    orig_subj = hdr(orig, 'Subject')
    if orig_subj.lower().startswith('re:'):
        subj = orig_subj
    else:
        subj = 'Re: ' + orig_subj if orig_subj else 'Re: '
    orig_mid = _sanitize_header(orig.get('Message-ID', ''), 300)
    orig_refs = _sanitize_header(orig.get('References', ''), 1200)
    if orig_refs and orig_mid and orig_mid not in orig_refs:
        refs = (orig_refs + ' ' + orig_mid).strip()[:1500]
    else:
        refs = orig_refs or orig_mid
    t_body, h_body, _ = extract_parts(orig)
    orig_plain = (msg_plain_text(orig, t_body, h_body) or '').strip()[:4000]
    orig_date = msg_date(orig, os.path.getmtime(path)).strftime('%Y-%m-%d %H:%M')
    orig_from = hdr(orig, 'From')
    quoted = '\n'.join('> ' + ln for ln in orig_plain.splitlines())
    quote = '\n\n--- 原邮件 ---\n发件人: %s\n日期: %s\n主题: %s\n\n%s' % (
        orig_from, orig_date, orig_subj or '(无主题)', quoted)
    return {
        'from_addr': box,
        'to_addr': to_addr,
        'subject': subj,
        'in_reply_to': orig_mid,
        'references': refs,
        'quote': quote,
        'orig_subject': orig_subj or '(无主题)',
        'orig_from': orig_from,
        'orig_date': orig_date,
    }


@app.route('/admin/send/thread-mails')
def admin_send_thread_mails():
    """返回指定发件邮箱最近的收件列表(JSON),供发信页选择某封邮件直接回复。"""
    if not session.get('admin'):
        return {'error': '登录已失效'}, 401
    boxes = _admin_boxes()
    if boxes is None:
        return {'error': '登录已失效'}, 401
    box = request.args.get('box', '').strip()
    if box not in boxes:
        return {'error': '无效邮箱'}, 400
    q = request.args.get('q', '').strip().lower()[:100]
    md = maildir_path(box)
    if md is None:
        return {'mails': []}
    items = []
    now = time.time()
    for key, mt, sub in list_messages_sub(md):
        meta = _mail_meta(md, key, sub, mt)
        if meta is None:
            continue
        if q:
            hay = ' '.join((meta['subject'], meta['from'], meta['to'])).lower()
            if q not in hay:
                continue
        items.append({
            'key': key,
            'subject': meta['subject'],
            'from': meta['from'] or '(无发件人)',
            'date': meta['date'],
            'rel': rel_time(mt, now),
        })
        if len(items) >= 40:
            break
    return {'mails': items}


@app.route('/admin/send/reply-info')
def admin_send_reply_info():
    """返回指定邮件的回复预填信息(JSON),含完整 In-Reply-To 与 References 链。"""
    if not session.get('admin'):
        return {'error': '登录已失效'}, 401
    boxes = _admin_boxes()
    if boxes is None:
        return {'error': '登录已失效'}, 401
    box = request.args.get('box', '').strip()
    key = request.args.get('key', '').strip()
    if box not in boxes:
        return {'error': '无效邮箱'}, 400
    md = maildir_path(box)
    path = find_message_file(md, key) if md else None
    if path is None:
        return {'error': '邮件不存在'}, 404
    return _reply_info_from_file(box, path)


@app.route('/admin/send', methods=['GET', 'POST'])
def admin_send():
    """管理端写信并发送。支持 ?from= / ?reply_box=&reply_key= / ?resend= 预填。"""
    r = admin_required()
    if r:
        return r
    boxes = _admin_boxes()
    if boxes is None:
        session.clear()
        return redirect(url_for('admin_login'))

    admin_email = session.get('admin', '')
    default_from = admin_email if admin_email in boxes else (boxes[0] if boxes else '')
    form = {
        'from_addr': default_from,
        'to_addr': '',
        'cc_addr': '',
        'bcc_addr': '',
        'subject': '',
        'body_type': 'text',
        'body': '',
        'in_reply_to': '',
        'references': '',
        'reply_label': '',
    }
    flash_err = session.pop('flash_err', None)
    flash_msg = session.pop('flash_msg', None)

    if request.method == 'GET':
        req_from = request.args.get('from', '').strip()
        if req_from in boxes:
            form['from_addr'] = req_from
        reply_box = request.args.get('reply_box', '').strip()
        reply_key = request.args.get('reply_key', '').strip()
        resend_id = request.args.get('resend', '').strip()
        if reply_box and reply_key and reply_box in boxes:
            md = maildir_path(reply_box)
            path = find_message_file(md, reply_key) if md else None
            if path is not None:
                info = _reply_info_from_file(reply_box, path)
                form['from_addr'] = info['from_addr']
                form['to_addr'] = info['to_addr']
                form['subject'] = info['subject']
                form['in_reply_to'] = info['in_reply_to']
                form['references'] = info['references']
                form['body'] = info['quote']
                form['reply_label'] = '%s (%s)' % (info['orig_subject'], info['orig_from'])
        elif resend_id.isdigit():
            row = get_db().execute(
                'SELECT * FROM sent_mails WHERE id = ?', (int(resend_id),)
            ).fetchone()
            if row is not None:
                if row['from_addr'] in boxes:
                    form['from_addr'] = row['from_addr']
                form['to_addr'] = row['to_addr']
                form['cc_addr'] = row['cc_addr']
                form['bcc_addr'] = row['bcc_addr']
                form['subject'] = row['subject']
                if row['body_html']:
                    form['body_type'] = 'html'
                    form['body'] = row['body_html']
                else:
                    form['body_type'] = 'text'
                    form['body'] = row['body_text']
        return render_template(
            'send.html', boxes=boxes, notes=get_notes(), form=form,
            sent_total=_sent_total(), att_max_mb=SEND_ATTACHMENT_MAX // (1024 * 1024),
            att_count_max=SEND_ATTACHMENT_COUNT_MAX,
            flash_msg=flash_msg, flash_err=flash_err)

    # POST: 校验并发信
    form['from_addr'] = request.form.get('from_addr', '').strip()
    form['to_addr'] = request.form.get('to_addr', '').strip()
    form['cc_addr'] = request.form.get('cc_addr', '').strip()
    form['bcc_addr'] = request.form.get('bcc_addr', '').strip()
    form['subject'] = _sanitize_header(request.form.get('subject', ''), 300)
    form['body_type'] = 'html' if request.form.get('body_type') == 'html' else 'text'
    form['body'] = request.form.get('body', '')
    form['in_reply_to'] = _sanitize_header(request.form.get('in_reply_to', ''), 300)
    form['references'] = _sanitize_header(request.form.get('references', ''), 1500)
    form['reply_label'] = _sanitize_header(request.form.get('reply_label', ''), 300)

    def _err(msg_text):
        return render_template(
            'send.html', boxes=boxes, notes=get_notes(), form=form,
            sent_total=_sent_total(), att_max_mb=SEND_ATTACHMENT_MAX // (1024 * 1024),
            att_count_max=SEND_ATTACHMENT_COUNT_MAX,
            flash_msg=None, flash_err=msg_text), 400

    if form['from_addr'] not in boxes:
        return _err('请选择本服务器托管的有效发件邮箱')

    to_fmt, to_bare, to_bad = _parse_recipients(form['to_addr'])
    cc_fmt, cc_bare, cc_bad = _parse_recipients(form['cc_addr'])
    bcc_fmt, bcc_bare, bcc_bad = _parse_recipients(form['bcc_addr'])
    bad = to_bad + cc_bad + bcc_bad
    if bad:
        return _err('收件人邮箱格式不正确: %s' % ', '.join(bad[:3]))
    if not to_bare:
        return _err('请至少填写一个收件人')
    all_rcpts = list(dict.fromkeys(to_bare + cc_bare + bcc_bare))
    if len(all_rcpts) > SEND_RECIPIENTS_MAX:
        return _err('单封邮件收件人总数不能超过 %d 个' % SEND_RECIPIENTS_MAX)
    if not form['subject']:
        return _err('请填写邮件主题')

    # 读取附件
    attachments = []
    total_att_size = 0
    for f in request.files.getlist('attachments'):
        if not f or not f.filename:
            continue
        if len(attachments) >= SEND_ATTACHMENT_COUNT_MAX:
            return _err('单封邮件最多上传 %d 个附件' % SEND_ATTACHMENT_COUNT_MAX)
        fn = os.path.basename(f.filename).strip() or 'attachment'
        fn = _sanitize_header(fn, 200) or 'attachment'
        data = f.read(SEND_ATTACHMENT_MAX + 1)
        total_att_size += len(data)
        if total_att_size > SEND_ATTACHMENT_MAX:
            return _err('附件总大小不能超过 %d MB' % (SEND_ATTACHMENT_MAX // (1024 * 1024)))
        ctype = f.mimetype or mimetypes.guess_type(fn)[0] or 'application/octet-stream'
        attachments.append((fn, ctype, data))

    msg, msg_id = _build_email_message(
        form['from_addr'], to_fmt, cc_fmt, form['subject'],
        form['body_type'], form['body'], attachments,
        form['in_reply_to'], form['references'])

    status = 'sent'
    err_text = ''
    try:
        _send_smtp(msg, form['from_addr'], all_rcpts)
    except Exception as e:
        status = 'failed'
        err_text = str(e)[:1000]

    body_text = form['body'] if form['body_type'] == 'text' else strip_html(form['body']).strip()
    body_html = form['body'] if form['body_type'] == 'html' else ''
    now = time.time()
    db = get_db()
    cur = db.execute(
        'INSERT INTO sent_mails'
        ' (from_addr, to_addr, cc_addr, bcc_addr, subject, body_text, body_html,'
        '  message_id, in_reply_to, status, error, sent_by, created_at)'
        ' VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (form['from_addr'], ', '.join(to_fmt), ', '.join(cc_fmt), ', '.join(bcc_fmt),
         form['subject'], body_text, body_html, msg_id, form['in_reply_to'],
         status, err_text, admin_email, now))
    sent_id = cur.lastrowid
    for fn, ctype, data in attachments:
        db.execute(
            'INSERT INTO sent_attachments (sent_id, filename, content_type, size, data)'
            ' VALUES (?,?,?,?,?)', (sent_id, fn, ctype, len(data), data))
    db.commit()

    _sec_log.info('MAIL_SEND admin=%s from=%s to_count=%d status=%s',
                  log_safe(admin_email), log_safe(form['from_addr']),
                  len(all_rcpts), status)

    if status == 'sent':
        _save_to_maildir_sent(form['from_addr'], msg.as_bytes())
        session['flash_msg'] = '邮件已发送至 %s' % ', '.join(to_bare[:3]) + (
            ' 等 %d 人' % len(all_rcpts) if len(all_rcpts) > 3 else '')
        return redirect(url_for('admin_sent'))

    return render_template(
        'send.html', boxes=boxes, notes=get_notes(), form=form,
        sent_total=_sent_total(), att_max_mb=SEND_ATTACHMENT_MAX // (1024 * 1024),
        att_count_max=SEND_ATTACHMENT_COUNT_MAX,
        flash_msg=None, flash_err='发送失败: %s' % err_text), 502


@app.route('/admin/sent')
def admin_sent():
    """查看已发邮件列表:支持关键词搜索、按发件邮箱/状态筛选与分页。"""
    r = admin_required()
    if r:
        return r
    boxes = _admin_boxes()
    if boxes is None:
        session.clear()
        return redirect(url_for('admin_login'))

    q = request.args.get('q', '').strip()[:200]
    box = request.args.get('box', '').strip()
    status_filter = request.args.get('status', '').strip()
    if status_filter not in ('sent', 'failed'):
        status_filter = ''
    try:
        page = max(1, int(request.args.get('page', 1)))
    except ValueError:
        page = 1

    db = get_db()
    total_all = db.execute('SELECT COUNT(*) FROM sent_mails').fetchone()[0]
    box_counts = {
        r['from_addr']: r['cnt']
        for r in db.execute(
            'SELECT from_addr, COUNT(*) AS cnt FROM sent_mails GROUP BY from_addr')
    }
    sender_boxes = sorted(set(boxes) | set(box_counts.keys()))
    if box and box not in sender_boxes:
        box = ''

    where, params = [], []
    if box:
        where.append('from_addr = ?')
        params.append(box)
    if status_filter:
        where.append('status = ?')
        params.append(status_filter)
    if q:
        like = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        where.append(
            "(subject LIKE ? ESCAPE '\\' OR from_addr LIKE ? ESCAPE '\\'"
            " OR to_addr LIKE ? ESCAPE '\\' OR cc_addr LIKE ? ESCAPE '\\'"
            " OR bcc_addr LIKE ? ESCAPE '\\' OR body_text LIKE ? ESCAPE '\\')")
        params.extend([like] * 6)
    where_sql = (' WHERE ' + ' AND '.join(where)) if where else ''

    total = db.execute('SELECT COUNT(*) FROM sent_mails' + where_sql, params).fetchone()[0]
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(page, pages)
    rows = db.execute(
        'SELECT id, from_addr, to_addr, cc_addr, bcc_addr, subject, status, error,'
        ' sent_by, created_at FROM sent_mails' + where_sql +
        ' ORDER BY id DESC LIMIT ? OFFSET ?',
        params + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()

    att_counts = {}
    if rows:
        ids = [row['id'] for row in rows]
        marks = ','.join('?' * len(ids))
        for ar in db.execute(
            'SELECT sent_id, COUNT(*) AS cnt FROM sent_attachments'
            ' WHERE sent_id IN (%s) GROUP BY sent_id' % marks, ids):
            att_counts[ar['sent_id']] = ar['cnt']

    mails = []
    for row in rows:
        d = dict(row)
        d['date'] = datetime.fromtimestamp(row['created_at'], TZ).strftime('%Y-%m-%d %H:%M')
        d['att_count'] = att_counts.get(row['id'], 0)
        mails.append(d)

    base_args = {k: v for k, v in (('q', q), ('box', box), ('status', status_filter)) if v}
    return render_template(
        'sent.html', mails=mails, q=q, box=box, status_filter=status_filter,
        page=page, pages=pages, total=total, total_all=total_all,
        boxes=sender_boxes, box_counts=box_counts, notes=get_notes(),
        base_args=base_args,
        flash_msg=session.pop('flash_msg', None),
        flash_err=session.pop('flash_err', None))


@app.route('/admin/sent/<int:sid>')
def admin_sent_detail(sid):
    """查看单封已发邮件详情。"""
    r = admin_required()
    if r:
        return r
    db = get_db()
    row = db.execute('SELECT * FROM sent_mails WHERE id = ?', (sid,)).fetchone()
    if row is None:
        abort(404)
    atts = db.execute(
        'SELECT id, filename, content_type, size FROM sent_attachments'
        ' WHERE sent_id = ? ORDER BY id ASC', (sid,)).fetchall()
    html_body = row['body_html'] or None
    text_body = row['body_text'] or None
    remote = request.args.get('remote') == '1'
    g.allow_remote_img = remote
    if html_body and not remote:
        html_body = strip_remote_resources(html_body)
    back = _safe_sent_back(request.args.get('back', ''))
    return render_template(
        'sent_detail.html', mail=dict(row),
        date=datetime.fromtimestamp(row['created_at'], TZ).strftime('%Y-%m-%d %H:%M:%S'),
        text_body=text_body, html_body=html_body, remote=remote,
        atts=[dict(a) for a in atts], back=back,
        note=get_notes().get(row['from_addr'], ''),
        flash_msg=session.pop('flash_msg', None),
        flash_err=session.pop('flash_err', None))


@app.route('/admin/sent/<int:sid>/att/<int:aid>')
def admin_sent_attachment(sid, aid):
    """下载已发邮件的附件。"""
    r = admin_required()
    if r:
        return r
    row = get_db().execute(
        'SELECT filename, content_type, data FROM sent_attachments'
        ' WHERE id = ? AND sent_id = ?', (aid, sid)).fetchone()
    if row is None:
        abort(404)
    return Response(row['data'], mimetype='application/octet-stream', headers={
        'Content-Disposition': "attachment; filename*=utf-8''%s"
        % urllib.parse.quote(row['filename'] or 'attachment')})


@app.route('/admin/sent/delete', methods=['POST'])
def admin_sent_delete():
    """删除已发邮件记录及其附件(仅删 OneMail 记录,不影响已发出的邮件)。"""
    r = admin_required()
    if r:
        return r
    raw_ids = request.form.getlist('id')[:MAIL_BULK_MAX]
    ids = [int(x) for x in raw_ids if x.isdigit()]
    if ids:
        db = get_db()
        marks = ','.join('?' * len(ids))
        db.execute('DELETE FROM sent_attachments WHERE sent_id IN (%s)' % marks, ids)
        cur = db.execute('DELETE FROM sent_mails WHERE id IN (%s)' % marks, ids)
        db.commit()
        deleted = cur.rowcount
    else:
        deleted = 0
    if deleted:
        _sec_log.info('SENT_DELETE admin=%s count=%d',
                      log_safe(session.get('admin')), deleted)
        session['flash_msg'] = '已删除 %d 条发信记录' % deleted
    else:
        session['flash_err'] = '没有删除任何记录(未选中或记录已不存在)'
    return redirect(_safe_sent_back(request.form.get('next', '')))


# ---------- 统计 ----------

STATS_DAYS = 7
STATS_DAYS_CHOICES = (7, 30)
SEC_LOG_READ_MAX = 512 * 1024  # 安全日志统计最多读末尾 512 KB


def _day_start(ts=None):
    d = datetime.fromtimestamp(ts if ts is not None else time.time(), TZ)
    return d.replace(hour=0, minute=0, second=0, microsecond=0)


def _days_series(today, days_count, counts):
    days = [today - timedelta(days=i) for i in range(days_count - 1, -1, -1)]
    return [
        {
            'label': d.strftime('%m-%d'),
            'week': '一二三四五六日'[d.weekday()],
            'count': counts[i],
            'today': i == days_count - 1,
        }
        for i, d in enumerate(days)
    ]


def collect_mail_entries_sized(boxes):
    """汇总全部邮箱邮件及大小:返回 (entries, box_counts, box_sizes)。
    entries 为 [(box, maildir, key, mtime, sub, size)],按时间倒序。"""
    entries = []
    box_counts = {}
    box_sizes = {}
    for b in boxes:
        md = maildir_path(b)
        if md is None:
            box_counts[b] = 0
            box_sizes[b] = 0
            continue
        lst = list_messages_sized(md)
        box_counts[b] = len(lst)
        box_sizes[b] = sum(e[3] for e in lst)
        entries.extend((b, md, key, mt, sub, sz) for key, mt, sub, sz in lst)
    entries.sort(key=lambda e: e[3], reverse=True)
    return entries, box_counts, box_sizes


def mail_stats(boxes, days_count=STATS_DAYS, detailed=False):
    """邮件统计:总数、未读、空间占用、今日/昨日收件、今日验证码、近 N 天每日收件、
    邮件/空间最多的邮箱;detailed=True 时额外计算发件来源域名、托管域名分布、活跃/空/新建邮箱。
    收件时间按 Maildir 文件 mtime 计(即到达服务器的时间),不信任邮件头 Date。"""
    entries, box_counts, box_sizes = collect_mail_entries_sized(boxes)
    today = _day_start()
    today_ts = today.timestamp()
    yesterday_ts = (today - timedelta(days=1)).timestamp()
    days = [today - timedelta(days=i) for i in range(days_count - 1, -1, -1)]
    first_ts = days[0].timestamp()
    week_ago_ts = (today - timedelta(days=6)).timestamp()

    per_day = [0] * days_count
    today_mails = 0
    yesterday_mails = 0
    unread = 0
    today_codes = []
    total_size = sum(box_sizes.values())
    sender_domains = {}
    active_boxes_7d = set()

    for b, md, key, mt, sub, _sz in entries:
        meta = _mail_meta(md, key, sub, mt)
        if meta:
            if meta['unread']:
                unread += 1
            if detailed:
                addr = parseaddr(meta.get('from', ''))[1].lower()
                if '@' in addr:
                    dom = addr.rsplit('@', 1)[1]
                    if dom:
                        sender_domains[dom] = sender_domains.get(dom, 0) + 1
        if mt >= week_ago_ts:
            active_boxes_7d.add(b)
        if mt >= first_ts:
            idx = (_day_start(mt).date() - days[0].date()).days
            if 0 <= idx < days_count:
                per_day[idx] += 1
        if mt >= today_ts:
            today_mails += 1
            ent = _entry_for(md, key, mt)
            if ent and ent['code']:
                today_codes.append(dict(ent, box=b))
        elif mt >= yesterday_ts:
            yesterday_mails += 1

    top_boxes = sorted(((n, b) for b, n in box_counts.items() if n),
                       key=lambda x: (-x[0], x[1]))[:8]

    res = {
        'boxes': len(boxes),
        'mails': len(entries),
        'unread': unread,
        'total_size': total_size,
        'today_mails': today_mails,
        'yesterday_mails': yesterday_mails,
        'today_delta': today_mails - yesterday_mails,
        'today_codes': today_codes,
        'days_count': days_count,
        'days': _days_series(today, days_count, per_day),
        'period_mails': sum(per_day),
        'day_max': max(per_day) if any(per_day) else 0,
        'top_boxes': [{'box': b, 'count': n} for n, b in top_boxes],
        'top_max': top_boxes[0][0] if top_boxes else 0,
        'box_counts': box_counts,
    }

    if detailed:
        top_senders = sorted(sender_domains.items(), key=lambda x: (-x[1], x[0]))[:8]
        top_size = sorted(((sz, b) for b, sz in box_sizes.items() if sz),
                          key=lambda x: (-x[0], x[1]))[:8]
        dom_map = {}
        new_boxes_7d = 0
        empty_boxes = 0
        for b in boxes:
            cnt = box_counts.get(b, 0)
            sz = box_sizes.get(b, 0)
            if cnt == 0:
                empty_boxes += 1
            cts = mailbox_created(b)
            if cts and cts >= week_ago_ts:
                new_boxes_7d += 1
            dom = b.split('@', 1)[1] if '@' in b else '(未知)'
            st = dom_map.setdefault(dom, {'domain': dom, 'boxes': 0, 'mails': 0, 'size': 0})
            st['boxes'] += 1
            st['mails'] += cnt
            st['size'] += sz
        domain_stats = sorted(dom_map.values(),
                              key=lambda x: (-x['mails'], -x['boxes'], x['domain']))
        res.update({
            'top_senders': [{'domain': d, 'count': n} for d, n in top_senders],
            'sender_max': top_senders[0][1] if top_senders else 0,
            'top_size_boxes': [{'box': b, 'size': sz, 'count': box_counts.get(b, 0)}
                               for sz, b in top_size],
            'top_size_max': top_size[0][0] if top_size else 0,
            'domain_stats': domain_stats,
            'empty_boxes': empty_boxes,
            'new_boxes_7d': new_boxes_7d,
            'active_boxes_7d': len(active_boxes_7d),
        })
    return res


def sent_stats(days_count=STATS_DAYS):
    """发信统计:总数、成功/失败数、成功率、今日/昨日对比、近 N 天趋势与最近发信。"""
    db = get_db()
    today = _day_start()
    today_ts = today.timestamp()
    yesterday_ts = (today - timedelta(days=1)).timestamp()
    days = [today - timedelta(days=i) for i in range(days_count - 1, -1, -1)]
    first_ts = days[0].timestamp()

    row = db.execute(
        "SELECT COUNT(*) AS total,"
        " SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) AS ok,"
        " SUM(CASE WHEN status != 'sent' THEN 1 ELSE 0 END) AS fail,"
        " SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS today,"
        " SUM(CASE WHEN created_at >= ? AND created_at < ? THEN 1 ELSE 0 END) AS yesterday"
        ' FROM sent_mails', (today_ts, yesterday_ts, today_ts)).fetchone()
    total = row['total'] or 0
    ok = row['ok'] or 0
    fail = row['fail'] or 0
    today_n = row['today'] or 0
    yesterday_n = row['yesterday'] or 0
    success_rate = round(ok / total * 100, 1) if total else 100.0

    per_day = [0] * days_count
    for r in db.execute(
        'SELECT created_at FROM sent_mails WHERE created_at >= ?', (first_ts,)):
        idx = (_day_start(r['created_at']).date() - days[0].date()).days
        if 0 <= idx < days_count:
            per_day[idx] += 1

    recent_rows = db.execute(
        'SELECT id, from_addr, to_addr, subject, status, created_at'
        ' FROM sent_mails ORDER BY id DESC LIMIT 6').fetchall()
    recent = [
        {
            'id': r['id'],
            'from_addr': r['from_addr'],
            'to_addr': r['to_addr'],
            'subject': r['subject'] or '(无主题)',
            'status': r['status'],
            'date': datetime.fromtimestamp(r['created_at'], TZ).strftime('%m-%d %H:%M'),
        }
        for r in recent_rows
    ]
    return {
        'total': total,
        'ok': ok,
        'failed': fail,
        'success_rate': success_rate,
        'today': today_n,
        'yesterday': yesterday_n,
        'today_delta': today_n - yesterday_n,
        'days': _days_series(today, days_count, per_day),
        'period_total': sum(per_day),
        'day_max': max(per_day) if any(per_day) else 0,
        'recent': recent,
    }


def link_stats(host, limit=8, days_count=STATS_DAYS, detailed=False):
    """链接统计:有效链接数、今日访问/独立 IP、近 N 天访问趋势、即将过期提醒与最近活跃链接。"""
    db = get_db()
    now = time.time()
    today = _day_start()
    today_ts = today.timestamp()
    yesterday_ts = (today - timedelta(days=1)).timestamp()

    active = db.execute(
        'SELECT COUNT(*) FROM links WHERE active = 1'
        ' AND (expires_at IS NULL OR expires_at >= ?)', (now,)).fetchone()[0]
    total = db.execute('SELECT COUNT(*) FROM links').fetchone()[0]
    today_row = db.execute(
        'SELECT COUNT(*) AS cnt, COUNT(DISTINCT ip) AS ips'
        ' FROM access_log WHERE ts >= ?', (today_ts,)).fetchone()
    today_visits = today_row['cnt'] or 0
    today_ips = today_row['ips'] or 0
    yesterday_visits = db.execute(
        'SELECT COUNT(*) FROM access_log WHERE ts >= ? AND ts < ?',
        (yesterday_ts, today_ts)).fetchone()[0]

    recent = []
    if limit > 0:
        rows = db.execute('''
            SELECT l.*, COUNT(a.id) AS visits, MAX(a.ts) AS last_visit
            FROM links l JOIN access_log a ON a.link_id = l.id
            GROUP BY l.id ORDER BY last_visit DESC LIMIT ?
        ''', (limit,)).fetchall()
        recent = [link_view(r, host, now, r['visits'], r['last_visit']) for r in rows]

    res = {
        'active': active,
        'total': total,
        'today_visits': today_visits,
        'yesterday_visits': yesterday_visits,
        'today_delta': today_visits - yesterday_visits,
        'today_ips': today_ips,
        'recent': recent,
    }

    if detailed:
        soon_ts = now + 3 * 86400
        st = db.execute(
            'SELECT'
            ' SUM(CASE WHEN active = 1 AND expires_at IS NULL THEN 1 ELSE 0 END) AS perm,'
            ' SUM(CASE WHEN active = 1 AND expires_at >= ? AND expires_at <= ? THEN 1 ELSE 0 END) AS soon,'
            ' SUM(CASE WHEN active = 1 AND expires_at < ? THEN 1 ELSE 0 END) AS exp,'
            ' SUM(CASE WHEN active = 0 THEN 1 ELSE 0 END) AS rev'
            ' FROM links', (now, soon_ts, now)).fetchone()
        expiring_rows = db.execute(
            'SELECT * FROM links WHERE active = 1 AND expires_at >= ? AND expires_at <= ?'
            ' ORDER BY expires_at ASC LIMIT 5', (now, soon_ts)).fetchall()
        expiring_list = [link_view(r, host, now) for r in expiring_rows]

        days = [today - timedelta(days=i) for i in range(days_count - 1, -1, -1)]
        first_ts = days[0].timestamp()
        per_day = [0] * days_count
        period_ips = set()
        for r in db.execute(
            'SELECT ts, ip FROM access_log WHERE ts >= ?', (first_ts,)):
            idx = (_day_start(r['ts']).date() - days[0].date()).days
            if 0 <= idx < days_count:
                per_day[idx] += 1
            if r['ip']:
                period_ips.add(r['ip'])

        res.update({
            'permanent': st['perm'] or 0,
            'expiring_soon': st['soon'] or 0,
            'expired': st['exp'] or 0,
            'revoked': st['rev'] or 0,
            'expiring_list': expiring_list,
            'visit_days': _days_series(today, days_count, per_day),
            'period_visits': sum(per_day),
            'period_ips': len(period_ips),
            'visit_day_max': max(per_day) if any(per_day) else 0,
        })
    return res


_SEC_IP_RE = re.compile(r'\bip=(\S+)')


def security_stats():
    """读取 security.log 末尾,统计近 24 小时与近 7 天的安全事件及异常来源 IP。"""
    now = time.time()
    cut_24h = now - 86400
    cut_7d = now - 7 * 86400
    counts = {
        'login_fail_24h': 0, 'login_fail_7d': 0,
        'login_lock_24h': 0, 'login_lock_7d': 0,
        'token404_24h': 0, 'token404_7d': 0,
        'token429_24h': 0, 'token429_7d': 0,
        'mail_del_7d': 0, 'mail_send_7d': 0,
    }
    ip_hits = {}
    log_path = _sec_handler.baseFilename
    try:
        with open(log_path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            if size > SEC_LOG_READ_MAX:
                f.seek(-SEC_LOG_READ_MAX, os.SEEK_END)
                f.readline()  # 丢弃不完整的首行
            else:
                f.seek(0)
            lines = f.read().decode('utf-8', 'replace').splitlines()
    except OSError:
        lines = []

    for line in lines:
        parts = line.split(' ', 2)
        if len(parts) < 2:
            continue
        try:
            dt = datetime.strptime(parts[0], '%Y-%m-%dT%H:%M:%S')
            ts = dt.timestamp()
        except ValueError:
            continue
        if ts < cut_7d:
            continue
        ev = parts[1]
        in_24h = ts >= cut_24h
        if ev == 'LOGIN_FAIL':
            counts['login_fail_7d'] += 1
            if in_24h:
                counts['login_fail_24h'] += 1
        elif ev == 'LOGIN_LOCKED':
            counts['login_lock_7d'] += 1
            if in_24h:
                counts['login_lock_24h'] += 1
        elif ev == 'TOKEN404':
            counts['token404_7d'] += 1
            if in_24h:
                counts['token404_24h'] += 1
        elif ev == 'TOKEN429':
            counts['token429_7d'] += 1
            if in_24h:
                counts['token429_24h'] += 1
        elif ev == 'MAIL_DELETE':
            counts['mail_del_7d'] += 1
        elif ev == 'MAIL_SEND':
            counts['mail_send_7d'] += 1
        if ev in ('LOGIN_FAIL', 'LOGIN_LOCKED', 'TOKEN404', 'TOKEN429'):
            m = _SEC_IP_RE.search(line)
            if m:
                ip = m.group(1)
                ip_hits[ip] = ip_hits.get(ip, 0) + 1

    top_ips = sorted(ip_hits.items(), key=lambda x: (-x[1], x[0]))[:5]
    counts['alerts_24h'] = (counts['login_fail_24h'] + counts['login_lock_24h']
                            + counts['token404_24h'] + counts['token429_24h'])
    counts['alerts_7d'] = (counts['login_fail_7d'] + counts['login_lock_7d']
                           + counts['token404_7d'] + counts['token429_7d'])
    counts['top_ips'] = [{'ip': ip, 'count': n} for ip, n in top_ips]
    return counts


@app.route('/admin/stats')
def admin_stats():
    r = admin_required()
    if r:
        return r
    boxes = _admin_boxes()
    if boxes is None:
        session.clear()
        return redirect(url_for('admin_login'))
    try:
        days_count = int(request.args.get('days', STATS_DAYS))
    except ValueError:
        days_count = STATS_DAYS
    if days_count not in STATS_DAYS_CHOICES:
        days_count = STATS_DAYS
    return render_template(
        'stats.html',
        days_count=days_count,
        ms=mail_stats(boxes, days_count=days_count, detailed=True),
        ls=link_stats(request.host, days_count=days_count, detailed=True),
        ss=sent_stats(days_count=days_count),
        sec=security_stats(),
        notes=get_notes())


# ---------- 启动预读 ----------

def prewarm_mail_cache():
    """后台把全部邮件头、验证码和正文文本读进缓存,首次打开邮件管理/统计页、
    全文搜索都不用现读上千个文件。
    直接遍历 MAILBOX_ROOT,不依赖管理员凭据;出错只影响缓存,不影响服务。"""
    t0 = time.time()
    n = 0
    try:
        # Linux 上 nice 值按线程生效:预读线程降为低优先级,不和请求抢 CPU
        os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 15)
    except (AttributeError, OSError):
        pass
    try:
        for domain in sorted(os.listdir(MAILBOX_ROOT)):
            ddir = os.path.join(MAILBOX_ROOT, domain)
            if not os.path.isdir(ddir):
                continue
            for local in sorted(os.listdir(ddir)):
                md = maildir_path('%s@%s' % (local, domain))
                if md is None:
                    continue
                for key, mt, sub in list_messages_sub(md):
                    _mail_meta(md, key, sub, mt)
                    _entry_for(md, key, mt)   # 顺带缓存验证码和全文搜索文本
                    n += 1
    except Exception as e:  # noqa: BLE001 —— 预读失败不能拖垮 worker
        app.logger.warning('prewarm failed: %s', e)
        return
    app.logger.warning('prewarm: %d mails cached in %d ms',
                       n, int((time.time() - t0) * 1000))


def start_prewarm():
    # 本地开发/测试没有 MAILBOX_ROOT 时跳过;ONEMAIL_NO_PREWARM=1 可手动关闭
    if os.environ.get('ONEMAIL_NO_PREWARM') == '1' or not os.path.isdir(MAILBOX_ROOT):
        return
    threading.Thread(target=prewarm_mail_cache, name='onemail-prewarm',
                     daemon=True).start()


start_prewarm()


if __name__ == '__main__':
    # 仅供本地调试;生产用 gunicorn(见 deploy/onemail.service)
    app.run(host=DEV_HOST, port=DEV_PORT)
