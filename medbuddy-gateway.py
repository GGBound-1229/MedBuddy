#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MedBuddy 平台网关 v2 —— 多账号池 + 客户端密钥 + 管理控制台

对外：
    POST /v1/messages            Anthropic 协议（透传，含 SSE）
    POST /v1/chat/completions    OpenAI 协议（双向转换）
    GET  /v1/models              可用模型（受模型开关控制）
    GET  /health

管理（需密码登录，仅本机）：
    GET  /                       控制台
    POST /admin/login            登录  {password}
    POST /admin/logout
    GET  /admin/me               登录态
    POST /admin/password         改密码 {old,new}
    GET  /admin/pool             账号池
    POST /admin/add              加账号 {name} -> job_id
    GET  /admin/job?id=          任务进度
    POST /admin/cancel           取消任务
    POST /admin/remove           出池 {name}
    POST /admin/refresh          全部验活
    GET  /admin/keys             客户端密钥列表
    POST /admin/keys/create      新建 {note, models}
    POST /admin/keys/delete      删除 {id}
    POST /admin/keys/toggle      启用/禁用 {id}
    GET  /admin/models           模型列表
    POST /admin/models/update    改 {model, alias, enabled}
    GET  /admin/logs?limit=      请求日志
    GET  /admin/export           LiteLLM 配置

用法:
    python medbuddy-gateway.py --port 8787
    python medbuddy-gateway.py --admin-password mypass
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import importlib.util
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(HERE, 'pool.db')
UPSTREAM = 'https://medbuddy.me'
UA = 'medbuddy-platform/2.0'

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


# ================================================================ 数据库

def gwdb():
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.executescript("""
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS client_keys(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key TEXT NOT NULL UNIQUE,
        note TEXT DEFAULT '',
        models TEXT DEFAULT '',
        enabled INTEGER DEFAULT 1,
        created_at INTEGER,
        last_used_at INTEGER,
        total_calls INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS models(
        model TEXT PRIMARY KEY,
        alias TEXT DEFAULT '',
        enabled INTEGER DEFAULT 1,
        sort INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER,
        key_prefix TEXT,
        account TEXT,
        model TEXT,
        path TEXT,
        status INTEGER,
        in_tokens INTEGER,
        out_tokens INTEGER,
        ms INTEGER,
        err TEXT
    );
    """)
    con.commit()
    return con


# ================================================================ 密码与会话

SESSIONS = {}
SESSION_TTL = 12 * 3600


def hash_pw(password, salt=None, iters=200_000):
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), iters)
    return '%s$%s$%d' % (salt, h.hex(), iters)


def verify_pw(password, stored):
    try:
        salt, hexh, iters = stored.split('$')
        h = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(h.hex(), hexh)
    except Exception:
        return False


def get_setting(con, k, default=None):
    r = con.execute('SELECT value FROM settings WHERE key=?', (k,)).fetchone()
    return r['value'] if r else default


def set_setting(con, k, v):
    con.execute('INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)', (k, v))
    con.commit()


def ensure_admin_password(explicit=None):
    """返回 (password_plain_or_None, is_new)"""
    con = gwdb()
    stored = get_setting(con, 'admin_password')
    if explicit:
        set_setting(con, 'admin_password', hash_pw(explicit))
        con.close()
        return explicit, explicit is not None and not stored
    if stored:
        con.close()
        return None, False
    pw = 'admin-' + secrets.token_hex(4)
    set_setting(con, 'admin_password', hash_pw(pw))
    con.close()
    return pw, True


def session_new():
    tok = secrets.token_urlsafe(24)
    SESSIONS[tok] = time.time() + SESSION_TTL
    return tok


def session_ok(tok):
    exp = SESSIONS.get(tok)
    if not exp:
        return False
    if exp < time.time():
        SESSIONS.pop(tok, None)
        return False
    return True


# ================================================================ 客户端密钥 / 模型 / 日志

def find_client_key(key):
    if not key:
        return None
    con = gwdb()
    r = con.execute('SELECT * FROM client_keys WHERE key=? AND enabled=1', (key,)).fetchone()
    con.close()
    return dict(r) if r else None


def touch_client_key(kid):
    con = gwdb()
    con.execute('UPDATE client_keys SET last_used_at=?, total_calls=total_calls+1 WHERE id=?',
                (int(time.time()), kid))
    con.commit()
    con.close()


def allowed_models():
    con = gwdb()
    rows = con.execute('SELECT model,alias FROM models WHERE enabled=1 ORDER BY sort,model').fetchall()
    con.close()
    return [{'id': (r['alias'] or r['model']), 'real': r['model']} for r in rows]


def resolve_model(requested):
    """别名或真名 -> 真模型名；不在白名单返回 None"""
    for m in allowed_models():
        if requested == m['id'] or requested == m['real']:
            return m['real']
    return None


def sync_models_from_pool(pool):
    """把池子里出现过的模型补进 models 表（不覆盖已有开关）"""
    con = gwdb()
    have = {r['model'] for r in con.execute('SELECT model FROM models').fetchall()}
    n = 0
    for a in pool.accounts:
        for m in a['models']:
            if m and m not in have:
                con.execute('INSERT OR IGNORE INTO models(model,alias,enabled,sort) VALUES(?,?,1,0)', (m, ''))
                have.add(m)
                n += 1
    con.commit()
    con.close()
    return n


def add_log(**kw):
    try:
        con = gwdb()
        con.execute('INSERT INTO logs(ts,key_prefix,account,model,path,status,in_tokens,out_tokens,ms,err)'
                    ' VALUES(?,?,?,?,?,?,?,?,?,?)',
                    (int(time.time()), kw.get('key_prefix'), kw.get('account'), kw.get('model'),
                     kw.get('path'), kw.get('status'), kw.get('in_tokens'), kw.get('out_tokens'),
                     kw.get('ms'), (kw.get('err') or '')[:300]))
        con.commit()
        con.execute('DELETE FROM logs WHERE id < (SELECT MAX(id)-3000 FROM logs)')
        con.commit()
        con.close()
    except Exception as e:
        print('[log] 写日志失败: %s' % e, flush=True)


# ================================================================ 账号池

class Pool:
    def __init__(self, db_path):
        self.db_path = db_path
        self.lock = threading.Lock()
        self.accounts = []
        self.dead = set()
        self.cooldown = {}
        self.cursor = 0
        self.last_reload = 0
        self.reload(force=True)

    def reload(self, force=False):
        now = time.time()
        if not force and now - self.last_reload < 30:
            return
        try:
            con = sqlite3.connect(self.db_path, timeout=15)
            rows = con.execute(
                "SELECT name,key,models,quota_pct FROM accounts WHERE status='ok'").fetchall()
            con.close()
        except Exception as e:
            print('[pool] 读库失败: %s' % e, flush=True)
            rows = []
        with self.lock:
            self.accounts = [{'name': r[0], 'key': r[1],
                              'models': [m for m in (r[2] or '').split(',') if m],
                              'quota': r[3]} for r in rows]
            self.dead -= {a['name'] for a in self.accounts}
            self.last_reload = now

    def available(self):
        now = time.time()
        with self.lock:
            return [a for a in self.accounts
                    if a['name'] not in self.dead
                    and self.cooldown.get(a['name'], 0) <= now]

    def pick(self):
        cands = self.available()
        if not cands:
            return None
        with self.lock:
            self.cursor = (self.cursor + 1) % max(1, len(cands))
            return cands[self.cursor]

    def mark_dead(self, name):
        with self.lock:
            self.dead.add(name)
        print('[pool] 账号失效: %s' % name, flush=True)

    def mark_cooldown(self, name, secs=60):
        with self.lock:
            self.cooldown[name] = time.time() + secs
        print('[pool] 账号冷却 %ds: %s' % (secs, name), flush=True)

    def snapshot(self):
        now = time.time()
        with self.lock:
            return [{'name': a['name'], 'prefix': a['key'][:10], 'models': a['models'],
                     'quota': a['quota'],
                     'state': ('dead' if a['name'] in self.dead else
                               ('cooling' if self.cooldown.get(a['name'], 0) > now else 'ok')),
                     'cooldown_left': max(0, int(self.cooldown.get(a['name'], 0) - now))}
                    for a in self.accounts]


# ================================================================ 上游

def upstream_post(path, payload, key, timeout=300):
    req = urllib.request.Request(
        UPSTREAM + path, data=json.dumps(payload).encode(),
        headers={'Authorization': 'Bearer ' + key, 'x-api-key': key,
                 'Content-Type': 'application/json',
                 'anthropic-version': '2023-06-01', 'User-Agent': UA},
        method='POST')
    return urllib.request.urlopen(req, timeout=timeout, context=CTX)


def probe_key(key, timeout=20):
    req = urllib.request.Request(UPSTREAM + '/v1/models',
                                 headers={'Authorization': 'Bearer ' + key, 'User-Agent': UA})
    try:
        d = json.loads(urllib.request.urlopen(req, timeout=timeout, context=CTX).read())
        return [m.get('id') for m in d.get('data', [])]
    except Exception:
        return None


# ================================================================ 协议转换

def oai_to_anthropic(body):
    system_parts, msgs = [], []
    for m in body.get('messages', []):
        role, content = m.get('role'), m.get('content')
        if isinstance(content, list):
            texts = []
            for part in content:
                if isinstance(part, dict):
                    if part.get('type') == 'text':
                        texts.append(part.get('text', ''))
                    elif part.get('type') == 'image_url':
                        print('[convert] 丢弃图片输入（未实现）', flush=True)
            content = '\n'.join(t for t in texts if t)
        if role == 'system':
            system_parts.append(content or '')
        elif role in ('user', 'assistant'):
            msgs.append({'role': role, 'content': content or ''})
        elif role == 'tool':
            msgs.append({'role': 'user',
                         'content': '[tool result: %s] %s' % (m.get('tool_call_id', ''), content)})

    out = {'model': body.get('model'), 'messages': msgs,
           'max_tokens': body.get('max_tokens') or body.get('max_completion_tokens') or 4096}
    if system_parts:
        out['system'] = '\n\n'.join(system_parts)
    for src in ('temperature', 'top_p'):
        if body.get(src) is not None:
            out[src] = body[src]
    if body.get('stop'):
        st = body['stop']
        out['stop_sequences'] = st if isinstance(st, list) else [st]
    if body.get('stream'):
        out['stream'] = True

    tools = []
    for t in body.get('tools') or []:
        fn = t.get('function') or {}
        if fn.get('name'):
            tools.append({'name': fn['name'], 'description': fn.get('description', ''),
                          'input_schema': fn.get('parameters') or {'type': 'object', 'properties': {}}})
    if tools:
        out['tools'] = tools
        if body.get('tool_choice') == 'required':
            out['tool_choice'] = {'type': 'any'}
    return out


def anthropic_to_oai(resp, model):
    text, thinking, tool_calls = '', '', []
    for blk in resp.get('content', []):
        t = blk.get('type')
        if t == 'text':
            text += blk.get('text', '')
        elif t == 'thinking':
            thinking += blk.get('thinking', '')
        elif t == 'tool_use':
            tool_calls.append({'id': blk.get('id'), 'type': 'function',
                               'function': {'name': blk.get('name'),
                                            'arguments': json.dumps(blk.get('input') or {},
                                                                    ensure_ascii=False)}})
    finish = {'end_turn': 'stop', 'max_tokens': 'length',
              'tool_use': 'tool_calls', 'stop_sequence': 'stop'}.get(resp.get('stop_reason'), 'stop')
    msg = {'role': 'assistant', 'content': text}
    if thinking:
        msg['reasoning_content'] = thinking
    if tool_calls:
        msg['tool_calls'] = tool_calls
        if not text:
            msg['content'] = None
    u = resp.get('usage') or {}
    return {'id': resp.get('id', 'chatcmpl-' + str(int(time.time()))),
            'object': 'chat.completion', 'created': int(time.time()), 'model': model,
            'choices': [{'index': 0, 'message': msg, 'finish_reason': finish}],
            'usage': {'prompt_tokens': u.get('input_tokens', 0),
                      'completion_tokens': u.get('output_tokens', 0),
                      'total_tokens': u.get('input_tokens', 0) + u.get('output_tokens', 0)}}


class SseTranslator:
    def __init__(self, model, cid):
        self.model, self.id, self.created = model, cid, int(time.time())
        self.sent_role, self.finish, self.tool_idx = False, None, -1
        self.usage = {}

    def _chunk(self, delta, finish=None):
        return {'id': self.id, 'object': 'chat.completion.chunk', 'created': self.created,
                'model': self.model,
                'choices': [{'index': 0, 'delta': delta, 'finish_reason': finish}]}

    def feed(self, event, data):
        out = []
        if event == 'message_start':
            self.usage.update((data.get('message') or {}).get('usage') or {})
            if not self.sent_role:
                out.append(self._chunk({'role': 'assistant', 'content': ''}))
                self.sent_role = True
        elif event == 'content_block_start':
            blk = data.get('content_block') or {}
            if blk.get('type') == 'tool_use':
                self.tool_idx += 1
                out.append(self._chunk({'tool_calls': [{
                    'index': self.tool_idx, 'id': blk.get('id'), 'type': 'function',
                    'function': {'name': blk.get('name'), 'arguments': ''}}]}))
        elif event == 'content_block_delta':
            d = data.get('delta') or {}
            if d.get('type') == 'text_delta':
                out.append(self._chunk({'content': d.get('text', '')}))
            elif d.get('type') == 'thinking_delta':
                out.append(self._chunk({'reasoning_content': d.get('thinking', '')}))
            elif d.get('type') == 'input_json_delta':
                out.append(self._chunk({'tool_calls': [{
                    'index': max(0, self.tool_idx),
                    'function': {'arguments': d.get('partial_json', '')}}]}))
        elif event == 'message_delta':
            self.usage.update(data.get('usage') or {})
            r = (data.get('delta') or {}).get('stop_reason')
            self.finish = {'end_turn': 'stop', 'max_tokens': 'length',
                           'tool_use': 'tool_calls', 'stop_sequence': 'stop'}.get(r, 'stop')
        elif event == 'message_stop':
            out.append(self._chunk({}, self.finish or 'stop'))
        return out


# ================================================================ 加账号任务

def _load_poolmod():
    p = os.path.join(HERE, 'medbuddy-pool.py')
    spec = importlib.util.spec_from_file_location('mbpool', p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


try:
    POOLMOD = _load_poolmod()
except Exception as _e:
    print('[job] 载入 medbuddy-pool.py 失败: %s' % _e, flush=True)
    POOLMOD = None

JOBS = {}
JOBS_LOCK = threading.Lock()


def _job_set(jid, **kw):
    with JOBS_LOCK:
        if jid in JOBS:
            JOBS[jid].update(kw)


def _job_cancelled(jid):
    with JOBS_LOCK:
        return JOBS.get(jid, {}).get('cancel', False)


def _job_new(name):
    jid = uuid.uuid4().hex[:12]
    with JOBS_LOCK:
        JOBS[jid] = {'id': jid, 'name': name, 'state': 'running', 'step': '准备中',
                     'login_url': None, 'error': None, 'started': time.time(),
                     'cancel': False, 'prefix': None, 'quota': None}
    threading.Thread(target=_job_run, args=(jid, name), daemon=True).start()
    return jid


def _job_run(jid, name):
    if POOLMOD is None:
        _job_set(jid, state='failed', error='medbuddy-pool.py 未载入')
        return
    sdir = POOLMOD.state_dir_for(name)
    daemon = None
    try:
        _job_set(jid, step='启动 daemon')
        daemon = POOLMOD.start_daemon(sdir)
        cfg = POOLMOD.wait_listener(sdir)
        base = 'http://' + cfg['addr']
        hdr = {'Authorization': 'Bearer ' + cfg['auth']['token']}

        st, info = POOLMOD.http('GET', base + '/v1/account/user_info', headers=hdr, timeout=10)
        user = ((info or {}).get('user') or {}) if isinstance(info, dict) else {}

        if not user.get('name'):
            _job_set(jid, step='等待浏览器登录')
            st, out = POOLMOD.http('POST', base + '/v1/account/login/start',
                                   body={'method': 'browser'}, headers=hdr, timeout=25)
            if st != 200 or not isinstance(out, dict) or not out.get('login_url'):
                raise RuntimeError('登录接口失败: %s' % st)
            _job_set(jid, login_url=out['login_url'])
            t0 = time.time()
            while time.time() - t0 < 600:
                if _job_cancelled(jid):
                    raise RuntimeError('已取消')
                st, info = POOLMOD.http('GET', base + '/v1/account/user_info', headers=hdr, timeout=10)
                user = ((info or {}).get('user') or {}) if isinstance(info, dict) else {}
                if user.get('name'):
                    break
                time.sleep(3)
            if not user.get('name'):
                raise RuntimeError('登录超时')

        _job_set(jid, step='已登录 %s，等待平台连接' % user.get('name'))
        wid, prefix, connected = None, None, False
        t0 = time.time()
        while time.time() - t0 < 180:
            if _job_cancelled(jid):
                raise RuntimeError('已取消')
            st, ws = POOLMOD.http('GET', base + '/v1/workspaces', headers=hdr, timeout=10)
            if st == 200 and isinstance(ws, dict) and ws.get('workspaces'):
                wid = ws['workspaces'][0]['id']
                st2, bs = POOLMOD.http('GET', base + '/v1/workspaces/%s/bestapi' % wid,
                                       headers=hdr, timeout=10)
                if st2 == 200 and isinstance(bs, dict) and bs.get('connected'):
                    connected = True
                    prefix = (bs.get('keyPrefix') or '').strip()
                    break
            time.sleep(4)
        if not connected:
            raise RuntimeError('平台连接未建立')

        for left in range(60, 0, -5):
            if _job_cancelled(jid):
                raise RuntimeError('已取消')
            _job_set(jid, step='等 key 解密（%ds）' % left)
            time.sleep(5)

        _job_set(jid, step='扫描内存')
        try:
            pid = int(open(os.path.join(sdir, 'run', 'tuttid.pid')).read().strip())
        except Exception:
            pid = daemon.pid
        key, models = POOLMOD.extract_key(
            pid, expect_prefix=prefix[3:] if prefix and prefix.startswith('sk-') else None)
        if not key:
            raise RuntimeError('未扫到有效 key')

        st, usage = POOLMOD.http('GET', base + '/v1/account/coding_plan_usage', headers=hdr, timeout=10)
        pct = None
        if st == 200 and isinstance(usage, dict) and usage.get('windows'):
            pct = usage['windows'][0].get('percent_remaining')

        con = POOLMOD.db()
        con.execute("""INSERT OR REPLACE INTO accounts
            (name,key,prefix,user_name,user_id,state_dir,models,quota_pct,resets_at,created_at,last_ok_at,status)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,'ok')""",
                    (name, key, key[:10], user.get('name'), user.get('user_id'), sdir,
                     ','.join(models or []), pct, None, int(time.time()), int(time.time())))
        con.commit()
        con.close()

        _job_set(jid, state='done', step='已入池', prefix=key[:10], quota=pct)
        if Handler.pool:
            Handler.pool.reload(force=True)
            sync_models_from_pool(Handler.pool)
        print('[job] %s 入池成功' % name, flush=True)

    except Exception as e:
        _job_set(jid, state='failed', error=str(e)[:300])
        print('[job] %s 失败: %s' % (name, e), flush=True)
    finally:
        try:
            if daemon:
                POOLMOD.stop_daemon(daemon)
        except Exception:
            pass
        if Handler.pool:
            Handler.pool.reload(force=True)


# ================================================================ HTTP

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    pool = None

    def log_message(self, fmt, *args):
        pass

    # ---- 基础设施

    def _json(self, code, obj):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _err(self, code, msg, type_='invalid_request_error'):
        self._json(code, {'error': {'message': msg, 'type': type_}})

    def _chunk_write(self, data: bytes):
        self.wfile.write(('%X\r\n' % len(data)).encode() + data + b'\r\n')
        self.wfile.flush()

    def _start_sse(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream; charset=utf-8')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Transfer-Encoding', 'chunked')
        self.end_headers()

    def _end_sse(self):
        try:
            self.wfile.write(b'0\r\n\r\n')
            self.wfile.flush()
        except Exception:
            pass

    def _cookies(self):
        out = {}
        raw = self.headers.get('Cookie') or ''
        for part in raw.split(';'):
            if '=' in part:
                k, v = part.split('=', 1)
                out[k.strip()] = v.strip()
        return out

    def _session(self):
        return self._cookies().get('mbsid', '')

    def _is_admin(self):
        return session_ok(self._session())

    def _is_local(self):
        return self.client_address[0] in ('127.0.0.1', '::1')

    def _body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode('utf-8'))
        except Exception:
            return {}

    def _client_key(self):
        h = self.headers.get('Authorization') or ''
        if h.lower().startswith('bearer '):
            return h[7:].strip()
        return (self.headers.get('x-api-key') or '').strip()

    def serve_console(self):
        path = os.path.join(HERE, 'console.html')
        if not os.path.isfile(path):
            return self._err(404, 'console.html 缺失')
        raw = open(path, 'rb').read()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    # ---- GET

    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)

        if p in ('/', '/index.html'):
            return self.serve_console()

        if p == '/health':
            snap = self.pool.snapshot()
            return self._json(200, {'ok': True, 'accounts': len(snap),
                                    'usable': len([a for a in snap if a['state'] == 'ok'])})

        if p.startswith('/admin/'):
            if not self._is_local():
                return self._err(403, 'admin is local only')
            if p == '/admin/me':
                return self._json(200, {'logged_in': self._is_admin()})
            if not self._is_admin():
                return self._err(401, 'login required', 'authentication_error')

            if p == '/admin/pool':
                return self._json(200, {'accounts': self.pool.snapshot()})
            if p == '/admin/job':
                jid = (q.get('id') or [''])[0]
                with JOBS_LOCK:
                    job = JOBS.get(jid)
                if not job:
                    return self._json(404, {'error': 'no such job'})
                out = dict(job)
                out.pop('cancel', None)
                return self._json(200, out)
            if p == '/admin/keys':
                con = gwdb()
                rows = con.execute('SELECT id,key,note,models,enabled,created_at,last_used_at,'
                                   'total_calls FROM client_keys ORDER BY id DESC').fetchall()
                con.close()
                return self._json(200, {'keys': [dict(r) for r in rows]})
            if p == '/admin/models':
                con = gwdb()
                rows = con.execute('SELECT model,alias,enabled FROM models ORDER BY sort,model').fetchall()
                con.close()
                return self._json(200, {'models': [dict(r) for r in rows]})
            if p == '/admin/logs':
                limit = min(500, int((q.get('limit') or ['100'])[0]))
                con = gwdb()
                rows = con.execute('SELECT * FROM logs ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
                con.close()
                return self._json(200, {'logs': [dict(r) for r in rows]})
            if p == '/admin/export':
                con = gwdb()
                acc = con.execute("SELECT name,key,models FROM accounts WHERE status='ok'").fetchall()
                con.close()
                lines = ['# medbuddy pool export', 'model_list:']
                for name, key, models in acc:
                    for m in [x.strip() for x in (models or '').split(',') if x.strip()]:
                        lines += ['  - model_name: %s' % m, '    litellm_params:',
                                  '      model: anthropic/%s' % m,
                                  '      api_base: https://medbuddy.me', '      api_key: %s' % key]
                raw = ('\n'.join(lines) + '\n').encode()
                self.send_response(200)
                self.send_header('Content-Type', 'text/yaml; charset=utf-8')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            return self._err(404, 'not found')

        # ---- 推理面
        if p == '/v1/models':
            ck = find_client_key(self._client_key())
            if not ck:
                return self._err(401, 'invalid api key', 'authentication_error')
            allow = [x.strip() for x in (ck.get('models') or '').split(',') if x.strip()]
            data = [{'id': m['id'], 'object': 'model', 'owned_by': 'medbuddy-pool'}
                    for m in allowed_models() if not allow or m['id'] in allow]
            return self._json(200, {'object': 'list', 'data': data})

        return self._err(404, 'not found')

    # ---- POST

    def do_POST(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)

        if p.startswith('/admin/'):
            if not self._is_local():
                return self._err(403, 'admin is local only')
            body = self._body()

            if p == '/admin/login':
                con = gwdb()
                stored = get_setting(con, 'admin_password')
                con.close()
                if not verify_pw(body.get('password') or '', stored or ''):
                    time.sleep(0.4)
                    return self._json(401, {'error': '密码错误'})
                tok = session_new()
                self.send_response(200)
                raw = json.dumps({'ok': True}).encode()
                self.send_header('Content-Type', 'application/json')
                self.send_header('Set-Cookie', 'mbsid=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d'
                                % (tok, SESSION_TTL))
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if p == '/admin/logout':
                tok = self._session()
                SESSIONS.pop(tok, None)
                self.send_response(200)
                raw = b'{"ok":true}'
                self.send_header('Set-Cookie', 'mbsid=; Path=/; Max-Age=0')
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if not self._is_admin():
                return self._err(401, 'login required', 'authentication_error')

            if p == '/admin/password':
                con = gwdb()
                stored = get_setting(con, 'admin_password')
                if not verify_pw(body.get('old') or '', stored or ''):
                    con.close()
                    return self._json(400, {'error': '原密码错误'})
                new = (body.get('new') or '').strip()
                if not new:
                    con.close()
                    return self._json(400, {'error': '新密码不能为空'})
                set_setting(con, 'admin_password', hash_pw(new))
                con.close()
                SESSIONS.clear()
                return self._json(200, {'ok': True, 'relogin': True})

            if p == '/admin/keys/create':
                note = (body.get('note') or '').strip()
                models = (body.get('models') or '').strip()
                newkey = 'sk-mb-' + secrets.token_hex(20)
                con = gwdb()
                con.execute('INSERT INTO client_keys(key,note,models,enabled,created_at) VALUES(?,?,?,1,?)',
                            (newkey, note, models, int(time.time())))
                con.commit()
                con.close()
                return self._json(200, {'key': newkey})

            if p == '/admin/keys/delete':
                con = gwdb()
                n = con.execute('DELETE FROM client_keys WHERE id=?', (body.get('id'),)).rowcount
                con.commit()
                con.close()
                return self._json(200, {'deleted': n})

            if p == '/admin/keys/toggle':
                con = gwdb()
                con.execute('UPDATE client_keys SET enabled=1-enabled WHERE id=?', (body.get('id'),))
                con.commit()
                con.close()
                return self._json(200, {'ok': True})

            if p == '/admin/models/update':
                con = gwdb()
                con.execute('UPDATE models SET alias=?, enabled=? WHERE model=?',
                            ((body.get('alias') or '').strip(),
                             1 if body.get('enabled') else 0, body.get('model')))
                con.commit()
                con.close()
                return self._json(200, {'ok': True})

            if p == '/admin/add':
                name = (body.get('name') or '').strip()
                if not name:
                    return self._json(400, {'error': 'name 必填'})
                if POOLMOD is None:
                    return self._json(500, {'error': 'medbuddy-pool.py 未载入'})
                con = sqlite3.connect(DB_PATH, timeout=15)
                exists = con.execute('SELECT 1 FROM accounts WHERE name=?', (name,)).fetchone()
                con.close()
                if exists and not body.get('force'):
                    return self._json(409, {'error': '同名账号已在池中'})
                return self._json(200, {'job_id': _job_new(name)})

            if p == '/admin/cancel':
                jid = body.get('job_id') or (q.get('id') or [''])[0]
                with JOBS_LOCK:
                    if jid in JOBS:
                        JOBS[jid]['cancel'] = True
                return self._json(200, {'ok': True})

            if p == '/admin/remove':
                name = (body.get('name') or '').strip()
                con = sqlite3.connect(DB_PATH, timeout=15)
                n = con.execute('DELETE FROM accounts WHERE name=?', (name,)).rowcount
                con.commit()
                con.close()
                self.pool.reload(force=True)
                return self._json(200, {'removed': n})

            if p == '/admin/refresh':
                con = sqlite3.connect(DB_PATH, timeout=15)
                rows = con.execute('SELECT name,key FROM accounts').fetchall()
                out = []
                for name, key in rows:
                    models = probe_key(key)
                    if models:
                        con.execute('UPDATE accounts SET status=?,last_ok_at=?,models=? WHERE name=?',
                                    ('ok', int(time.time()), ','.join(models), name))
                        out.append({'name': name, 'ok': True, 'models': models})
                    else:
                        con.execute('UPDATE accounts SET status=? WHERE name=?', ('dead', name))
                        out.append({'name': name, 'ok': False})
                con.commit()
                con.close()
                self.pool.reload(force=True)
                sync_models_from_pool(self.pool)
                return self._json(200, {'results': out})

            return self._err(404, 'not found')

        # ---- 推理面
        ck = find_client_key(self._client_key())
        if not ck:
            return self._err(401, 'invalid api key', 'authentication_error')

        body = self._body()
        if p == '/v1/messages':
            return self.handle_messages(body, ck)
        if p == '/v1/chat/completions':
            return self.handle_chat(body, ck)
        return self._err(404, 'not found')

    # ---- 上游调用（含换号重试）

    def _call_upstream(self, path, payload):
        self.pool.reload()
        tried, last = 0, None
        while tried < 3:
            acct = self.pool.pick()
            if not acct:
                break
            tried += 1
            print('[route] %s -> %s' % (path, acct['name']), flush=True)
            try:
                return upstream_post(path, payload, acct['key']), acct
            except urllib.error.HTTPError as e:
                raw = e.read().decode('utf-8', 'replace')
                last = (e.code, raw)
                if 'api_key_invalid' in raw or e.code == 401:
                    self.pool.mark_dead(acct['name'])
                elif e.code == 429:
                    self.pool.mark_cooldown(acct['name'], 60)
                else:
                    raise RuntimeError(raw[:200])
        if last:
            raise RuntimeError('上游失败 %s' % (last,))
        raise RuntimeError('池子里没有可用账号')

    # ---- Anthropic 透传

    def handle_messages(self, body, ck):
        real = resolve_model(body.get('model') or '')
        if not real:
            add_log(key_prefix=ck['key'][:10], model=body.get('model'), path='/v1/messages',
                    status=404, err='model not allowed')
            return self._err(404, 'model not enabled: %s' % body.get('model'))
        body['model'] = real
        t0 = time.time()
        try:
            resp, acct = self._call_upstream('/v1/messages', body)
        except urllib.error.HTTPError as e:
            raw = e.read().decode('utf-8', 'replace')
            add_log(key_prefix=ck['key'][:10], model=real, path='/v1/messages',
                    status=e.code, ms=int((time.time() - t0) * 1000), err=raw)
            return self._json(e.code, json.loads(raw or '{}'))
        except Exception as e:
            add_log(key_prefix=ck['key'][:10], model=real, path='/v1/messages',
                    status=502, ms=int((time.time() - t0) * 1000), err=str(e))
            return self._err(502, str(e))

        touch_client_key(ck['id'])

        if body.get('stream'):
            self._start_sse()
            tail, usage = b'', {}
            try:
                while True:
                    chunk = resp.read(2048)
                    if not chunk:
                        break
                    self._chunk_write(chunk)
                    tail += chunk
                    if len(tail) > 4096:
                        tail = tail[-2048:]
            except Exception as e:
                print('[sse] 中断: %s' % e, flush=True)
            finally:
                self._end_sse()
                txt = tail.decode('utf-8', 'replace')
                for f in ('input_tokens', 'output_tokens'):
                    m = re.findall(r'"%s":\s*(\d+)' % f, txt)
                    if m:
                        usage[f] = int(m[-1])
                add_log(key_prefix=ck['key'][:10], account=acct['name'], model=real,
                        path='/v1/messages', status=200,
                        in_tokens=usage.get('input_tokens'), out_tokens=usage.get('output_tokens'),
                        ms=int((time.time() - t0) * 1000))
            return

        raw = resp.read()
        try:
            u = json.loads(raw.decode('utf-8', 'replace')).get('usage') or {}
        except Exception:
            u = {}
        add_log(key_prefix=ck['key'][:10], account=acct['name'], model=real,
                path='/v1/messages', status=200, in_tokens=u.get('input_tokens'),
                out_tokens=u.get('output_tokens'), ms=int((time.time() - t0) * 1000))
        self.send_response(200)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    # ---- OpenAI 转换

    def handle_chat(self, body, ck):
        want = body.get('model') or ''
        real = resolve_model(want)
        if not real:
            add_log(key_prefix=ck['key'][:10], model=want, path='/v1/chat/completions',
                    status=404, err='model not allowed')
            return self._err(404, 'model not enabled: %s' % want)
        anth = oai_to_anthropic(body)
        anth['model'] = real
        t0 = time.time()
        try:
            resp, acct = self._call_upstream('/v1/messages', anth)
        except urllib.error.HTTPError as e:
            raw = e.read().decode('utf-8', 'replace')
            add_log(key_prefix=ck['key'][:10], model=real, path='/v1/chat/completions',
                    status=e.code, ms=int((time.time() - t0) * 1000), err=raw)
            try:
                j = json.loads(raw)
            except Exception:
                j = {'error': {'message': raw}}
            return self._json(e.code, j)
        except Exception as e:
            add_log(key_prefix=ck['key'][:10], model=real, path='/v1/chat/completions',
                    status=502, ms=int((time.time() - t0) * 1000), err=str(e))
            return self._err(502, str(e))

        touch_client_key(ck['id'])

        if not body.get('stream'):
            data = json.loads(resp.read().decode('utf-8', 'replace'))
            u = data.get('usage') or {}
            add_log(key_prefix=ck['key'][:10], account=acct['name'], model=real,
                    path='/v1/chat/completions', status=200,
                    in_tokens=u.get('input_tokens'), out_tokens=u.get('output_tokens'),
                    ms=int((time.time() - t0) * 1000))
            return self._json(200, anthropic_to_oai(data, want))

        self._start_sse()
        tr = SseTranslator(want, 'chatcmpl-' + str(int(time.time())))
        buf, event = b'', None
        try:
            while True:
                chunk = resp.read(1024)
                if not chunk:
                    break
                buf += chunk
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    line = line.strip()
                    if not line:
                        continue
                    if line.startswith(b'event:'):
                        event = line[6:].decode().strip()
                    elif line.startswith(b'data:'):
                        payload = line[5:].strip()
                        if payload in (b'[DONE]', b''):
                            continue
                        try:
                            data = json.loads(payload.decode('utf-8', 'replace'))
                        except Exception:
                            continue
                        for c in tr.feed(event, data):
                            self._chunk_write(('data: ' + json.dumps(c, ensure_ascii=False) + '\n\n').encode())
            self._chunk_write(b'data: [DONE]\n\n')
        except Exception as e:
            print('[convert-sse] 中断: %s' % e, flush=True)
        finally:
            self._end_sse()
            add_log(key_prefix=ck['key'][:10], account=acct['name'], model=real,
                    path='/v1/chat/completions', status=200,
                    in_tokens=tr.usage.get('input_tokens'),
                    out_tokens=tr.usage.get('output_tokens'),
                    ms=int((time.time() - t0) * 1000))


# ================================================================ 入口

def main():
    ap = argparse.ArgumentParser(description='MedBuddy 平台网关 v2')
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=8787)
    ap.add_argument('--admin-password', default=None, help='设定/重置管理密码')
    args = ap.parse_args()

    if not os.path.isfile(DB_PATH):
        raise SystemExit('找不到 %s，先用 medbuddy-pool.py add 加账号' % DB_PATH)

    gwdb()  # 建表

    pw, is_new = ensure_admin_password(args.admin_password)

    Handler.pool = Pool(DB_PATH)
    n = sync_models_from_pool(Handler.pool)

    con = gwdb()
    keycount = con.execute('SELECT COUNT(*) FROM client_keys').fetchone()[0]
    if not keycount:
        newkey = 'sk-mb-' + secrets.token_hex(20)
        con.execute('INSERT INTO client_keys(key,note,models,enabled,created_at) VALUES(?,?,?,1,?)',
                    (newkey, '默认密钥', '', int(time.time())))
        con.commit()
        print('已生成默认客户端密钥 %s' % newkey, flush=True)
    con.close()

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.daemon_threads = True

    print('=' * 56, flush=True)
    print('网关已启动  http://%s:%d' % (args.host, args.port), flush=True)
    print('控制台      同地址 /（需密码）', flush=True)
    if pw:
        print('管理密码    %s   <-- 请记下，登录控制台用' % pw, flush=True)
    else:
        print('管理密码    已从库中载入（--admin-password 可重置）', flush=True)
    print('新增模型    %d 个' % n, flush=True)
    print('=' * 56, flush=True)

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print('\n停止', flush=True)


if __name__ == '__main__':
    main()
