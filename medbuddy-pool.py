#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MedBuddy 账号池 / 取号器

用法:
    python medbuddy-pool.py add --name "账号A"        # 加账号（含登录 + 取 key）
    python medbuddy-pool.py add --name "账号A" --dry-run   # 只跑到登录链接，不提取
    python medbuddy-pool.py list                      # 看池子
    python medbuddy-pool.py refresh                   # 全部重新验活
    python medbuddy-pool.py remove --name "账号A"     # 出池（不动磁盘状态）
    python medbuddy-pool.py export                    # 导出为 litellm yaml 片段

流程（add）:
    建独立 state_dir -> 起 portable tuttid -> login/start 拿 URL
    -> 等你浏览器登录完 -> 轮询 user_info -> 等 bestapi connected
    -> 扫 daemon 内存取 key -> 用 /v1/models 验真 -> 入库 -> 杀 daemon

依赖: 只用了标准库 + Windows API（ctypes）。
"""

import argparse
import ctypes
import ctypes.wintypes as w
import json
import os
import re
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
# daemon 路径优先级：环境变量 > 仓库内 runtime/ > 旧布局
DAEMON = (os.environ.get('MEDBUDDY_DAEMON')
          or os.path.join(HERE, 'runtime', 'tuttid.exe'))
STATE_ROOT = os.path.join(HERE, 'states')
DB_PATH = os.path.join(HERE, 'pool.db')

UPSTREAM = 'https://medbuddy.me'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0 Safari/537.36'
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


# ---------------------------------------------------------------- 基础工具

def say(msg=''):
    print(msg, flush=True)


def http(method, url, body=None, headers=None, timeout=25):
    h = {'User-Agent': UA}
    if headers:
        h.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        r = urllib.request.urlopen(req, timeout=timeout, context=CTX)
        raw = r.read().decode('utf-8', 'replace')
        return r.status, (json.loads(raw) if raw.strip().startswith(('{', '[')) else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode('utf-8', 'replace')
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw
    except Exception as e:
        return 0, str(e)[:120]


def mask(k):
    return k[:12] + '*' * max(0, len(k) - 16) + k[-4:] if len(k) > 16 else k


# ---------------------------------------------------------------- 数据库

def db():
    con = sqlite3.connect(DB_PATH)
    con.execute("""CREATE TABLE IF NOT EXISTS accounts(
        name TEXT PRIMARY KEY,
        key TEXT NOT NULL,
        prefix TEXT,
        user_name TEXT,
        user_id TEXT,
        state_dir TEXT,
        models TEXT,
        quota_pct REAL,
        resets_at INTEGER,
        created_at INTEGER,
        last_ok_at INTEGER,
        status TEXT DEFAULT 'ok'
    )""")
    con.commit()
    return con


# ---------------------------------------------------------------- daemon 控制

def state_dir_for(name):
    safe = re.sub(r'[^A-Za-z0-9_.-]', '_', name)
    return os.path.join(STATE_ROOT, safe)


def start_daemon(sdir):
    os.makedirs(sdir, exist_ok=True)
    # 清掉上一次运行留下的运行时产物，否则会读到过期的 listener（token 已失效）
    for stale in ('tuttid.listener.json', 'tuttid.pid', 'tuttid.pid.lock'):
        p = os.path.join(sdir, 'run', stale)
        if os.path.isfile(p):
            try:
                os.remove(p)
            except Exception:
                pass
    exe = os.path.abspath(DAEMON)
    if not os.path.isfile(exe):
        raise SystemExit(
            '找不到 daemon: %s\n'
            '请从官方安装包的 resources/bin/ 取出 tuttid.exe，放到 %s，\n'
            '或设置环境变量 MEDBUDDY_DAEMON 指向它。详见 README。'
            % (exe, os.path.join(HERE, 'runtime', 'tuttid.exe')))
    env = os.environ.copy()
    env['TUTTI_STATE_DIR'] = sdir
    env['TUTTID_ACCESS_TOKEN'] = 'pool-%d-%d' % (os.getpid(), int(time.time()))
    logp = os.path.join(sdir, 'daemon.out.log')
    log = open(logp, 'ab')
    p = subprocess.Popen([exe], env=env, cwd=os.path.dirname(exe),
                         stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    say('  daemon 启动 pid=%d' % p.pid)
    return p


def wait_listener(sdir, timeout=40):
    path = os.path.join(sdir, 'run', 'tuttid.listener.json')
    t0 = time.time()
    while time.time() - t0 < timeout:
        if os.path.isfile(path):
            try:
                cfg = json.load(open(path, encoding='utf-8'))
                if cfg.get('addr') and cfg.get('auth', {}).get('token'):
                    return cfg
            except Exception:
                pass
        time.sleep(0.5)
    raise SystemExit('daemon 未在 %ds 内写出 listener.json，看 %s' % (timeout, sdir))


def stop_daemon(p):
    if p is None or p.poll() is not None:
        return
    try:
        subprocess.run(['taskkill', '/PID', str(p.pid), '/F'],
                       capture_output=True, timeout=15)
        say('  daemon 已停止 pid=%d' % p.pid)
    except Exception:
        pass


# ---------------------------------------------------------------- 内存取 key

def scan_memory(pid, needles):
    """在指定进程里找 sk- 开头的串，返回候选集合（含长度变体）。"""
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    QUERY, READ = 0x0400, 0x0010
    MEM_COMMIT, GUARD, NOACCESS = 0x1000, 0x100, 0x01

    class MBI(ctypes.Structure):
        _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                    ('AllocationProtect', w.DWORD), ('RegionSize', ctypes.c_size_t),
                    ('State', w.DWORD), ('Protect', w.DWORD), ('Type', w.DWORD)]

    class SI(ctypes.Structure):
        _fields_ = [('wProcessorArchitecture', w.WORD), ('wReserved', w.WORD),
                    ('dwPageSize', w.DWORD), ('lpMinimumApplicationAddress', ctypes.c_void_p),
                    ('lpMaximumApplicationAddress', ctypes.c_void_p), ('dwActiveProcessorMask', ctypes.c_size_t),
                    ('dwNumberOfProcessors', w.DWORD), ('dwProcessorType', w.DWORD),
                    ('dwAllocationGranularity', w.DWORD), ('wProcessorLevel', w.WORD),
                    ('wProcessorRevision', w.WORD)]

    si = SI()
    k32.GetSystemInfo(ctypes.byref(si))
    lo, hi = int(si.lpMinimumApplicationAddress), int(si.lpMaximumApplicationAddress)

    h = k32.OpenProcess(QUERY | READ, False, pid)
    if not h:
        raise SystemExit('OpenProcess 失败 err=%d（可能权限不足）' % ctypes.get_last_error())

    runs = {}
    addr, mbi = lo, MBI()
    try:
        while addr < hi:
            if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                break
            size = int(mbi.RegionSize)
            if size <= 0:
                break
            if (mbi.State == MEM_COMMIT and not (mbi.Protect & GUARD)
                    and not (mbi.Protect & NOACCESS) and size < 64 * 1024 * 1024):
                buf = ctypes.create_string_buffer(size)
                got = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)) and got.value:
                    data = buf.raw[:got.value]
                    for nd in needles:
                        i = data.find(nd)
                        while i >= 0:
                            raw = data[i:i + 96].split(b'\x00')[0].decode('ascii', 'ignore')
                            m = re.match(r'(sk-[A-Za-z0-9_-]{20,})', raw)
                            if m:
                                runs[m.group(1)] = runs.get(m.group(1), 0) + 1
                            i = data.find(nd, i + 1)
            addr += size
    finally:
        k32.CloseHandle(h)

    cands = {}
    for s, n in runs.items():
        for L in (67, 68, 69, 70):
            if len(s) >= L:
                cands[s[:L]] = cands.get(s[:L], 0) + n
        if len(s) <= 72:
            cands[s] = cands.get(s, 0) + n
    return cands


def probe_key(key):
    st, body = http('GET', UPSTREAM + '/v1/models',
                    headers={'Authorization': 'Bearer ' + key}, timeout=20)
    if st == 200 and isinstance(body, dict):
        return [m.get('id') for m in body.get('data', [])]
    return None


def extract_key(pid, expect_prefix=None, rounds=3):
    for r in range(rounds):
        say('  扫描第 %d 轮...' % (r + 1))
        needles = [b'sk-' + expect_prefix.encode()] if expect_prefix else [b'sk-']
        cands = scan_memory(pid, needles)
        for k, n in sorted(cands.items(), key=lambda x: -x[1])[:12]:
            models = probe_key(k)
            if models:
                return k, models
        if r + 1 < rounds:
            say('  未命中，等 20s 再试（key 可能还没解密进堆）')
            time.sleep(20)
    return None, None


# ---------------------------------------------------------------- 命令

def cmd_add(args):
    con = db()
    row = con.execute('SELECT name FROM accounts WHERE name=?', (args.name,)).fetchone()
    if row and not args.force:
        raise SystemExit('池里已有「%s」，加 --force 覆盖' % args.name)

    sdir = args.state_dir or state_dir_for(args.name)
    say('账号    : %s' % args.name)
    say('状态目录: %s' % sdir)
    say('')

    p = start_daemon(sdir)
    try:
        cfg = wait_listener(sdir)
        base = 'http://' + cfg['addr']
        hdr = {'Authorization': 'Bearer ' + cfg['auth']['token']}

        # 已经登录过就不用再登
        st, info = http('GET', base + '/v1/account/user_info', headers=hdr, timeout=10)
        if st == 200 and isinstance(info, dict) and (info.get('user') or {}).get('name'):
            say('  该状态目录已登录: %s' % info['user']['name'])
        else:
            st, out = http('POST', base + '/v1/account/login/start', body={'method': 'browser'},
                           headers=hdr, timeout=25)
            if st != 200 or not isinstance(out, dict) or not out.get('login_url'):
                raise SystemExit('登录接口失败: %s %s' % (st, out))
            url = out['login_url']
            attempt = out.get('attempt_id', '')
            say('')
            say('  请在浏览器打开并登录：')
            say('    ' + url)
            say('')
            try:
                import webbrowser
                webbrowser.open(url)
            except Exception:
                pass
            if args.dry_run:
                say('')
                say('--dry-run：链接已给出，不做登录等待与提取。')
                return
            say('  等你登录完（每 3s 检测一次，最多 10 分钟）...')
            t0 = time.time()
            ok = False
            while time.time() - t0 < 600:
                st, info = http('GET', base + '/v1/account/user_info', headers=hdr, timeout=10)
                if st == 200 and isinstance(info, dict) and (info.get('user') or {}).get('name'):
                    ok = True
                    break
                time.sleep(3)
            if not ok:
                raise SystemExit('登录超时。attempt_id=%s' % attempt)

        user = info.get('user') or {}
        say('  已登录: %s (%s)' % (user.get('name'), user.get('user_id')))

        if args.dry_run:
            say('')
            say('--dry-run 到此为止，不做提取。')
            return

        # 等 bestapi 连接建立
        say('  等待平台连接建立...')
        wid, conn = None, False
        t0 = time.time()
        while time.time() - t0 < 180:
            st, ws = http('GET', base + '/v1/workspaces', headers=hdr, timeout=10)
            if st == 200 and isinstance(ws, dict) and ws.get('workspaces'):
                wid = ws['workspaces'][0]['id']
                st2, bs = http('GET', base + '/v1/workspaces/%s/bestapi' % wid, headers=hdr, timeout=10)
                if st2 == 200 and isinstance(bs, dict) and bs.get('connected'):
                    conn = True
                    expect = (bs.get('keyPrefix') or '').strip()
                    say('  已连接，keyPrefix=%s' % expect)
                    break
            time.sleep(4)
        if not conn:
            raise SystemExit('平台连接未建立，无法提取')

        # 等 key 解密进堆，然后扫
        say('  等 45s 让 autoSync 把 key 解密（首次连接需要一次推理或同步）')
        time.sleep(45)
        try:
            pid = int(open(os.path.join(sdir, 'run', 'tuttid.pid')).read().strip())
        except Exception:
            pid = p.pid
        key, models = extract_key(pid, expect_prefix=expect[3:] if expect.startswith('sk-') else None)
        if not key:
            raise SystemExit('没扫到有效 key。可增大等待时间重试: --wait 120')

        # 额度
        st, usage = http('GET', base + '/v1/account/coding_plan_usage', headers=hdr, timeout=10)
        pct, reset = None, None
        if st == 200 and isinstance(usage, dict) and usage.get('windows'):
            win = usage['windows'][0]
            pct = win.get('percent_remaining')
            reset = win.get('resets_at_unix_ms')

        con.execute("""INSERT OR REPLACE INTO accounts
            (name,key,prefix,user_name,user_id,state_dir,models,quota_pct,resets_at,created_at,last_ok_at,status)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,'ok')""",
                    (args.name, key, key[:10], user.get('name'), user.get('user_id'), sdir,
                     ','.join(models or []), pct, reset, int(time.time()), int(time.time())))
        con.commit()

        say('')
        say('  ============================================')
        say('  已入池')
        say('  账号  : %s' % args.name)
        say('  key   : %s' % mask(key))
        say('  模型  : %s' % ', '.join(models or []))
        say('  周额度: %s%%' % pct)
        say('  ============================================')
    finally:
        stop_daemon(p)


def cmd_list(args):
    con = db()
    rows = con.execute('SELECT name,user_name,prefix,models,quota_pct,status,last_ok_at '
                       'FROM accounts ORDER BY created_at').fetchall()
    if not rows:
        say('池子为空。用 add 加一个。')
        return
    say('%-14s %-12s %-12s %-6s %-6s %s' % ('备注', '账号', 'key前缀', '额度', '状态', '模型'))
    say('-' * 96)
    for name, un, pre, models, pct, status, last in rows:
        say('%-14s %-12s %-12s %-6s %-6s %s' % (
            name, un or '-', pre or '-',
            ('%.1f%%' % pct) if pct is not None else '-',
            status, (models or '')[:40]))


def cmd_refresh(args):
    con = db()
    rows = con.execute('SELECT name,key FROM accounts').fetchall()
    if not rows:
        say('池子为空。')
        return
    for name, key in rows:
        models = probe_key(key)
        if models:
            con.execute('UPDATE accounts SET status=?, last_ok_at=?, models=? WHERE name=?',
                        ('ok', int(time.time()), ','.join(models), name))
            say('  %-14s OK   %s' % (name, ','.join(models)))
        else:
            con.execute('UPDATE accounts SET status=? WHERE name=?', ('dead', name))
            say('  %-14s 失效（422/401），需要重新 add' % name)
    con.commit()


def cmd_remove(args):
    con = db()
    n = con.execute('DELETE FROM accounts WHERE name=?', (args.name,)).rowcount
    con.commit()
    say('已移出池子: %s（磁盘状态目录未删）' % args.name if n else '池里没有「%s」' % args.name)


def cmd_export(args):
    con = db()
    rows = con.execute("SELECT name,key,models FROM accounts WHERE status='ok'").fetchall()
    if not rows:
        say('# 池子里没有可用账号')
        return
    say('model_list:')
    for name, key, models in rows:
        for m in (models or 'medbuddy-mini').split(','):
            m = m.strip()
            if not m:
                continue
            say('  - model_name: %s' % m)
            say('    litellm_params:')
            say('      model: anthropic/%s' % m)
            say('      api_base: https://medbuddy.me')
            say('      api_key: %s' % key)


def main():
    ap = argparse.ArgumentParser(description='MedBuddy 账号池 / 取号器')
    sub = ap.add_subparsers(dest='cmd')

    a = sub.add_parser('add', help='加账号（登录 + 取 key）')
    a.add_argument('--name', required=True, help='备注名，同时作为状态目录名')
    a.add_argument('--dry-run', action='store_true', help='只跑到登录，不提取')
    a.add_argument('--force', action='store_true', help='覆盖同名')
    a.add_argument('--state-dir', help='直接用已有状态目录（已登录过时跳过登录）')
    a.add_argument('--wait', type=int, default=45, help='登录后等多少秒再扫内存（默认 45）')
    a.set_defaults(func=cmd_add)

    l = sub.add_parser('list', help='看池子')
    l.set_defaults(func=cmd_list)

    r = sub.add_parser('refresh', help='重新验活')
    r.set_defaults(func=cmd_refresh)

    m = sub.add_parser('remove', help='出池')
    m.add_argument('--name', required=True)
    m.set_defaults(func=cmd_remove)

    e = sub.add_parser('export', help='导出 litellm 配置')
    e.set_defaults(func=cmd_export)

    args = ap.parse_args()
    if not getattr(args, 'func', None):
        ap.print_help()
        return

    if args.cmd == 'add':
        args.wait = args.wait
    args.func(args)


if __name__ == '__main__':
    main()
