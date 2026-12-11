#!/usr/bin/env python3
"""CipherVault - local code/file/project encryption in ONE file.

  python ciphervault.py              start the local web app (opens your browser)
  python ciphervault.py enc PATH...  encrypt files/folders      [-o out.cvault] [--profile standard]
  python ciphervault.py dec FILE     decrypt a package          [-d DEST_DIR]
  python ciphervault.py info FILE    show the public header (no password needed)
  python ciphervault.py selftest     run the built-in security/round-trip tests

Crypto: libsodium only (Argon2id + XChaCha20-Poly1305 secretstream). Needs `pip install pynacl`
(or a system libsodium). Nothing here talks to the internet; the server binds to 127.0.0.1 only.
Format: .cvault v1 (57-byte header, authenticated records, CVAR project archive inside).
NOT independently audited. Python cannot reliably erase secrets from memory (best effort only).
"""
from __future__ import annotations
import argparse, base64, ctypes, ctypes.util, getpass, hmac, http.client, json, os, re, secrets, shutil
import struct, sys, tempfile, threading, unicodedata, webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# ----------------------------------------------------------------------------- errors
_MSG = {
    'UNSUPPORTED': 'Unsupported or unrecognised package format.',
    'BAD_PARAMS': 'The package contains invalid parameters.',
    'TRUNCATED': 'The package is incomplete or truncated.',
    'AUTH_FAILED': 'Decryption failed: wrong password, or the package was modified or corrupted.',
    'TRAILING_DATA': 'The package contains unexpected extra data.',
    'BAD_INPUT': 'Invalid input (is the password empty?).',
    'BAD_PATH': 'The archive contains an unsafe or invalid file path.',
    'DUPLICATE': 'Two files have the same (or a colliding) path.',
    'LIMIT': 'A size or count limit was exceeded.',
    'MALFORMED': 'The project archive is malformed.',
    'SIZE_MISMATCH': 'A file changed size while it was being read.',
    'IO': 'Could not read or write files (disk full, permissions, or a path conflict).',
    'BAD_DIR': 'The chosen folder does not exist.',
    'SYMLINK': 'Symbolic links are not followed or stored; remove them from the selection.',
    'SPECIAL': 'Special files (sockets, devices, ...) cannot be encrypted.',
    'NO_BACKEND': 'libsodium was not found. Run:  pip install pynacl',
}
class VaultError(Exception):
    def __init__(self, code: str): self.code = code; super().__init__(_MSG[code])
class Cancelled(Exception): pass

# ----------------------------------------------------------------------------- libsodium backend
TAG_MESSAGE, TAG_FINAL, ABYTES, KEYLEN, SALTLEN, SSHDR, ALG_ARGON2ID13 = 0, 3, 17, 32, 16, 24, 2

class _Nacl:  # PyNaCl exposes the libsodium C functions 1:1
    name = 'PyNaCl'
    def __init__(self):
        import nacl.bindings as b; self.b = b
    def kdf(self, pw, salt, ops, mem):
        return self.b.crypto_pwhash_alg(KEYLEN, pw, salt, ops, mem, ALG_ARGON2ID13)
    def push_init(self, key):
        st = self.b.crypto_secretstream_xchacha20poly1305_state()
        return st, self.b.crypto_secretstream_xchacha20poly1305_init_push(st, key)
    def push(self, st, m, ad, tag): return self.b.crypto_secretstream_xchacha20poly1305_push(st, m, ad, tag)
    def pull_init(self, hdr, key):
        st = self.b.crypto_secretstream_xchacha20poly1305_state()
        self.b.crypto_secretstream_xchacha20poly1305_init_pull(st, hdr, key); return st
    def pull(self, st, c, ad):
        try: return self.b.crypto_secretstream_xchacha20poly1305_pull(st, c, ad)
        except Exception: raise VaultError('AUTH_FAILED') from None

class _Ctypes:  # direct libsodium via ctypes (used when PyNaCl is not installed)
    name = 'libsodium (ctypes)'
    def __init__(self):
        names = [ctypes.util.find_library('sodium'), 'libsodium.so.23', 'libsodium.dylib', 'libsodium.dll', 'sodium']
        for n in filter(None, names):
            try: self.l = ctypes.CDLL(n); break
            except OSError: continue
        else: raise VaultError('NO_BACKEND')
        if self.l.sodium_init() < 0: raise VaultError('NO_BACKEND')
        self.l.crypto_secretstream_xchacha20poly1305_statebytes.restype = ctypes.c_size_t
        self.sz = self.l.crypto_secretstream_xchacha20poly1305_statebytes()
    def kdf(self, pw, salt, ops, mem):
        out = ctypes.create_string_buffer(KEYLEN)
        rc = self.l.crypto_pwhash(out, ctypes.c_ulonglong(KEYLEN), pw, ctypes.c_ulonglong(len(pw)), salt,
                                  ctypes.c_ulonglong(ops), ctypes.c_size_t(mem), ctypes.c_int(ALG_ARGON2ID13))
        if rc != 0: raise MemoryError('Argon2id failed (not enough memory for the chosen profile?)')
        k = out.raw; self.l.sodium_memzero(out, ctypes.c_size_t(KEYLEN)); return k
    def push_init(self, key):
        st, hdr = ctypes.create_string_buffer(self.sz), ctypes.create_string_buffer(SSHDR)
        if self.l.crypto_secretstream_xchacha20poly1305_init_push(st, hdr, key) != 0: raise VaultError('BAD_INPUT')
        return st, hdr.raw
    def push(self, st, m, ad, tag):
        c, n = ctypes.create_string_buffer(len(m) + ABYTES), ctypes.c_ulonglong()
        rc = self.l.crypto_secretstream_xchacha20poly1305_push(st, c, ctypes.byref(n), bytes(m), ctypes.c_ulonglong(len(m)),
                                                               ad, ctypes.c_ulonglong(len(ad)), ctypes.c_ubyte(tag))
        if rc != 0: raise VaultError('BAD_INPUT')
        return c.raw[:n.value]
    def pull_init(self, hdr, key):
        st = ctypes.create_string_buffer(self.sz)
        if self.l.crypto_secretstream_xchacha20poly1305_init_pull(st, hdr, key) != 0: raise VaultError('AUTH_FAILED')
        return st
    def pull(self, st, c, ad):
        m, n, tag = ctypes.create_string_buffer(max(len(c) - ABYTES, 1)), ctypes.c_ulonglong(), ctypes.c_ubyte()
        rc = self.l.crypto_secretstream_xchacha20poly1305_pull(st, m, ctypes.byref(n), ctypes.byref(tag), c,
                                                               ctypes.c_ulonglong(len(c)), ad, ctypes.c_ulonglong(len(ad)))
        if rc != 0: raise VaultError('AUTH_FAILED')
        return m.raw[:n.value], tag.value

_SOD = None
def sodium():
    global _SOD
    if _SOD is None:
        try: _SOD = _Nacl()
        except ImportError: _SOD = _Ctypes()
    return _SOD

# ----------------------------------------------------------------------------- .cvault format
MAGIC, VERSION, KDF_ID, HEADER_LEN = b'CVAULT', 1, 1, 57
PROFILES = {'constrained': (3, 65536), 'standard': (3, 262144), 'maximum': (4, 1048576)}  # (passes, KiB)
CHUNK_LOG2 = 20
@dataclass(frozen=True)
class Header: ops: int; mem: int; salt: bytes; ss: bytes; chunk_log2: int

def _bounds(ops, mem, cl):
    if not (1 <= ops <= 10 and 8192 <= mem <= 1048576 and 12 <= cl <= 24): raise VaultError('BAD_PARAMS')
def encode_header(h: Header) -> bytes:
    return struct.pack('<6sBBII16s24sB', MAGIC, VERSION, KDF_ID, h.ops, h.mem, h.salt, h.ss, h.chunk_log2)
def parse_header(b: bytes) -> Header:
    if len(b) != HEADER_LEN: raise VaultError('UNSUPPORTED')
    magic, ver, kdf, ops, mem, salt, ss, cl = struct.unpack('<6sBBII16s24sB', b)
    if magic != MAGIC or ver != VERSION or kdf != KDF_ID: raise VaultError('UNSUPPORTED')
    _bounds(ops, mem, cl)  # validated BEFORE any key derivation / allocation
    return Header(ops, mem, salt, ss, cl)
def wipe(b: bytearray): b[:] = bytes(len(b))
def derive_key(password: str, salt: bytes, ops: int, mem_kib: int) -> bytearray:
    if not password: raise VaultError('BAD_INPUT')
    pw = unicodedata.normalize('NFKC', password).encode('utf-8')  # no trimming, ever
    return bytearray(sodium().kdf(pw, salt, ops, mem_kib * 1024))
def read_exact(f, n: int) -> bytes:
    b = f.read(n)
    if len(b) != n: raise VaultError('TRUNCATED')
    return b

def encrypt_stream(plain, password: str, out, kdf=PROFILES['standard'], chunk_log2=CHUNK_LOG2):
    ops, mem = kdf; _bounds(ops, mem, chunk_log2)
    sod, salt = sodium(), secrets.token_bytes(SALTLEN)
    key = derive_key(password, salt, ops, mem)
    try:
        st, ss = sod.push_init(bytes(key))
        hdr = encode_header(Header(ops, mem, salt, ss, chunk_log2)); out.write(hdr)
        def push(m, tag):
            c = sod.push(st, m, hdr, tag); out.write(struct.pack('<I', len(c))); out.write(c)
        chunk, buf = 1 << chunk_log2, bytearray()
        for part in plain:
            buf += part
            while len(buf) > chunk:               # strictly greater: last chunk is held back for TAG_FINAL
                push(bytes(buf[:chunk]), TAG_MESSAGE); del buf[:chunk]
        push(bytes(buf), TAG_FINAL)
    finally: wipe(key)

def iter_plain(f, hdr: bytes, h: Header, key: bytearray):
    """Yields authenticated plaintext chunks; raises unless the FINAL tag is verified and nothing follows it."""
    sod = sodium(); st = sod.pull_init(h.ss, bytes(key)); max_ct = (1 << h.chunk_log2) + ABYTES
    while True:
        (n,) = struct.unpack('<I', read_exact(f, 4))
        if n < ABYTES or n > max_ct: raise VaultError('BAD_PARAMS')
        m, tag = sod.pull(st, read_exact(f, n), hdr)
        yield m
        if tag == TAG_FINAL:
            if f.read(1): raise VaultError('TRAILING_DATA')
            return
        if tag != TAG_MESSAGE: raise VaultError('BAD_PARAMS')

# ----------------------------------------------------------------------------- CVAR project archive
@dataclass(frozen=True)
class Limits: max_files: int = 100_000; max_file: int = 2**35; max_total: int = 2**36; max_path: int = 1024
LIM = Limits()
_BADCH, _RESERVED = re.compile(r'[\x00-\x1f\x7f\\:*?"<>|]'), re.compile(r'(con|prn|aux|nul|com[0-9]|lpt[0-9])', re.I)
def validate_path(p: str, max_path=1024):
    """Strict relative-path check; rejects instead of 'fixing'."""
    try: b = p.encode('utf-8')
    except UnicodeEncodeError: raise VaultError('BAD_PATH') from None
    if not b or len(b) > max_path or _BADCH.search(p): raise VaultError('BAD_PATH')
    for s in p.split('/'):
        if s in ('', '.', '..') or s[-1] in '. ' or len(s.encode()) > 255 or _RESERVED.fullmatch(s.split('.')[0]):
            raise VaultError('BAD_PATH')
fold = lambda p: unicodedata.normalize('NFC', p).lower()

class _Names:
    """Duplicate / file-vs-folder conflict tracking (case- and Unicode-folded)."""
    def __init__(self): self.files, self.dirs = set(), set()
    def add(self, path: str):
        k = fold(path)
        if k in self.files or k in self.dirs: raise VaultError('DUPLICATE')
        parts = k.split('/')
        for i in range(1, len(parts)):
            if '/'.join(parts[:i]) in self.files: raise VaultError('MALFORMED')
            self.dirs.add('/'.join(parts[:i]))
        self.files.add(k)

@dataclass
class Item: path: str; abs: str; size: int; problem: str | None = None

def scan(paths) -> list[Item]:
    """Collect files; symlinks/special files are reported as problems, never silently skipped."""
    items = []
    def add(full, rel):
        if os.path.islink(full): items.append(Item(rel, full, 0, 'SYMLINK'))
        elif not os.path.isfile(full): items.append(Item(rel, full, 0, 'SPECIAL'))
        else: items.append(Item(rel, full, os.path.getsize(full)))
    for p in paths:
        p = os.path.abspath(p); base = os.path.basename(p)
        if os.path.isdir(p) and not os.path.islink(p):
            for root, dirs, files in os.walk(p):
                dirs.sort()
                for d in list(dirs):
                    if os.path.islink(os.path.join(root, d)):
                        add(os.path.join(root, d), base + '/' + os.path.relpath(os.path.join(root, d), p).replace(os.sep, '/')); dirs.remove(d)
                for fn in sorted(files):
                    full = os.path.join(root, fn); add(full, base + '/' + os.path.relpath(full, p).replace(os.sep, '/'))
        else: add(p, base)
    return flag(items)

def flag(items: list[Item], lim=LIM) -> list[Item]:
    names, total = _Names(), 0
    for it in items:
        if it.problem in ('SYMLINK', 'SPECIAL'): continue
        it.problem = None
        try: validate_path(it.path, lim.max_path); names.add(it.path)
        except VaultError as e: it.problem = e.code
        total += it.size
        if it.size > lim.max_file or total > lim.max_total or len(items) > lim.max_files: it.problem = it.problem or 'LIMIT'
    return items

def pack_iter(items: list[Item], cancel=None, lim=LIM):
    bad = next((i for i in flag(items, lim) if i.problem), None)
    if bad: raise VaultError(bad.problem if bad.problem in _MSG else 'BAD_PATH')
    yield b'CVAR' + bytes([1]) + struct.pack('<I', len(items))
    for it in items:
        p = it.path.encode(); yield struct.pack('<H', len(p)) + p + struct.pack('<Q', it.size)
        n = 0
        with open(it.abs, 'rb') as f:
            while c := f.read(1 << 20):
                n += len(c)
                if n > it.size: raise VaultError('SIZE_MISMATCH')
                if cancel: cancel()
                yield c
        if n != it.size: raise VaultError('SIZE_MISMATCH')

class _Reader:
    def __init__(self, it): self.it, self.buf = iter(it), bytearray()
    def _more(self):
        try: self.buf += next(self.it)
        except StopIteration: raise VaultError('TRUNCATED') from None
    def exact(self, n):
        while len(self.buf) < n: self._more()
        out = bytes(self.buf[:n]); del self.buf[:n]; return out
    def take(self, n):
        while not self.buf: self._more()
        out = bytes(self.buf[:n]); del self.buf[:n]; return out
    def at_end(self): return not self.buf and not any(len(c) for c in self.it)

def extract(plain, root: str | None, lim=LIM, cancel=None) -> list[tuple[str, int]]:
    """Parse a CVAR stream. root=None is a dry run (validates everything, writes nothing)."""
    r, names, total, out = _Reader(plain), _Names(), 0, []
    head = r.exact(9)
    if head[:4] != b'CVAR' or head[4] != 1: raise VaultError('MALFORMED')
    count = struct.unpack('<I', head[5:])[0]
    if count > lim.max_files: raise VaultError('LIMIT')
    real_root = os.path.realpath(root) if root else None
    for _ in range(count):
        (pl,) = struct.unpack('<H', r.exact(2))
        if not 1 <= pl <= lim.max_path: raise VaultError('BAD_PATH')
        try: path = r.exact(pl).decode('utf-8')
        except UnicodeDecodeError: raise VaultError('BAD_PATH') from None
        validate_path(path, lim.max_path); names.add(path)
        (size,) = struct.unpack('<Q', r.exact(8))
        total += size
        if size > lim.max_file or total > lim.max_total: raise VaultError('LIMIT')   # before any data is read
        f = None
        try:
            if root:
                dest = os.path.join(root, *path.split('/'))
                if os.path.commonpath([real_root, os.path.realpath(os.path.dirname(dest))]) != real_root: raise VaultError('BAD_PATH')
                os.makedirs(os.path.dirname(dest), exist_ok=True); f = open(dest, 'xb')   # 'x': never overwrite
            left = size
            while left:
                c = r.take(min(left, 1 << 20)); left -= len(c)
                if f: f.write(c)
                if cancel: cancel()
        except OSError: raise VaultError('IO') from None
        finally:
            if f: f.close()
        out.append((path, size))
    if not r.at_end(): raise VaultError('TRAILING_DATA')
    return out

# ----------------------------------------------------------------------------- high-level operations
def safe_name(s: str, default='package') -> str: return re.sub(r'[^\w.\-() ]', '_', s).strip('. ')[:100] or default
def _unique(path: str) -> str:
    stem, ext, n, cand = *os.path.splitext(path), 2, path
    while os.path.exists(cand): cand, n = f'{stem} ({n}){ext}', n + 1
    return cand

def write_package(plain, password, out_path, kdf=PROFILES['standard']) -> str:
    """Encrypt to <out>.part then rename: a failed/cancelled run leaves nothing; existing files are never overwritten."""
    fd, part = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(out_path)), prefix='.cvault-', suffix='.part')
    try:
        with os.fdopen(fd, 'wb') as out:
            encrypt_stream(plain, password, out, kdf); out.flush(); os.fsync(out.fileno())
        final = _unique(out_path); os.rename(part, final); return final
    except BaseException:
        if os.path.exists(part): os.remove(part)
        raise

def decrypt_package(pkg: str, password: str, dest_dir: str, progress=None, cancel=None, name=None):
    """Pass 1 authenticates the WHOLE package and dry-runs the archive (nothing written); pass 2 extracts into a
    private staging folder that is renamed into place. Plaintext never reaches disk before full verification."""
    if not os.path.isdir(dest_dir): raise VaultError('BAD_DIR')
    size = max(os.path.getsize(pkg), 1)
    with open(pkg, 'rb') as f:
        hdr = read_exact(f, HEADER_LEN); h = parse_header(hdr)
        key = derive_key(password, h.salt, h.ops, h.mem)
        try:
            def run(root, base):
                f.seek(HEADER_LEN)
                def gen():
                    for m in iter_plain(f, hdr, h, key):
                        if cancel: cancel()
                        if progress: progress(base + 0.5 * f.tell() / size)
                        yield m
                return extract(gen(), root, cancel=cancel)
            run(None, 0.0)
            stem = safe_name(name or re.sub(r'\.cvault$', '', os.path.basename(pkg)), 'recovered')
            staging = tempfile.mkdtemp(prefix='.cvault-', dir=dest_dir)
            try:
                files = run(staging, 0.5)
                final = _unique(os.path.join(dest_dir, stem)); os.rename(staging, final)
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True); raise
            return final, files
        finally: wipe(key)

# ----------------------------------------------------------------------------- local web server
MAX_UPLOAD = 2**36
class Handler(BaseHTTPRequestHandler):
    server_version = 'CipherVault'
    def log_message(self, *a): pass                                     # never log URLs, headers or bodies
    @property
    def port(self): return self.server.server_address[1]
    def _send(self, code, body: bytes, ctype, extra=()):
        self.send_response(code)
        for k, v in (('Content-Type', ctype), ('Content-Length', str(len(body))), ('Cache-Control', 'no-store'),
                     ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'),
                     ('Cross-Origin-Resource-Policy', 'same-origin'), *extra): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def _json(self, code, obj): self._send(code, json.dumps(obj).encode(), 'application/json')
    def _host_ok(self): return self.headers.get('Host', '') in (f'127.0.0.1:{self.port}', f'localhost:{self.port}')  # anti DNS-rebinding
    def _authed(self, post=True):
        o = self.headers.get('Origin')   # browsers always send Origin on POST; same-origin GETs may omit it
        origin_ok = o in (f'http://127.0.0.1:{self.port}', f'http://localhost:{self.port}') if (post or o is not None) else True
        return self._host_ok() and origin_ok and hmac.compare_digest(self.headers.get('X-CV-Token', ''), self.server.token)
    def do_GET(self):
        u = urlparse(self.path)
        if not self._host_ok(): return self._json(403, {'error': 'Forbidden'})
        if u.path == '/':
            nonce = secrets.token_urlsafe(16)
            page = PAGE.replace('__NONCE__', nonce).replace('__TOKEN__', self.server.token).encode()
            csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
                   "img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            return self._send(200, page, 'text/html; charset=utf-8', [('Content-Security-Policy', csp), ('X-Frame-Options', 'DENY')])
        if u.path == '/api/config' and self._authed(post=False): return self._json(200, {'dir': default_dir(), 'backend': sodium().name})
        self._json(404 if u.path != '/api/config' else 403, {'error': 'Not found'})
    def _body(self):
        try: n = int(self.headers.get('Content-Length', ''))
        except ValueError: raise VaultError('BAD_INPUT') from None
        if not 0 <= n <= MAX_UPLOAD: raise VaultError('LIMIT')
        def gen():
            left = n
            while left:
                c = self.rfile.read(min(1 << 20, left))
                if not c: raise VaultError('TRUNCATED')
                left -= len(c); yield c
        return n, gen()
    def do_POST(self):
        u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if not self._authed(): return self._json(403, {'error': 'Forbidden'})
        try:
            try: pw = base64.b64decode(self.headers.get('X-CV-Password', ''), validate=True).decode('utf-8')
            except Exception: raise VaultError('BAD_INPUT') from None
            if u.path == '/api/quit':
                self._json(200, {'ok': True}); threading.Thread(target=self.server.shutdown, daemon=True).start(); return
            if u.path == '/api/inspect':
                _, body = self._body(); h = parse_header(b''.join(body))
                return self._json(200, {'version': VERSION, 'kdf': 'Argon2id', 'passes': h.ops, 'memory_mib': h.mem // 1024,
                                        'chunk_kib': (1 << h.chunk_log2) // 1024})
            if u.path == '/api/encrypt':
                kdf = PROFILES.get(q.get('profile', 'standard'))
                d = q.get('dir', '')
                if kdf is None or not pw: raise VaultError('BAD_INPUT')
                if not os.path.isdir(d): raise VaultError('BAD_DIR')
                _, body = self._body()
                final = write_package(body, pw, os.path.join(d, safe_name(q.get('name', 'package')) + '.cvault'), kdf)
                return self._json(200, {'ok': True, 'path': final, 'bytes': os.path.getsize(final)})
            if u.path == '/api/decrypt':
                if not os.path.isdir(q.get('dest', '')): raise VaultError('BAD_DIR')
                _, body = self._body(); fd, spool = tempfile.mkstemp(prefix='cvault-in-')  # ciphertext only
                try:
                    with os.fdopen(fd, 'wb') as s:
                        for c in body: s.write(c)
                    final, files = decrypt_package(spool, pw, q['dest'], name=q.get('name'))
                finally: os.remove(spool)
                return self._json(200, {'ok': True, 'folder': final, 'count': len(files), 'files': files[:2000]})
            self._json(404, {'error': 'Not found'})
        except VaultError as e: self._json(400, {'error': str(e), 'code': e.code})
        except (ConnectionError, TimeoutError): pass                      # client cancelled; temp files are cleaned above
        except MemoryError: self._json(400, {'error': 'Not enough memory for this security profile. Choose a lighter one.'})
        except Exception as e:
            print('internal error:', type(e).__name__, file=sys.stderr)  # class only: messages could contain paths
            self._json(500, {'error': 'Unexpected error.'})

def default_dir():
    d = Path.home() / 'Downloads'; return str(d if d.is_dir() else Path.home())
def make_server(port=0):
    httpd = ThreadingHTTPServer(('127.0.0.1', port), Handler); httpd.token = secrets.token_urlsafe(32); httpd.daemon_threads = True
    return httpd

PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CipherVault</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 40 40'%3E%3Crect width='40' height='40' rx='10' fill='%23176b4b'/%3E%3Cpath d='M20 7 29 11v8c0 6-4 10-9 12-5-2-9-6-9-12v-8z' fill='none' stroke='white' stroke-width='2.4'/%3E%3Cpath d='m16 20 3 3 6-7' fill='none' stroke='white' stroke-width='2.2'/%3E%3C/svg%3E"><meta name="cv-token" content="__TOKEN__">
<style nonce="__NONCE__">
:root{color-scheme:light;--paper:#f5f6f2;--surface:#fff;--surface-soft:#f8faf7;--ink:#17241f;--muted:#66746d;--line:#dfe6df;--line-strong:#c6d2c8;--green:#176b4b;--green-dark:#10553b;--green-soft:#e8f3eb;--amber:#8a5a12;--amber-soft:#fff4dc;--red:#a33d38;--red-soft:#fff0ed;--shadow:0 18px 50px rgba(31,55,42,.07)}
*{box-sizing:border-box}html{min-width:320px;scroll-behavior:smooth}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 "Segoe UI",Inter,ui-sans-serif,system-ui,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1120px;margin:0 auto;padding:26px 30px 64px}.skip{position:absolute;left:12px;top:-60px;z-index:10;padding:10px 14px;background:var(--ink);color:#fff;border-radius:7px}.skip:focus{top:12px}
header{display:flex;align-items:center;gap:14px;padding:0 0 24px;border-bottom:1px solid var(--line)}.logo{width:44px;height:44px;display:grid;place-items:center;border-radius:13px;background:var(--green);color:#fff;box-shadow:0 5px 14px rgba(23,107,75,.2);overflow:hidden}.logo svg{width:31px;height:31px}h1{margin:0;font-size:19px;letter-spacing:-.035em;font-weight:700}.sub{margin-top:3px;color:var(--muted);font-size:13px}.sp{flex:1}.header-note{display:flex;align-items:center;gap:8px;margin-right:10px;color:var(--muted);font-size:12px}.status-dot{width:8px;height:8px;border-radius:50%;background:#2b9a62;box-shadow:0 0 0 3px #e0f1e5}
.intro{display:flex;justify-content:space-between;align-items:flex-end;gap:24px;padding:36px 0 25px}.eyebrow{margin:0 0 8px;color:var(--green);font-size:11px;font-weight:750;letter-spacing:.12em;text-transform:uppercase}.intro h2{margin:0;font-size:clamp(27px,4vw,38px);line-height:1.12;letter-spacing:-.055em;font-weight:650}.intro-copy{max-width:450px;margin:10px 0 0;color:var(--muted);font-size:14px}.local-badge{flex:0 0 auto;display:flex;align-items:center;gap:9px;border:1px solid var(--line);border-radius:999px;padding:8px 12px;background:rgba(255,255,255,.6);color:var(--muted);font-size:12px}.local-badge b{color:var(--ink);font-weight:650}
nav{display:flex;gap:5px;padding:5px;margin-bottom:20px;border:1px solid var(--line);border-radius:12px;background:#e9ede8;width:max-content;max-width:100%;overflow:auto}nav button{display:flex;align-items:center;gap:8px;white-space:nowrap;background:transparent;color:var(--muted);border:1px solid transparent;padding:9px 15px;border-radius:8px;cursor:pointer;font:inherit;font-size:13px;font-weight:600;line-height:1.2}nav button .tab-mark{font:600 10px ui-monospace,Consolas,monospace;color:inherit;opacity:.7}nav button.on{background:var(--surface);color:var(--ink);border-color:var(--line);box-shadow:0 1px 3px rgba(20,40,28,.08)}
.card{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:22px 24px;margin-bottom:14px;box-shadow:0 2px 5px rgba(30,50,36,.025)}.card h2{margin:0 0 4px;font-size:16px;letter-spacing:-.02em;font-weight:700}.card .lead{margin:0 0 17px;color:var(--muted);font-size:13px}.card-head{display:flex;align-items:flex-start;gap:12px;margin-bottom:18px}.step{flex:0 0 auto;display:grid;place-items:center;width:27px;height:27px;border-radius:8px;background:var(--green-soft);color:var(--green);font:700 11px ui-monospace,Consolas,monospace}.card-head-copy{min-width:0}.card-head h2{margin:1px 0 3px}.card-head p{margin:0;color:var(--muted);font-size:13px}
label{display:block;color:#43534a;font-size:12px;font-weight:650;margin:11px 0 6px}input[type=text],input[type=password],select{width:100%;min-height:43px;background:var(--surface);color:var(--ink);border:1px solid var(--line-strong);border-radius:8px;padding:10px 12px;font:inherit;font-size:14px;transition:border-color .15s,box-shadow .15s}input[type=text]:hover,input[type=password]:hover,select:hover{border-color:#9daf9f}input:focus-visible,select:focus-visible,button:focus-visible{outline:3px solid rgba(23,107,75,.28);outline-offset:2px;border-color:var(--green)}input[type=checkbox],input[type=range]{accent-color:var(--green)}
.row{display:flex;gap:14px;flex-wrap:wrap;align-items:flex-end}.row>*{flex:1 1 200px}.row>.fit{flex:0 0 auto}.row .grow{flex:2 1 260px}.btn{min-height:40px;background:var(--surface);color:var(--ink);border:1px solid var(--line-strong);border-radius:8px;padding:9px 14px;cursor:pointer;font:inherit;font-size:13px;font-weight:600;line-height:1.2;transition:background .15s,border-color .15s,transform .15s}.btn:hover{border-color:#91a695;background:#f9fbf8}.btn:active{transform:translateY(1px)}.btn.pri{background:var(--green);border-color:var(--green);color:#fff;font-weight:700}.btn.pri:hover{background:var(--green-dark);border-color:var(--green-dark)}.btn:disabled{opacity:.55;cursor:not-allowed;transform:none}
.drop{border:1px dashed #aab9ac;border-radius:11px;padding:25px 20px;text-align:center;color:var(--ink);background:var(--surface-soft)}.drop.over{border:1px solid var(--green);background:var(--green-soft)}.drop-title{font-size:14px;font-weight:650}.drop-sub{margin-top:3px;color:var(--muted);font-size:12px}.drop .row{justify-content:center;margin-top:16px}.drop .btn{min-width:110px}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:9px 11px;border-bottom:1px solid var(--line)}th{position:sticky;top:0;background:#f7f9f6;color:var(--muted);font-size:10px;letter-spacing:.08em;text-transform:uppercase}tbody tr:last-child td{border-bottom:0}td.n,th.n{text-align:right;white-space:nowrap}.box{max-height:270px;overflow:auto;border:1px solid var(--line);border-radius:9px;margin-top:13px}.pill{font-size:10px;font-weight:650;border-radius:5px;padding:3px 7px;background:var(--amber-soft);color:var(--amber)}.pill.bad{background:var(--red-soft);color:var(--red)}
.bar{height:5px;background:#e7ece7;border-radius:99px;overflow:hidden;margin-top:14px}.bar>i{display:block;height:100%;width:0;background:var(--green);transition:width .15s}.msg{margin-top:12px;padding:11px 13px;border-radius:8px;font-size:13px;word-break:break-word;border:1px solid transparent}.msg.ok{background:#edf7ef;color:#1d6742;border-color:#d8ecdc}.msg.er{background:var(--red-soft);color:#8d332f;border-color:#f0d2ce}.msg.in{background:#f0f4f1;color:#53645a;border-color:#e1e8e2}
.mt8{margin-top:8px}.mt10{margin-top:10px}.mt12{margin-top:12px}.ctr{justify-content:center}.nm{margin:0}.warn{color:#79531c;font-size:12px}.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.hide{display:none!important}small,.muted{color:var(--muted)}.hint{margin-top:8px;color:var(--muted);font-size:12px}.security-note{display:flex;align-items:flex-start;gap:10px;margin-top:15px;padding:12px 14px;border:1px solid #e7dfca;border-radius:9px;background:#fffbf1;color:#6f571f;font-size:12px}.security-note b{color:#534013}.security-note .note-mark{font:700 12px ui-monospace,Consolas,monospace}
.file-filter{display:flex;align-items:center;gap:10px;margin-top:14px}.file-filter label{flex:0 0 auto;margin:0}.file-filter input{max-width:320px;min-height:36px;padding:7px 10px}.filter-count{margin-left:auto;font-size:11px;color:var(--muted)}
.view-enter{animation:panel-in .32s cubic-bezier(.2,.7,.25,1) both}.card{transition:transform .18s ease,border-color .18s ease,box-shadow .18s ease}.card:hover{border-color:#cbd8cc;box-shadow:0 8px 24px rgba(30,50,36,.055);transform:translateY(-1px)}.btn:focus-visible{box-shadow:0 0 0 4px rgba(23,107,75,.12)}.drop.over{box-shadow:inset 0 0 0 1px rgba(23,107,75,.16)}.bar>i{background:linear-gradient(90deg,#176b4b,#4ba975,#176b4b);background-size:200% 100%;animation:progress-glint 1.4s linear infinite}.logo svg{animation:mark-draw .65s ease-out both}.status-dot{animation:status-breathe 2.8s ease-in-out infinite}
@keyframes panel-in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}@keyframes progress-glint{to{background-position:200% 0}}@keyframes mark-draw{from{opacity:.45;transform:scale(.88)}to{opacity:1;transform:scale(1)}}@keyframes status-breathe{50%{box-shadow:0 0 0 5px rgba(43,154,98,.10)}}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}#t-sec ul{padding-left:19px;color:#44534a}#t-sec li{padding:4px 0 4px 3px}#t-sec h3{margin:24px 0 6px;font-size:14px}
@media(max-width:640px){.wrap{padding:16px 15px 40px}header{padding-bottom:17px}.header-note{display:none}.intro{display:block;padding:27px 0 20px}.intro-copy{max-width:unset}.local-badge{width:max-content;margin-top:15px}nav{width:100%;justify-content:flex-start}nav button{padding:9px 12px}.card{padding:18px 16px}.card-head{margin-bottom:14px}.row{gap:10px}.drop{padding:20px 12px}.drop .row .btn{flex:1 1 90px;min-width:90px}.box{overflow-x:auto}table{min-width:450px}}
@media(max-width:380px){.wrap{padding-inline:11px}nav button{gap:5px;padding:8px 9px;font-size:12px}.nav-label{display:none}.card{padding:16px 13px}.btn{padding:9px 11px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after{transition-duration:.01ms!important;animation-duration:.01ms!important;animation-iteration-count:1!important}}
@media(prefers-reduced-motion:reduce){.view-enter,.logo svg,.status-dot,.bar>i{animation:none!important}.card,.btn,.drop{transition:none!important}.card:hover,.btn:active{transform:none}}
@media(forced-colors:active){.logo,.btn.pri,.step{forced-color-adjust:auto}}
</style></head><body><a class="skip" href="#main">Skip to workspace</a><div class="wrap">
<header><div class="logo" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M16 3.2 27 7.8v7.5c0 7.1-4.5 11.7-11 14.1C9.5 27 5 22.4 5 15.3V7.8L16 3.2Z" stroke="currentColor" stroke-width="1.8"/><path d="m11.4 15.7 3.1 3.1 6.2-6.6" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></div><div><h1>CipherVault</h1><div class="sub">Private file encryption · <span id="be"></span></div></div><div class="sp"></div><div class="header-note"><span class="status-dot" aria-hidden="true"></span>Local engine ready</div><button class="btn" id="quit">Quit</button></header>
<main id="main"><div class="intro"><div><p class="eyebrow">Your files stay yours</p><h2>A quieter way to protect<br class="wide-break"> your work.</h2><p class="intro-copy">Encrypt projects and files on this computer. Your password never leaves this local session.</p></div><div class="local-badge"><span class="status-dot" aria-hidden="true"></span><span><b>Private session</b> · this device only</span></div></div>
<nav id="tabs" aria-label="CipherVault tools"><button data-t="enc" class="on" aria-pressed="true"><span class="tab-mark">01</span><span class="nav-label">Encrypt</span></button><button data-t="dec" aria-pressed="false"><span class="tab-mark">02</span><span class="nav-label">Decrypt</span></button><button data-t="pw" aria-pressed="false"><span class="tab-mark">03</span><span class="nav-label">Passwords</span></button><button data-t="sec" aria-pressed="false"><span class="tab-mark">04</span><span class="nav-label">Security</span></button></nav>

<section id="t-enc" aria-labelledby="enc-title"><h2 class="sr-only" id="enc-title">Encrypt files</h2><div class="card"><div class="card-head"><span class="step">01</span><div class="card-head-copy"><h2>Choose files to protect</h2><p>Add individual files or an entire folder. Your selection stays on this device.</p></div></div>
<div class="drop" id="drop"><div class="drop-title">Drop files or folders here</div><div class="drop-sub">or choose items from your computer</div><div class="row ctr"><button class="btn fit" id="addf">Add files</button><button class="btn fit" id="addd">Add folder</button><button class="btn fit" id="clr">Clear selection</button></div></div>
<input type="file" id="pf" multiple class="hide"><input type="file" id="pd" webkitdirectory class="hide">
<div id="sum" class="muted hint" aria-live="polite">Nothing selected. Hidden files (like .env) are included exactly as selected. Nothing is skipped silently.</div>
<div id="file-filter-wrap" class="file-filter hide"><label for="file-filter">Filter files</label><input type="text" id="file-filter" placeholder="Search file paths" autocomplete="off"><span id="filter-count" class="filter-count"></span></div>
<div class="box hide" id="mbox"><table><thead><tr><th>File path</th><th class="n">Size</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="mb"></tbody></table></div></div>
<div class="card"><div class="card-head"><span class="step">02</span><div class="card-head-copy"><h2>Set your password</h2><p>Use a strong password and keep a separate copy somewhere safe.</p></div></div><div class="row"><div><label for="p1">Password</label><input type="password" id="p1" autocomplete="new-password"></div><div><label for="p2">Confirm password</label><input type="password" id="p2" autocomplete="new-password"></div></div>
<div class="row mt8"><label class="fit nm"><input type="checkbox" id="show"> Show password</label><button class="btn fit" id="gen">Generate strong password</button><span class="muted" id="strength" aria-live="polite"></span></div>
<div class="security-note"><span class="note-mark" aria-hidden="true">!</span><span><b>Keep this password safe.</b> CipherVault cannot recover it or unlock your files without it.</span></div></div>
<div class="card"><div class="card-head"><span class="step">03</span><div class="card-head-copy"><h2>Encrypt and save</h2><p>Choose the protection level and where to save your encrypted package.</p></div></div><div class="row"><div><label for="prof">Security profile</label><select id="prof"><option value="standard">Standard · 256 MiB, 3 passes</option><option value="maximum">Maximum · 1 GiB, 4 passes (slow)</option><option value="constrained">Light · 64 MiB, 3 passes</option></select><div class="hint" id="profile-hint" aria-live="polite">Balanced protection for everyday use. Uses about 256 MiB of memory while unlocking.</div></div>
<div class="grow"><label for="od">Save to folder</label><input type="text" id="od" autocomplete="off"></div><div><label for="on">Package name</label><input type="text" id="on" value="project" autocomplete="off"></div></div>
<div class="row mt12"><button class="btn pri fit" id="go">Encrypt files</button><button class="btn fit hide" id="stop">Cancel</button></div>
<div class="bar hide" id="eb"><i></i></div><div id="em" aria-live="polite"></div><div class="row mt8"><button class="btn fit hide" id="copy-path">Copy package path</button><span id="path-feedback" class="muted" role="status"></span></div></div></section>

<section id="t-dec" class="hide" aria-labelledby="dec-title"><div class="card"><div class="card-head"><span class="step">↗</span><div class="card-head-copy"><h2 id="dec-title">Open an encrypted package</h2><p>Choose a .cvault file, enter its password, then recover the original files.</p></div></div>
<label for="df">Encrypted package</label><input type="file" id="df" accept=".cvault"><div id="di" class="muted hint" aria-live="polite"></div>
<div class="row"><div><label for="dp">Password</label><input type="password" id="dp" autocomplete="current-password"></div><div><label for="dd">Extract to folder</label><input type="text" id="dd" autocomplete="off"><div class="hint">A new subfolder is created. Existing files are never overwritten.</div></div></div>
<div class="row mt12"><button class="btn pri fit" id="dgo">Verify and decrypt</button><button class="btn fit hide" id="dstop">Cancel</button></div>
<div class="bar hide" id="db"><i></i></div><div id="dm" aria-live="polite"></div><div class="box hide" id="dbox"><table><thead><tr><th>Recovered file</th><th class="n">Size</th></tr></thead><tbody id="dl"></tbody></table></div></div></section>

<section id="t-pw" class="hide" aria-labelledby="pw-title"><div class="card"><div class="card-head"><span class="step">Aa</span><div class="card-head-copy"><h2 id="pw-title">Generate a strong password</h2><p>Create a random password on this device, then save it in your password manager.</p></div></div><div class="row"><div><label for="pl">Password length: <span id="plv">24</span> characters</label><input type="range" id="pl" min="12" max="64" value="24"></div></div>
<div class="row mt10"><div><label class="sr-only" for="po">Generated password</label><input type="text" id="po" class="mono" readonly></div><button class="btn fit" id="pg">Generate password</button><button class="btn fit" id="pc">Copy password</button></div>
<div class="muted hint" id="pe" aria-live="polite"></div><p class="hint">Generated in your browser with crypto.getRandomValues and unbiased sampling. Copy clears the clipboard after 30 seconds where the browser allows.</p></div></section>

<section id="t-sec" class="hide" aria-labelledby="sec-title"><div class="card"><div class="card-head"><span class="step">✓</span><div class="card-head-copy"><h2 id="sec-title">How CipherVault protects your files</h2><p>What the app does, what it keeps private, and what it cannot protect against.</p></div></div><ul>
<li><b>Strong encryption:</b> Argon2id (libsodium) derives the key from your password; XChaCha20-Poly1305 secretstream encrypts and authenticates every 1 MiB record. No custom cryptography.</li>
<li><b>Tamper detection:</b> modified, truncated, reordered or duplicated data, a changed header, or a wrong password all fail authentication. Decryption verifies the entire package before a single file is written.</li>
<li><b>Local and private:</b> this app runs on 127.0.0.1 only, makes no outside connections, has no analytics, accounts, recovery keys or backdoors. Passwords are never stored or logged.</li>
<li><b>Metadata protection:</b> file names, folder structure and sizes are inside the encrypted payload. The public header holds only the format version and Argon2 settings.</li>
<li><b>Safe extraction:</b> absolute paths, <code>..</code>, drive letters, reserved Windows names and colliding names are refused. Existing files are never overwritten. Nothing is executed.</li>
</ul><h3>Limits to understand</h3><ul>
<li>This software has <b>not</b> been independently audited.</li>
<li>Encryption protects data at rest. It cannot stop malware or a keylogger on this computer, and cannot hide code that must run on someone else's machine. Obfuscation and Base64 are not encryption.</li>
<li>Python cannot reliably erase secrets from memory; cleanup is best effort. A weak password can be guessed offline - use a long random one.</li>
<li>Symbolic links and special files are reported and must be removed; empty folders are not preserved.</li></ul></div></section></main>
</div>
<script nonce="__NONCE__">
const $=s=>document.querySelector(s),TOKEN=$('meta[name=cv-token]').content,te=new TextEncoder();
const fmt=n=>{const u=['B','KiB','MiB','GiB','TiB'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return(i?n.toFixed(1):n)+' '+u[i]};
const b64=s=>{let r='';for(const c of te.encode(s))r+=String.fromCharCode(c);return btoa(r)};
const esc=s=>s.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function msg(el,kind,text){el.innerHTML='<div class="msg '+kind+'">'+esc(text)+'</div>'}
document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>{document.querySelectorAll('#tabs button').forEach(x=>{x.classList.toggle('on',x===b);x.setAttribute('aria-pressed',x===b?'true':'false')});
 for(const t of ['enc','dec','pw','sec']){const sec=$('#t-'+t),active=t===b.dataset.t;sec.classList.toggle('hide',!active);if(active){sec.classList.remove('view-enter');void sec.offsetWidth;sec.classList.add('view-enter')}}});
function call(url,body,pw,onp){const x=new XMLHttpRequest();const p=new Promise(res=>{x.open('POST',url);x.setRequestHeader('X-CV-Token',TOKEN);
 x.setRequestHeader('X-CV-Password',b64(pw||''));if(onp)x.upload.onprogress=e=>e.lengthComputable&&onp(e.loaded/e.total);
 x.onload=()=>{let j={};try{j=JSON.parse(x.responseText)}catch(e){}res({ok:x.status===200,j})};
 x.onerror=()=>res({ok:false,j:{error:'Connection lost. Is CipherVault still running?'}});x.onabort=()=>res({ok:false,j:{error:'Cancelled.',cancelled:true}});x.send(body)});return{x,p}}
fetch('/api/config',{headers:{'X-CV-Token':TOKEN}}).then(r=>r.json()).then(c=>{$('#od').value=c.dir;$('#dd').value=c.dir;$('#be').textContent='crypto: '+c.backend}).catch(()=>{$('#be').textContent='local engine unavailable'});
// ---- password generator (unbiased rejection sampling)
const CS='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*+-.:=?@^_~';
function rc(){const lim=256-256%CS.length,b=new Uint8Array(1);for(;;){crypto.getRandomValues(b);if(b[0]<lim)return CS[b[0]%CS.length]}}
const genpw=n=>Array.from({length:n},rc).join('');
const ent=n=>'about '+Math.floor(n*Math.log2(CS.length))+' bits of entropy';
$('#gen').onclick=()=>{const p=genpw(24);$('#p1').value=$('#p2').value=p;$('#p1').type=$('#p2').type='text';$('#show').checked=true;$('#strength').textContent='Generated: '+ent(24)+'. Save it now.'};
$('#show').onchange=e=>$('#p1').type=$('#p2').type=e.target.checked?'text':'password';
$('#p1').oninput=e=>{const n=[...e.target.value].length;$('#strength').textContent=n?(n<12?'Short - use 16+ random characters or a long passphrase.':'Length '+n+'. Length helps, but only randomness guarantees strength.'):''};
$('#prof').onchange=()=>$('#profile-hint').textContent=({'standard':'Balanced protection for everyday use. Uses about 256 MiB of memory while unlocking.','maximum':'Highest built-in setting. Uses about 1 GiB of memory and may take longer to unlock.','constrained':'Lower memory use for older devices. Uses about 64 MiB while unlocking.'})[$('#prof').value];
$('#pl').oninput=()=>$('#plv').textContent=$('#pl').value;
$('#pg').onclick=()=>{const n=+$('#pl').value;$('#po').value=genpw(n);$('#pe').textContent=ent(n)};
async function copyText(value){try{await navigator.clipboard.writeText(value);return true}catch(e){const ta=document.createElement('textarea');ta.value=value;ta.setAttribute('readonly','');ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();const ok=document.execCommand('copy');ta.remove();return ok}}
$('#pc').onclick=async()=>{const v=$('#po').value;if(!v)return;const ok=await copyText(v);if(ok){$('#pe').textContent='Password copied. Clipboard clears after 30 seconds where supported.';setTimeout(()=>navigator.clipboard&&navigator.clipboard.writeText('').catch(()=>{}),30000)}else{$('#po').focus();$('#po').select();$('#pe').textContent='Clipboard access is unavailable. The password is selected; press Ctrl+C to copy.'}};
// ---- manifest
let items=[],fileQuery='';const BAD=/[\u0000-\u001f\u007f\\:*?"<>|]/,RES=/^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/i;
function pathProblem(p){const b=te.encode(p);if(!b.length||b.length>1024||BAD.test(p)||new TextDecoder().decode(b)!==p)return 'invalid path';
 for(const s of p.split('/'))if(s===''||s==='.'||s==='..'||/[. ]$/.test(s)||te.encode(s).length>255||RES.test(s.split('.')[0]))return 'unsafe name';return''}
function reflag(){const files=new Set(),dirs=new Set();let total=0;for(const it of items){it.problem=pathProblem(it.path);if(!it.problem){const k=it.path.normalize('NFC').toLowerCase(),ps=k.split('/');
  if(files.has(k)||dirs.has(k))it.problem='duplicate name';else{for(let i=1;i<ps.length;i++){if(files.has(ps.slice(0,i).join('/')))it.problem='file/folder conflict';dirs.add(ps.slice(0,i).join('/'))}files.add(k)}}
 total+=it.file.size;if(!it.problem&&(it.file.size>2**35||total>2**36||items.length>100000))it.problem='over limit'}render()}
function render(){const bad=items.filter(i=>i.problem).length,tot=items.reduce((a,i)=>a+i.file.size,0),hid=items.filter(i=>i.path.split('/').some(s=>s[0]==='.')).length,big=items.filter(i=>i.file.size>2**29).length;
 $('#sum').textContent=items.length?items.length+' file(s), '+fmt(tot)+(hid?' - '+hid+' hidden':'')+(big?' - '+big+' very large (>512 MiB)':'')+(bad?' - '+bad+' with problems: remove them to continue':''):'Nothing selected. Hidden files (like .env) are included exactly as selected. Nothing is skipped silently.';
 $('#file-filter-wrap').classList.toggle('hide',items.length<8);$('#mbox').classList.toggle('hide',!items.length);
 const visible=items.map((it,i)=>({it,i})).filter(x=>x.it.path.toLowerCase().includes(fileQuery));
 $('#filter-count').textContent=fileQuery?visible.length+' match'+(visible.length===1?'':'es'):items.length+' total';
 $('#mb').innerHTML=visible.slice(0,2000).map(({it,i})=>'<tr><td class="mono">'+esc(it.path)+'</td><td class="n">'+fmt(it.file.size)+'</td><td>'+(it.problem?'<span class="pill bad">'+esc(it.problem)+'</span>':'')+'</td><td><button class="btn" data-i="'+i+'" aria-label="Remove '+esc(it.path)+'">Remove</button></td></tr>').join('')+(visible.length>2000?'<tr><td colspan="4" class="muted">Showing the first 2,000 matches. Narrow your filter to find a file.</td></tr>':'')+(fileQuery&&!visible.length?'<tr><td colspan="4" class="muted">No files match this search.</td></tr>':'')}
$('#file-filter').oninput=e=>{fileQuery=e.target.value.trim().toLowerCase();render()};
$('#mb').onclick=e=>{const i=e.target.dataset&&e.target.dataset.i;if(i!==undefined){items.splice(+i,1);reflag()}};
const addFiles=list=>{for(const f of list)items.push({path:f.webkitRelativePath||f.name,file:f});reflag()};
$('#addf').onclick=()=>$('#pf').click();$('#addd').onclick=()=>$('#pd').click();$('#clr').onclick=()=>{items=[];reflag()};
$('#pf').onchange=e=>{addFiles(e.target.files);e.target.value=''};$('#pd').onchange=e=>{addFiles(e.target.files);e.target.value=''};
async function walk(en,out){if(en.isFile){out.push({path:en.fullPath.replace(/^\//,''),file:await new Promise((r,j)=>en.file(r,j))})}else{const rd=en.createReader();for(;;){const es=await new Promise((r,j)=>rd.readEntries(r,j));if(!es.length)break;for(const x of es)await walk(x,out)}}}
const drop=$('#drop');['dragenter','dragover'].forEach(v=>drop.addEventListener(v,e=>{e.preventDefault();drop.classList.add('over')}));
drop.addEventListener('dragleave',()=>drop.classList.remove('over'));
drop.addEventListener('drop',async e=>{e.preventDefault();drop.classList.remove('over');const ens=[...e.dataTransfer.items].map(i=>i.webkitGetAsEntry&&i.webkitGetAsEntry()).filter(Boolean),out=[];
 try{if(ens.length){for(const en of ens)await walk(en,out)}else{for(const f of e.dataTransfer.files)out.push({path:f.name,file:f})}}catch(x){msg($('#em'),'er','Could not read the dropped items.');return}items.push(...out);reflag()});
// ---- encrypt
let cur=null,encryptedPath='';const bar=(id,f)=>{$(id).classList.remove('hide');$(id).firstChild.style.width=Math.round(f*100)+'%'};
function buildBlob(){const parts=[],h=new Uint8Array(9);h.set(te.encode('CVAR'));h[4]=1;new DataView(h.buffer).setUint32(5,items.length,true);parts.push(h);
 for(const it of items){const p=te.encode(it.path),e=new Uint8Array(10+p.length),v=new DataView(e.buffer);v.setUint16(0,p.length,true);e.set(p,2);v.setBigUint64(2+p.length,BigInt(it.file.size),true);parts.push(e,it.file)}return new Blob(parts)}
$('#go').onclick=async()=>{const em=$('#em');em.innerHTML='';encryptedPath='';$('#copy-path').classList.add('hide');$('#path-feedback').textContent='';const pw=$('#p1').value;
 if(!items.length)return msg(em,'er','Add at least one file or folder.');if(items.some(i=>i.problem))return msg(em,'er','Remove the entries marked with a problem first.');
 if(!pw)return msg(em,'er','Enter a password.');if(pw!==$('#p2').value)return msg(em,'er','The passwords do not match.');
 const q=new URLSearchParams({profile:$('#prof').value,dir:$('#od').value,name:$('#on').value||'project'});
 $('#go').disabled=true;$('#stop').classList.remove('hide');msg(em,'in','Deriving key and encrypting...');bar('#eb',0);
 cur=call('/api/encrypt?'+q,buildBlob(),pw,f=>bar('#eb',f));const r=await cur.p;cur=null;
 $('#go').disabled=false;$('#stop').classList.add('hide');
 if(r.ok){bar('#eb',1);encryptedPath=r.j.path;msg(em,'ok','Encrypted ('+fmt(r.j.bytes)+'): '+r.j.path+' - keep your password safe.');$('#copy-path').classList.remove('hide');$('#p1').value=$('#p2').value='';$('#strength').textContent=''}
 else{$('#eb').classList.add('hide');msg(em,'er',r.j.error||'Failed.')}};
$('#copy-path').onclick=async()=>{if(encryptedPath){const ok=await copyText(encryptedPath);$('#path-feedback').textContent=ok?'Package path copied.':'Could not copy the path; select it from the success message.'}};
$('#stop').onclick=()=>cur&&cur.x.abort();
// ---- decrypt
$('#df').onchange=async e=>{const f=e.target.files[0];$('#di').textContent='';if(!f)return;
 const r=await call('/api/inspect',f.slice(0,57),'x').p;$('#di').textContent=r.ok?'CipherVault v'+r.j.version+' - '+r.j.kdf+', '+r.j.memory_mib+' MiB, '+r.j.passes+' passes, '+r.j.chunk_kib+' KiB records - '+fmt(f.size):(r.j.error||'Not a CipherVault package.')};
let dcur=null;$('#dgo').onclick=async()=>{const dm=$('#dm'),f=$('#df').files[0],pw=$('#dp').value;dm.innerHTML='';$('#dbox').classList.add('hide');
 if(!f)return msg(dm,'er','Choose a .cvault file.');if(!pw)return msg(dm,'er','Enter the password.');
 const q=new URLSearchParams({dest:$('#dd').value,name:f.name.replace(/\.cvault$/i,'')});
 $('#dgo').disabled=true;$('#dstop').classList.remove('hide');msg(dm,'in','Uploading to the local engine, then verifying the whole package before extracting...');bar('#db',0);
 dcur=call('/api/decrypt?'+q,f,pw,x=>bar('#db',x*0.5));const r=await dcur.p;dcur=null;$('#dgo').disabled=false;$('#dstop').classList.add('hide');
 if(r.ok){bar('#db',1);msg(dm,'ok','Verified and recovered '+r.j.count+' file(s) into: '+r.j.folder);$('#dbox').classList.remove('hide');
  $('#dl').innerHTML=r.j.files.map(x=>'<tr><td class="mono">'+esc(x[0])+'</td><td class="n">'+fmt(x[1])+'</td></tr>').join('');$('#dp').value=''}
 else{$('#db').classList.add('hide');msg(dm,'er',r.j.error||'Failed.')}};
$('#dstop').onclick=()=>dcur&&dcur.x.abort();
$('#quit').onclick=async()=>{await call('/api/quit',null,'').p;document.body.textContent='CipherVault has stopped. You can close this tab.'};
</script></body></html>'''

# ----------------------------------------------------------------------------- CLI
def _progress(label):
    def p(f): print(f'\r{label} {int(f * 100):3d}%', end='', file=sys.stderr, flush=True)
    return p

def cmd_enc(a):
    items = scan(a.paths)
    for i in items:
        if i.problem: sys.exit(f'Problem with {i.path!r}: {_MSG.get(i.problem, i.problem)}')
    pw = getpass.getpass('Password: ')
    if pw != getpass.getpass('Confirm:  '): sys.exit('Passwords do not match.')
    out = a.output or (safe_name(Path(a.paths[0]).name) + '.cvault')
    print('Encrypting', len(items), 'file(s)...', file=sys.stderr)
    print('Wrote', write_package(pack_iter(items), pw, out, PROFILES[a.profile]))

def cmd_dec(a):
    dest = a.dest or os.path.dirname(os.path.abspath(a.file))
    final, files = decrypt_package(a.file, getpass.getpass('Password: '), dest, progress=_progress('decrypting'))
    print(f'\nRecovered {len(files)} file(s) into {final}')

def cmd_info(a):
    with open(a.file, 'rb') as f: h = parse_header(read_exact(f, HEADER_LEN))
    print(f'CipherVault v{VERSION}: Argon2id, {h.mem // 1024} MiB, {h.ops} passes, {(1 << h.chunk_log2) // 1024} KiB records')

def cmd_web(a):
    httpd = make_server(a.port); url = f'http://127.0.0.1:{httpd.server_address[1]}/'
    sodium(); print(f'CipherVault is running at {url}  (Ctrl+C to stop; only this computer can connect)')
    if not a.no_browser: threading.Timer(0.4, webbrowser.open, [url]).start()
    try: httpd.serve_forever()
    except KeyboardInterrupt: pass
    finally: httpd.server_close()

def main(argv=None):
    ap = argparse.ArgumentParser(description='CipherVault - local encryption (see top of file)')
    sub = ap.add_subparsers(dest='cmd')
    e = sub.add_parser('enc'); e.add_argument('paths', nargs='+'); e.add_argument('-o', '--output'); e.add_argument('--profile', choices=PROFILES, default='standard')
    d = sub.add_parser('dec'); d.add_argument('file'); d.add_argument('-d', '--dest')
    sub.add_parser('info').add_argument('file'); sub.add_parser('selftest')
    w = sub.add_parser('web'); w.add_argument('--port', type=int, default=0); w.add_argument('--no-browser', action='store_true')
    a = ap.parse_args(argv)
    try:
        if a.cmd == 'selftest': return selftest()
        {'enc': cmd_enc, 'dec': cmd_dec, 'info': cmd_info}.get(a.cmd, cmd_web)(a if a.cmd else ap.parse_args(['web']))
    except VaultError as ex: sys.exit(f'\nError: {ex}')

# ----------------------------------------------------------------------------- self-test (exercises the real code)
def selftest():
    import io, random, time, urllib.parse
    FAST, ok = (1, 8192), 0
    def check(name, cond=True):
        nonlocal ok
        if not cond: raise AssertionError(name)
        ok += 1; print('  ok  ', name)
    def fails(code, fn):
        try: fn()
        except VaultError as e: return e.code == code or (print('   got', e.code, 'expected', code) or False)
        return False
    def seal(data, pw='pässword✓', cl=12):
        o = io.BytesIO(); encrypt_stream([data[i:i + 1000] for i in range(0, len(data), 1000)], pw, o, FAST, cl); return o.getvalue()
    def open_(pkg, pw='pässword✓'):
        f = io.BytesIO(pkg); hdr = read_exact(f, HEADER_LEN); h = parse_header(hdr); k = derive_key(pw, h.salt, h.ops, h.mem)
        try: return b''.join(iter_plain(f, hdr, h, k))
        finally: wipe(k)
    def recs(pkg):
        out, o = [], HEADER_LEN
        while o < len(pkg): n = struct.unpack('<I', pkg[o:o + 4])[0]; out.append(pkg[o:o + 4 + n]); o += 4 + n
        return out
    print(f'backend: {sodium().name}')
    for n in (0, 1, 4095, 4096, 4097, 3 * 4096 + 7): d = os.urandom(n); check(f'round-trip {n} bytes', open_(seal(d)) == d)
    pkg = seal(os.urandom(3 * 4096 + 5)); h = pkg[:HEADER_LEN]; r = recs(pkg)
    check('wrong password rejected', fails('AUTH_FAILED', lambda: open_(pkg, 'wrong')))
    bad = 0
    for i in range(HEADER_LEN):
        t = bytearray(pkg); t[i] ^= 1
        try: open_(bytes(t))
        except VaultError: bad += 1
    check(f'every header byte flip rejected ({bad}/{HEADER_LEN})', bad == HEADER_LEN)
    for i in (HEADER_LEN + 4, HEADER_LEN + 100, len(pkg) - 1, len(pkg) - 20):
        t = bytearray(pkg); t[i] ^= 1; check(f'record byte {i} flip rejected', fails('AUTH_FAILED', lambda: open_(bytes(t))))
    check('missing final record = truncated', fails('TRUNCATED', lambda: open_(h + b''.join(r[:-1]))))
    check('mid-record cut = truncated', fails('TRUNCATED', lambda: open_(pkg[:-3])))
    check('reordered records rejected', fails('AUTH_FAILED', lambda: open_(h + r[1] + r[0] + b''.join(r[2:]))))
    check('duplicated records rejected', fails('AUTH_FAILED', lambda: open_(h + r[0] + r[0] + b''.join(r[1:]))))
    check('trailing data rejected', fails('TRAILING_DATA', lambda: open_(pkg + b'x')))
    check('ciphertext differs per run (fresh salt)', seal(b'a') != seal(b'a') and seal(b'a')[16:56] != seal(b'a')[16:56])
    for name, off, val, code in (('huge memory', 12, 0xffffffff, 'BAD_PARAMS'), ('zero passes', 8, 0, 'BAD_PARAMS'), ('1000 passes', 8, 1000, 'BAD_PARAMS')):
        t = bytearray(pkg); struct.pack_into('<I', t, off, val); check(f'{name} rejected before KDF', fails(code, lambda: open_(bytes(t))))
    t = bytearray(pkg); t[6] = 2; check('unknown version rejected', fails('UNSUPPORTED', lambda: open_(bytes(t))))
    t = bytearray(pkg); t[7] = 9; check('unknown KDF id rejected', fails('UNSUPPORTED', lambda: open_(bytes(t))))
    t = bytearray(pkg); struct.pack_into('<I', t, HEADER_LEN, 4096 + ABYTES + 1); check('oversized record length rejected', fails('BAD_PARAMS', lambda: open_(bytes(t))))
    fz = 0
    for _ in range(200):
        try: open_(os.urandom(random.randrange(0, 200)))
        except VaultError: fz += 1
    check('200 random garbage inputs only raise VaultError', fz == 200)
    check('empty password refused', fails('BAD_INPUT', lambda: seal(b'x', '')))
    for p in ('../x', 'a/../b', '/abs', 'C:\\x', 'C:/x', 'a//b', 'a/./b', 'a\\b', 'a/', '', 'CON', 'a/nul.txt', 'a./b', 'a /b', 'x\0y', 'a/b:s', 'a\ud800b'):
        check(f'unsafe path {p!r} rejected', fails('BAD_PATH', lambda: validate_path(p)))
    with tempfile.TemporaryDirectory() as td:
        src, dst = os.path.join(td, 'My Project'), os.path.join(td, 'out'); os.mkdir(dst)
        files = {'src/main.py': 'print("héllo")\r\n\tx=1\n'.encode(), '.env': b'KEY=1', 'empty.txt': b'', 'assets/logo.png': os.urandom(300_000),
                 'a b/日本語 ✓.ts': 'x'.encode(), 'src/util/main.py': b'other'}
        for p, d in files.items(): os.makedirs(os.path.dirname(os.path.join(src, p)), exist_ok=True); open(os.path.join(src, p), 'wb').write(d)
        items = scan([src]); check('scan finds every file incl. hidden', len(items) == len(files) and not any(i.problem for i in items))
        pkgp = write_package(pack_iter(items), 'pw', os.path.join(td, 'proj.cvault'), FAST)
        check('no .part files left', not any(n.endswith('.part') for n in os.listdir(td)))
        final, got = decrypt_package(pkgp, 'pw', dst)
        check('project recovered byte-for-byte', all(open(os.path.join(final, 'My Project', *p.split('/')), 'rb').read() == d for p, d in files.items()) and len(got) == len(files))
        before = set(os.listdir(dst))
        final2, _ = decrypt_package(pkgp, 'pw', dst); check('second extraction never overwrites', final2 != final and len(os.listdir(dst)) == len(before) + 1)
        shutil.rmtree(final2)
        check('wrong password writes nothing', fails('AUTH_FAILED', lambda: decrypt_package(pkgp, 'nope', dst)) and set(os.listdir(dst)) == before)
        raw = bytearray(open(pkgp, 'rb').read()); raw[len(raw) // 2] ^= 1; open(os.path.join(td, 'bad.cvault'), 'wb').write(raw)
        check('tampered package writes nothing', fails('AUTH_FAILED', lambda: decrypt_package(os.path.join(td, 'bad.cvault'), 'pw', dst)) and set(os.listdir(dst)) == before)
        calls = []
        def cancel_soon():
            calls.append(1)
            if len(calls) > 2: raise Cancelled()
        try: write_package(pack_iter(items, cancel_soon), 'pw', os.path.join(td, 'c.cvault'), FAST)
        except Cancelled: pass
        check('cancelled encryption leaves no output', not os.path.exists(os.path.join(td, 'c.cvault')) and not any(n.endswith('.part') for n in os.listdir(td)))
        os.symlink(os.path.join(src, '.env'), os.path.join(src, 'link')) if hasattr(os, 'symlink') else None
        if os.path.islink(os.path.join(src, 'link')):
            check('symlink is reported, not skipped', any(i.problem == 'SYMLINK' for i in scan([src])))
            check('packing refuses a selection with a symlink', fails('SYMLINK', lambda: b''.join(pack_iter(scan([src])))))
            os.remove(os.path.join(src, 'link'))
        def arch(entries):  # hand-built (possibly hostile) archive, properly encrypted
            b = b'CVAR\x01' + struct.pack('<I', len(entries))
            for p, d in entries: pb = p.encode(); b += struct.pack('<H', len(pb)) + pb + struct.pack('<Q', len(d)) + d
            f = os.path.join(td, 'h.cvault'); o = io.BytesIO(); encrypt_stream([b], 'pw', o, FAST, 12); open(f, 'wb').write(o.getvalue()); return f
        for label, ents, code in (('traversal', [('../evil', b'x')], 'BAD_PATH'), ('absolute path', [('/etc/x', b'x')], 'BAD_PATH'),
                                  ('case collision', [('A.txt', b'1'), ('a.TXT', b'2')], 'DUPLICATE'), ('file/dir conflict', [('a', b'1'), ('a/b', b'2')], 'MALFORMED')):
            check(f'hostile archive: {label}', fails(code, lambda: decrypt_package(arch(ents), 'pw', dst)) and set(os.listdir(dst)) == before)
        bomb = b'CVAR\x01' + struct.pack('<I', 1) + struct.pack('<H', 1) + b'a' + struct.pack('<Q', 2**50)
        o = io.BytesIO(); encrypt_stream([bomb], 'pw', o, FAST, 12); open(os.path.join(td, 'b.cvault'), 'wb').write(o.getvalue())
        check('archive bomb (declared 1 PiB) refused before any data', fails('LIMIT', lambda: decrypt_package(os.path.join(td, 'b.cvault'), 'pw', dst)))
        # ---- real HTTP server
        httpd = make_server(); port = httpd.server_address[1]; threading.Thread(target=httpd.serve_forever, daemon=True).start()
        def req(method, path, body=None, host=None, origin=True, token=True, pw='pw'):
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=60)
            hd = {'Host': host or f'127.0.0.1:{port}', 'X-CV-Password': base64.b64encode(pw.encode()).decode()}
            if origin: hd['Origin'] = f'http://127.0.0.1:{port}'
            if token: hd['X-CV-Token'] = httpd.token
            c.request(method, path, body=body, headers=hd); r = c.getresponse(); d = r.read(); c.close(); return r, d
        check('web: page served with strict CSP', 'script-src' in req('GET', '/')[0].getheader('Content-Security-Policy'))
        check('web: foreign Host header refused (DNS rebinding)', req('GET', '/', host='evil.example')[0].status == 403)
        check('web: POST without token refused', req('POST', '/api/inspect', b'x', token=False)[0].status == 403)
        check('web: POST with foreign Origin refused', req('POST', '/api/inspect', b'x', origin=False)[0].status == 403)
        check('web: /api/inspect reads header only', json.loads(req('POST', '/api/inspect', open(pkgp, 'rb').read(57))[1])['kdf'] == 'Argon2id')
        payload = b''.join(pack_iter(scan([src])))
        out = os.path.join(td, 'webout'); os.mkdir(out)
        r, d = req('POST', '/api/encrypt?' + urllib.parse.urlencode({'profile': 'constrained', 'dir': out, 'name': 'web'}), payload)
        j = json.loads(d); check('web: encrypt via API', r.status == 200 and os.path.getsize(j['path']) > len(payload))
        dd = os.path.join(td, 'webdec'); os.mkdir(dd)
        r, d = req('POST', '/api/decrypt?' + urllib.parse.urlencode({'dest': dd, 'name': 'web'}), open(j['path'], 'rb').read())
        j2 = json.loads(d); check('web: decrypt via API recovers all files', r.status == 200 and j2['count'] == len(files)
              and open(os.path.join(j2['folder'], 'My Project', 'assets', 'logo.png'), 'rb').read() == files['assets/logo.png'])
        r, d = req('POST', '/api/decrypt?' + urllib.parse.urlencode({'dest': dd, 'name': 'x'}), open(j['path'], 'rb').read(), pw='wrong')
        check('web: wrong password -> 400 and nothing written', r.status == 400 and len(os.listdir(dd)) == 1)
        check('web: no spool files left in temp dir', not any(n.startswith('cvault-in-') for n in os.listdir(tempfile.gettempdir())))
        httpd.shutdown(); httpd.server_close()
    print(f'\nALL {ok} CHECKS PASSED')

if __name__ == '__main__': main()

