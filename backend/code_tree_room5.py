#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read-only server filesystem tree, safe file preview, and 1-hour Room 5 unlock API.

- /api/code-tree              : metadata-only tree of /opt/portsec
- /api/code-tree/file         : safe read-only text preview (blocks symlinks, traversal, binary)
- /api/code-tree/unlock         : POST {code} -> verifies PBKDF2-HMAC-SHA256 hash in
                                /etc/portsec-room-access-r1/keys.json (dedicated Room 5 key only),
                                sets an HttpOnly SameSite=Strict cookie for 3600s (1 hour),
                                rate-limited per client/process; GET status; empty logout.

Both routes register before room_gate so full-key authentication applies.
Compatible with Python 3.7+.
"""
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT_DIR = Path(os.environ.get("PORTSEC_ROOT", "/opt/portsec")).resolve()
ROOM5_KEY_FILE = Path(os.environ.get("PORTSEC_ROOM5_KEY_FILE", "/etc/portsec-room-access-r1/room5_tree_key.json"))
MAX_ENTRIES = 25000
MAX_DEPTH = 16
MAX_VIEW_BYTES = 524288  # 512 KB preview cap

UNLOCK_TTL_SECONDS = 3600  # 1 hour
UNLOCK_COOKIE = "portsec_r5_unlock"
PBKDF2_ROUNDS_DEFAULT = 600000
RATE_LIMIT_WINDOW = 60.0
RATE_LIMIT_MAX = 5

BACKUP_NAME_RE = re.compile(
    r"(?:\.bak(?:\b|_|\.)|\.before_|\.rollback_|\.save(?:\.\d+)?$|\.tmp$|\.old$|\.orig$)",
    re.IGNORECASE,
)
BACKUP_DIRS = {"backups", "backup", ".backups"}
CACHE_DIRS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".git", "node_modules", ".venv", "venv"}
CACHE_SUFFIXES = {".pyc", ".pyo"}
SENSITIVE_DIRS = {"inventory", "vault", "secrets", "certs", "ssl", ".ssh", ".gnupg", "runtime"}
SENSITIVE_NAME_RE = re.compile(
    r"(?:^\.env(?:\.|$)|keys\.json$|devices\.ya?ml$|vault\.ya?ml$|\.sqlite3?$|\.db(?:-wal|-shm|-journal)?$|"
    r"\.pem$|\.key$|\.pfx$|\.p12$|\.jks$|\.kdbx$|\.htpasswd$|^id_rsa|^id_ed25519|"
    r"password|passwd|secret|credential|private_key)",
    re.IGNORECASE,
)
BINARY_EXTS = {
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "tiff",
    "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar",
    "pyc", "pyo", "so", "dll", "exe", "bin", "o", "a",
    "pdf", "doc", "docx", "xls", "xlsx", "pptx",
    "woff", "woff2", "ttf", "otf", "eot",
    "mp3", "mp4", "avi", "mov", "mkv", "wav",
    "db", "sqlite", "sqlite3",
}

_UNLOCK_LOCK = threading.Lock()
_UNLOCK_SESSIONS = {}   # token -> expires_at_monotonic
_RATE_BUCKETS = {}      # client_key -> [timestamps]


def _is_backup(name, is_dir):
    low = name.lower()
    if is_dir and low in BACKUP_DIRS:
        return True
    return bool(BACKUP_NAME_RE.search(name))


def _is_cache(name, is_dir):
    low = name.lower()
    if is_dir and low in CACHE_DIRS:
        return True
    if not is_dir:
        for suf in CACHE_SUFFIXES:
            if low.endswith(suf):
                return True
    return False


def _is_sensitive(name, is_dir):
    low = name.lower()
    if is_dir and low in SENSITIVE_DIRS:
        return True
    return bool(SENSITIVE_NAME_RE.search(name))


def _is_sensitive_relpath(parts, leaf_is_dir=False):
    for i, part in enumerate(parts):
        is_dir = leaf_is_dir if i == len(parts) - 1 else True
        if _is_sensitive(part, is_dir):
            return True
    return False


def _format_mtime(ts):
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return ""


def _safe_is_dir_nosym(entry):
    try:
        return entry.is_dir(follow_symlinks=False)
    except OSError:
        return False


def _parse_bool(raw, default=False):
    if raw is None:
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _validate_relpath(rel_path):
    if not isinstance(rel_path, str):
        return None
    if not rel_path or len(rel_path) > 512:
        return None
    if "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        return None
    parts = rel_path.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            return None
    return parts


def _load_room5_key_entry(keys_path=None):
    p = Path(keys_path) if keys_path is not None else ROOM5_KEY_FILE
    if not p.is_file():
        return None
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    salt_hex = raw.get("salt", "")
    digest_hex = raw.get("digest", "")
    rounds = int(raw.get("rounds") or PBKDF2_ROUNDS_DEFAULT)
    if not salt_hex or not digest_hex or rounds < 10000:
        return None
    try:
        salt = bytes.fromhex(salt_hex)
        digest = bytes.fromhex(digest_hex)
    except Exception:
        return None
    return salt, digest, rounds


def verify_room5_key(code, keys_path=None):
    if not isinstance(code, str) or not (6 <= len(code) <= 128):
        return False
    loaded = _load_room5_key_entry(keys_path=keys_path)
    if loaded is None:
        return False
    salt, expected_digest, rounds = loaded
    got = hashlib.pbkdf2_hmac("sha256", code.encode("utf-8"), salt, rounds)
    return hmac.compare_digest(got, expected_digest)


def _prune_sessions_locked(now):
    expired = [k for k, exp in _UNLOCK_SESSIONS.items() if exp <= now]
    for k in expired:
        del _UNLOCK_SESSIONS[k]


def issue_unlock_token(ttl_seconds=UNLOCK_TTL_SECONDS):
    now = time.monotonic()
    exp = now + float(ttl_seconds)
    token = secrets.token_urlsafe(32)
    with _UNLOCK_LOCK:
        _prune_sessions_locked(now)
        _UNLOCK_SESSIONS[token] = exp
    return token, int(ttl_seconds)


def check_unlock_token(token):
    """Return (unlocked_bool, remaining_seconds)."""
    if not token or not isinstance(token, str):
        return False, 0
    now = time.monotonic()
    with _UNLOCK_LOCK:
        _prune_sessions_locked(now)
        exp = _UNLOCK_SESSIONS.get(token)
        if exp is None or exp <= now:
            return False, 0
        return True, int(exp - now)


def revoke_unlock_token(token):
    if not token or not isinstance(token, str):
        return
    with _UNLOCK_LOCK:
        _UNLOCK_SESSIONS.pop(token, None)


def _rate_allow(client_key):
    now = time.monotonic()
    with _UNLOCK_LOCK:
        arr = [t for t in _RATE_BUCKETS.get(client_key, ()) if now - t < RATE_LIMIT_WINDOW]
        if len(arr) >= RATE_LIMIT_MAX:
            _RATE_BUCKETS[client_key] = arr
            return False
        arr.append(now)
        _RATE_BUCKETS[client_key] = arr
        return True


def scan_tree(
    root_path=None,
    hide_backups=False,
    hide_cache=False,
    max_entries=MAX_ENTRIES,
    max_depth=MAX_DEPTH,
    unlocked=False,
):
    """Return a nested metadata-only tree dict for root_path."""
    started = time.monotonic()
    base = Path(root_path).resolve() if root_path is not None else ROOT_DIR
    state = {
        "dirs": 0,
        "files": 0,
        "symlinks": 0,
        "errors": 0,
        "hidden_backups": 0,
        "hidden_cache": 0,
        "truncated": False,
        "visited": 0,
    }

    def walk_dir(dir_path, rel_path, depth, parent_sensitive):
        dir_sens = False if unlocked else (parent_sensitive or (bool(rel_path) and _is_sensitive(dir_path.name, True)))
        node = {
            "name": dir_path.name or str(dir_path),
            "path": rel_path or ".",
            "type": "dir",
            "size": 0,
            "files": 0,
            "dirs": 0,
            "mtime": "",
            "sensitive": dir_sens,
            "error": None,
            "children": [],
        }
        try:
            st = os.lstat(str(dir_path))
            node["mtime"] = _format_mtime(st.st_mtime)
        except OSError as exc:
            node["error"] = exc.strerror or "permission_denied"
            state["errors"] += 1
            return node

        if depth >= max_depth:
            node["error"] = "max_depth"
            return node

        try:
            with os.scandir(str(dir_path)) as it:
                raw_entries = list(it)
        except OSError as exc:
            node["error"] = exc.strerror or "permission_denied"
            state["errors"] += 1
            return node

        raw_entries.sort(key=lambda e: (not _safe_is_dir_nosym(e), e.name.lower()))

        for entry in raw_entries:
            if state["visited"] >= max_entries:
                state["truncated"] = True
                break

            name = entry.name
            child_rel = (rel_path + "/" + name) if rel_path else name

            try:
                lst = os.lstat(entry.path)
            except OSError as exc:
                state["visited"] += 1
                state["errors"] += 1
                node["children"].append({
                    "name": name,
                    "path": child_rel,
                    "type": "file",
                    "size": 0,
                    "mtime": "",
                    "ext": "",
                    "sensitive": False if unlocked else (dir_sens or _is_sensitive(name, False)),
                    "error": exc.strerror or "stat_error",
                })
                continue

            mode = lst.st_mode
            is_sym = stat.S_ISLNK(mode)
            is_dir = (not is_sym) and stat.S_ISDIR(mode)

            if hide_backups and _is_backup(name, is_dir):
                state["hidden_backups"] += 1
                continue
            if hide_cache and _is_cache(name, is_dir):
                state["hidden_cache"] += 1
                continue

            state["visited"] += 1

            if is_sym:
                state["symlinks"] += 1
                node["children"].append({
                    "name": name,
                    "path": child_rel,
                    "type": "symlink",
                    "size": 0,
                    "mtime": _format_mtime(lst.st_mtime),
                    "ext": "",
                    "sensitive": False if unlocked else (dir_sens or _is_sensitive(name, False)),
                    "error": None,
                })
                continue

            if is_dir:
                state["dirs"] += 1
                child_node = walk_dir(Path(entry.path), child_rel, depth + 1, dir_sens)
                node["dirs"] += 1 + child_node["dirs"]
                node["files"] += child_node["files"]
                node["size"] += child_node["size"]
                node["children"].append(child_node)
                continue

            state["files"] += 1
            size = int(lst.st_size) if stat.S_ISREG(mode) else 0
            _, ext = os.path.splitext(name)
            ext_clean = ext.lower().lstrip(".")
            is_sens = False if unlocked else (dir_sens or _is_sensitive(name, False))
            node["files"] += 1
            node["size"] += size
            node["children"].append({
                "name": name,
                "path": child_rel,
                "type": "file",
                "size": size,
                "mtime": _format_mtime(lst.st_mtime),
                "ext": ext_clean,
                "sensitive": is_sens,
                "backup": _is_backup(name, False),
                "binary": ext_clean in BINARY_EXTS,
                "error": None,
            })

        return node

    tree = walk_dir(base, "", 0, False)
    elapsed_ms = int((time.monotonic() - started) * 1000)

    return {
        "ok": True,
        "root": str(base),
        "unlocked": bool(unlocked),
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_ms": elapsed_ms,
        "max_view_bytes": MAX_VIEW_BYTES,
        "filters": {
            "hide_backups": bool(hide_backups),
            "hide_cache": bool(hide_cache),
        },
        "stats": {
            "dirs": state["dirs"],
            "files": state["files"],
            "symlinks": state["symlinks"],
            "total_bytes": tree["size"],
            "errors": state["errors"],
            "hidden_backups": state["hidden_backups"],
            "hidden_cache": state["hidden_cache"],
            "truncated": state["truncated"],
            "max_entries": max_entries,
        },
        "tree": tree,
    }


def read_file_preview(rel_path, root_path=None, max_bytes=MAX_VIEW_BYTES, unlocked=False):
    """Return (http_status, payload_dict) for safe read-only text preview."""
    parts = _validate_relpath(rel_path)
    if parts is None:
        return 400, {"ok": False, "code": "INVALID_PATH", "error": "Некорректный путь к файлу"}

    if (not unlocked) and _is_sensitive_relpath(parts, leaf_is_dir=False):
        return 403, {
            "ok": False,
            "code": "SENSITIVE_BLOCKED",
            "path": "/".join(parts),
            "error": "Введите ключ доступа вверху комнаты №5 (на 1 час), чтобы открыть этот файл",
        }

    base = Path(root_path).resolve() if root_path is not None else ROOT_DIR
    cur = base
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            lst = os.lstat(str(cur))
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return 404, {"ok": False, "code": "NOT_FOUND", "error": "Файл не найден"}
            return 403, {"ok": False, "code": "ACCESS_DENIED", "error": "Нет доступа к файлу"}
        if stat.S_ISLNK(lst.st_mode):
            return 403, {"ok": False, "code": "SYMLINK_BLOCKED", "error": "Просмотр через символическую ссылку запрещён"}
        if idx < len(parts) - 1 and not stat.S_ISDIR(lst.st_mode):
            return 400, {"ok": False, "code": "NOT_A_DIRECTORY", "error": "Некорректная структура пути"}

    try:
        resolved = cur.resolve()
        if os.path.commonpath([str(base), str(resolved)]) != str(base) or resolved == base:
            return 403, {"ok": False, "code": "OUT_OF_ROOT", "error": "Выход за пределы каталога проекта запрещён"}
    except Exception:
        return 403, {"ok": False, "code": "OUT_OF_ROOT", "error": "Путь не прошёл проверку"}

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(cur), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return 403, {"ok": False, "code": "SYMLINK_BLOCKED", "error": "Просмотр через символическую ссылку запрещён"}
        if exc.errno == errno.ENOENT:
            return 404, {"ok": False, "code": "NOT_FOUND", "error": "Файл не найден"}
        return 403, {"ok": False, "code": "ACCESS_DENIED", "error": "Нет доступа на чтение файла"}

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return 400, {"ok": False, "code": "NOT_REGULAR_FILE", "error": "Это папка или специальный файл"}

        total_size = int(st.st_size)
        mtime_str = _format_mtime(st.st_mtime)
        _, ext = os.path.splitext(parts[-1])
        ext_clean = ext.lower().lstrip(".")

        if ext_clean in BINARY_EXTS:
            return 415, {
                "ok": False,
                "code": "BINARY_FILE",
                "path": "/".join(parts),
                "name": parts[-1],
                "size": total_size,
                "mtime": mtime_str,
                "ext": ext_clean,
                "error": "Бинарный файл (." + ext_clean + ") — текстовый просмотр недоступен",
            }

        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            data = os.read(fd, min(65536, remaining))
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]

    if b"\x00" in raw:
        return 415, {
            "ok": False,
            "code": "BINARY_FILE",
            "path": "/".join(parts),
            "name": parts[-1],
            "size": total_size,
            "mtime": mtime_str,
            "ext": ext_clean,
            "error": "Файл содержит бинарные данные — текстовый просмотр недоступен",
        }

    encoding = "utf-8"
    text = None
    if truncated:
        for trim in (0, 1, 2, 3):
            try:
                slice_b = raw if trim == 0 else raw[:-trim]
                text = slice_b.decode("utf-8")
                break
            except UnicodeDecodeError:
                continue
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            pass

    if text is None:
        try:
            text = raw.decode("cp1251")
            encoding = "cp1251"
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
            encoding = "utf-8 (replace)"

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    line_count = text.count("\n") + (1 if text else 0)

    return 200, {
        "ok": True,
        "path": "/".join(parts),
        "name": parts[-1],
        "ext": ext_clean,
        "size": total_size,
        "shown_bytes": len(raw),
        "max_bytes": max_bytes,
        "truncated": truncated,
        "mtime": mtime_str,
        "encoding": encoding,
        "lines": line_count,
        "content": text,
    }


def _set_unlock_cookie(resp, value, max_age):
    resp.set_cookie(
        UNLOCK_COOKIE,
        value,
        max_age=max_age,
        path="/",
        httponly=True,
        samesite="Strict",
        secure=True,
    )


def register_code_tree(app):
    """Register /api/code-tree, /api/code-tree/file, and /api/code-tree/unlock before room_gate."""
    from flask import jsonify, make_response, request

    def _current_unlock():
        tok = request.cookies.get(UNLOCK_COOKIE, "")
        return check_unlock_token(tok)

    if "room5_code_tree" not in app.view_functions:
        @app.route("/api/code-tree", methods=["GET"])
        def room5_code_tree():
            hide_backups = _parse_bool(request.args.get("hide_backups"), default=False)
            hide_cache = _parse_bool(request.args.get("hide_cache"), default=False)
            unlocked, remaining = _current_unlock()
            if not ROOT_DIR.is_dir():
                return jsonify({"ok": False, "error": "Корневая папка не найдена"}), 500
            try:
                payload = scan_tree(
                    ROOT_DIR,
                    hide_backups=hide_backups,
                    hide_cache=hide_cache,
                    unlocked=unlocked,
                )
                payload["unlock_remaining_sec"] = remaining
                return jsonify(payload)
            except Exception:
                return jsonify({"ok": False, "error": "Ошибка чтения структуры каталогов"}), 500

    if "room5_code_tree_file" not in app.view_functions:
        @app.route("/api/code-tree/file", methods=["GET"])
        def room5_code_tree_file():
            rel_path = request.args.get("path", "")
            unlocked, _ = _current_unlock()
            if not ROOT_DIR.is_dir():
                return jsonify({"ok": False, "error": "Корневая папка не найдена"}), 500
            try:
                status, payload = read_file_preview(rel_path, root_path=ROOT_DIR, unlocked=unlocked)
                return jsonify(payload), status
            except Exception:
                return jsonify({"ok": False, "error": "Ошибка чтения файла"}), 500

    if "room5_code_tree_unlock" not in app.view_functions:
        @app.route("/api/code-tree/unlock", methods=["GET", "POST"])
        def room5_code_tree_unlock():
            if request.method == "GET":
                unlocked, remaining = _current_unlock()
                return jsonify({"ok": True, "unlocked": unlocked, "remaining_sec": remaining})

            client_ip = (request.remote_addr or "local").strip()
            if not _rate_allow(client_ip):
                return jsonify({"ok": False, "error": "Слишком много попыток. Подождите минуту."}), 429

            data = request.get_json(silent=True)
            code = ""
            if isinstance(data, dict):
                code = str(data.get("code") or "")
            else:
                code = str(request.form.get("code") or "")

            tok = request.cookies.get(UNLOCK_COOKIE, "")
            if not code.strip():
                revoke_unlock_token(tok)
                resp = make_response(jsonify({"ok": True, "unlocked": False, "remaining_sec": 0}))
                _set_unlock_cookie(resp, "", 0)
                return resp

            if not verify_room5_key(code):
                return jsonify({"ok": False, "unlocked": False, "error": "Неверный ключ доступа"}), 403

            new_tok, ttl = issue_unlock_token(UNLOCK_TTL_SECONDS)
            resp = make_response(jsonify({"ok": True, "unlocked": True, "remaining_sec": ttl}))
            _set_unlock_cookie(resp, new_tok, ttl)
            return resp
