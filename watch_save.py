#!/usr/bin/env python3
"""
watch_save.py — TBH Copilot local server
Watches the TaskBar Hero save file, decrypts it, and serves the copilot at
http://localhost:8765 with a JSON API (no CORS issues, Steam prices server-side).

Requirements: pip install pycryptodome
"""

import datetime
import http.server
import json
import mimetypes
import os
import pathlib
import re
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request

try:
    from Crypto.Cipher import AES
    from Crypto.Hash import SHA1
    from Crypto.Protocol.KDF import PBKDF2
    from Crypto.Util.Padding import unpad
except ImportError:
    print("ERRO: pycryptodome nao instalado. Execute: python -m pip install pycryptodome")
    sys.exit(1)

# ── Constants ────────────────────────────────────────────────────────────────

PASSWORD = "emuMqG3bLYJ938ZDCfieWJ"
PORT = 8765
POLL_INTERVAL = 5          # seconds between save checks
SESSION_GAP = 30 * 60      # 30 min gap without save = new session
PRICE_TTL = 6 * 3600       # cache Steam prices 6h
MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024   # rotate snapshots at 10 MB
SNAPSHOT_KEEP_LINES = 100_000

SAVE_CANDIDATES = [
    pathlib.Path.home() / "AppData/LocalLow/TesseractStudio/TaskbarHero/SaveFile_Live.es3",
    # Steam Proton (Linux / Mac)
    pathlib.Path.home() / ".steam/steam/steamapps/compatdata/3678970/pfx/drive_c/users/steamuser/AppData/LocalLow/TesseractStudio/TaskbarHero/SaveFile_Live.es3",
]

# ── Decrypt ──────────────────────────────────────────────────────────────────

_BIGINT_RE = re.compile(r'([:\[,])(\s*)(\d{16,})(?=\s*[,\}\]])')


def decrypt_save(path):
    data = path.read_bytes()
    iv, ct = data[:16], data[16:]
    key = PBKDF2(PASSWORD.encode(), iv, dkLen=16, count=100, hmac_hash_module=SHA1)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plain = unpad(cipher.decrypt(ct), 16)
    outer = json.loads(plain.decode('utf-8'))
    inner_raw = outer["PlayerSaveData"]["value"]
    inner_fixed = _BIGINT_RE.sub(
        lambda m: m.group(1) + m.group(2) + '"' + m.group(3) + '"',
        inner_raw
    )
    return json.loads(inner_fixed)

# ── Data paths ───────────────────────────────────────────────────────────────

DATA_DIR = pathlib.Path.home() / "tbh-copilot"
DATA_DIR.mkdir(exist_ok=True)
SNAPSHOTS_FILE = DATA_DIR / "snapshots.jsonl"
SESSIONS_FILE = DATA_DIR / "sessions.jsonl"

# ── State (guarded by _lock) ─────────────────────────────────────────────────

_lock = threading.Lock()
_state = {
    "psd": None,
    "mtime": 0.0,
    "clears": 0,
    "session_start": None,
    "last_seen": 0.0,
    "prev_psd": None,
}

# ── Aggregate helpers ─────────────────────────────────────────────────────────

def _aggval(psd, type_, sub):
    for row in psd.get("aggregateSaveDatas", []):
        if row.get("Type") == type_ and row.get("SubKey") == sub:
            v = row.get("Value", 0)
            try:
                return int(str(v).strip('"'))
            except (ValueError, TypeError):
                return 0
    return 0


def _snapshot(psd):
    common = psd.get("commonSaveData", {})
    return {
        "ts": time.time(),
        "gold": _aggval(psd, 2, 1),    # Type 2 SubKey 1 = combat gold
        "clears": _aggval(psd, 15, 0), # Type 15 SubKey 0 = total clears
        "stage": common.get("currentStageKey", 0),
        "play_time": common.get("playTime", 0),
    }

# ── History files ─────────────────────────────────────────────────────────────

def _append_snapshot(snap):
    line = json.dumps(snap, separators=(',', ':'))
    try:
        if SNAPSHOTS_FILE.exists() and SNAPSHOTS_FILE.stat().st_size > MAX_SNAPSHOT_BYTES:
            _rotate_snapshots()
        with SNAPSHOTS_FILE.open('a', encoding='utf-8') as f:
            f.write(line + '\n')
    except OSError as e:
        print(f"[tbh] Aviso: nao foi possivel gravar snapshot: {e}")


def _rotate_snapshots():
    try:
        lines = SNAPSHOTS_FILE.read_text(encoding='utf-8').splitlines()
        kept = lines[-SNAPSHOT_KEEP_LINES:]
        SNAPSHOTS_FILE.write_text('\n'.join(kept) + '\n', encoding='utf-8')
    except OSError:
        pass


def _read_jsonl(path, tail=500):
    if not path.exists():
        return []
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
        result = []
        for line in lines[-tail:]:
            line = line.strip()
            if line:
                try:
                    result.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return result
    except OSError:
        return []


def _write_session(start, end):
    duration = max(0, int(end["ts"] - start["ts"]))
    gold_earned = max(0, end["gold"] - start["gold"])
    clears = max(0, end["clears"] - start["clears"])
    record = {
        "start": datetime.datetime.fromtimestamp(start["ts"]).isoformat(timespec='seconds'),
        "end": datetime.datetime.fromtimestamp(end["ts"]).isoformat(timespec='seconds'),
        "duration_sec": duration,
        "gold_earned": gold_earned,
        "clears": clears,
        "stage": end["stage"],
        "gold_per_run": (gold_earned // clears) if clears > 0 else 0,
        "approx_sec_per_run": (
            int((end["play_time"] - start["play_time"]) / clears) if clears > 0 else 0
        ),
    }
    try:
        with SESSIONS_FILE.open('a', encoding='utf-8') as f:
            f.write(json.dumps(record, separators=(',', ':')) + '\n')
    except OSError as e:
        print(f"[tbh] Aviso: nao foi possivel gravar sessao: {e}")

# ── Steam price cache ─────────────────────────────────────────────────────────
# Rate limit: ~20 req/min on the undocumented /market/priceoverview/ endpoint.
# We serialize all outbound Steam calls through a lock with a 1.5s minimum gap.

_price_cache = {}
_steam_lock = threading.Lock()
_last_steam_req = 0.0
STEAM_MIN_GAP = 1.5  # seconds between requests to avoid 429


def _fetch_steam_price(name):
    cached = _price_cache.get(name)
    if cached and time.time() - cached.get("_t", 0) < PRICE_TTL:
        return {k: v for k, v in cached.items() if k != "_t"}

    url = (
        "https://steamcommunity.com/market/priceoverview/"
        "?appid=3678970&currency=1&market_hash_name=" + urllib.parse.quote(name)
    )

    with _steam_lock:
        global _last_steam_req
        gap = time.time() - _last_steam_req
        if gap < STEAM_MIN_GAP:
            time.sleep(STEAM_MIN_GAP - gap)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read())
            _last_steam_req = time.time()
            if not data.get("success"):
                return {"success": False, "error": "no listings"}
            data["_t"] = time.time()
            _price_cache[name] = data
            return {k: v for k, v in data.items() if k != "_t"}
        except Exception as e:
            _last_steam_req = time.time()
            return {"success": False, "error": str(e)}

# ── Watcher thread ────────────────────────────────────────────────────────────

def _find_save():
    for p in SAVE_CANDIDATES:
        if p.exists():
            return p
    return None


def _ts_now():
    return datetime.datetime.now().strftime("%H:%M:%S")


def _watch_loop():
    save_path = None
    last_mtime = 0.0

    while True:
        if save_path is None:
            save_path = _find_save()
            if save_path is None:
                print("[tbh] Aguardando save em AppData\\LocalLow\\TesseractStudio\\TaskbarHero\\...")
                time.sleep(10)
                continue
            print(f"[tbh] Save encontrado: {save_path}")

        try:
            mtime = save_path.stat().st_mtime
        except FileNotFoundError:
            save_path = None
            continue

        if mtime == last_mtime:
            time.sleep(POLL_INTERVAL)
            continue

        try:
            psd = decrypt_save(save_path)
        except Exception as e:
            print(f"[tbh] Erro ao descriptografar: {e}")
            time.sleep(POLL_INTERVAL)
            continue

        snap = _snapshot(psd)
        now = time.time()

        with _lock:
            prev_last_seen = _state["last_seen"]
            session_start = _state["session_start"]
            prev_psd = _state["prev_psd"]

            # session gap detection
            if prev_last_seen > 0 and (now - prev_last_seen) > SESSION_GAP:
                if session_start is not None and prev_psd is not None:
                    end_snap = _snapshot(prev_psd)
                    _write_session(session_start, end_snap)
                    print(f"[tbh] Sessao encerrada salva em {SESSIONS_FILE}")
                _state["session_start"] = snap

            if _state["session_start"] is None:
                _state["session_start"] = snap

            _state["prev_psd"] = _state["psd"]
            _state["psd"] = psd
            _state["mtime"] = mtime
            _state["clears"] = snap["clears"]
            _state["last_seen"] = now

        _append_snapshot(snap)
        common = psd.get("commonSaveData", {})
        print(
            f"[tbh] {_ts_now()} — stage {common.get('currentStageKey', '?')}"
            f" · clears {snap['clears']:,} · gold {snap['gold']:,}"
        )
        last_mtime = mtime
        time.sleep(POLL_INTERVAL)

# ── HTTP handler ──────────────────────────────────────────────────────────────

SERVE_DIR = pathlib.Path(__file__).parent
CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
}


def _session_delta(psd, start):
    cur = _snapshot(psd)
    delta_clears = max(0, cur["clears"] - start["clears"])
    delta_gold = max(0, cur["gold"] - start["gold"])
    delta_pt = max(0, cur["play_time"] - start["play_time"])
    return {
        "start_ts": start["ts"],
        "start_gold": start["gold"],
        "start_clears": start["clears"],
        "start_play_time": start["play_time"],
        "current_gold": cur["gold"],
        "current_clears": cur["clears"],
        "current_play_time": cur["play_time"],
        "delta_gold": delta_gold,
        "delta_clears": delta_clears,
        "delta_play_time": delta_pt,
        "approx_gold_per_run": (delta_gold // delta_clears) if delta_clears > 0 else 0,
        "approx_sec_per_run": int(delta_pt / delta_clears) if delta_clears > 0 else 0,
    }


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # suppress default access log

    def do_OPTIONS(self):
        self._send(204, b"", "text/plain")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/health":
            self._json({"ok": True, "version": "1"})

        elif path == "/mtime":
            with _lock:
                self._json({"mtime": _state["mtime"], "clears": _state["clears"]})

        elif path == "/psd":
            with _lock:
                psd = _state["psd"]
            if psd is None:
                self._send(503, b'{"error":"save not loaded yet"}', "application/json")
            else:
                self._json(psd)

        elif path == "/session":
            with _lock:
                psd = _state["psd"]
                start = _state["session_start"]
            if psd is None or start is None:
                self._json({})
            else:
                self._json(_session_delta(psd, start))

        elif path == "/snapshots":
            self._json(_read_jsonl(SNAPSHOTS_FILE, tail=500))

        elif path == "/sessions":
            self._json(_read_jsonl(SESSIONS_FILE, tail=200))

        elif path == "/steam-price":
            name = query.get("name", [None])[0]
            if not name:
                self._send(400, b'{"error":"name required"}', "application/json")
            else:
                self._json(_fetch_steam_price(name))

        else:
            # serve static files from tbh-copilot/
            rel = path.lstrip("/") or "dashboard.html"
            file_path = SERVE_DIR / rel
            if file_path.is_dir():
                file_path = file_path / "index.html"
            if not file_path.exists() or not file_path.is_file():
                self._send(404, b"Not found", "text/plain")
                return
            # basic path traversal guard
            try:
                file_path.relative_to(SERVE_DIR)
            except ValueError:
                self._send(403, b"Forbidden", "text/plain")
                return
            mime = mimetypes.guess_type(str(file_path))[0] or "application/octet-stream"
            self._send(200, file_path.read_bytes(), mime)

    def _json(self, data):
        body = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        self._send(200, body, "application/json")

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in CORS_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

# ── Main ──────────────────────────────────────────────────────────────────────

def _port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def main():
    if not _port_free(PORT):
        print(f"[tbh] ERRO: porta {PORT} ja esta em uso. Outro servidor esta rodando?")
        sys.exit(1)

    watcher = threading.Thread(target=_watch_loop, daemon=True, name="SaveWatcher")
    watcher.start()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"[tbh] TBH Copilot em http://localhost:{PORT}")
    print(f"[tbh] Historico em: {DATA_DIR}")
    print(f"[tbh] Ctrl+C para parar\n")

    try:
        import webbrowser
        webbrowser.open(f"http://localhost:{PORT}")
    except Exception:
        pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[tbh] Encerrado.")


if __name__ == "__main__":
    main()
