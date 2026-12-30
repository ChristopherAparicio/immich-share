#!/usr/bin/env python3
"""photo-share-monitor — console and telemetry for immich-share.

- Serves a console to create, list, and close shares and view album statistics.
- Continuously ingests the Caddy access log over the tunnel into local SQLite,
  retaining opens, downloads, and unique visitors after a share expires.
  Client addresses are hashed for privacy.
- Exposes /devhub for dashboards and infrastructure alerts.
Actions call the immich-share CLI without shell=True. Tailnet only.

Importing this module has no side effects: configuration, storage and the
listening socket are created by ``main()`` (or ``load_settings()`` +
``activate()`` in tests).
"""

from __future__ import annotations  # Compatibility with the Mac mini system Python 3.9.

import base64
import configparser
import hashlib
import hmac
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

PORT = 9097
ROOT = Path(__file__).resolve().parents[1]
CLI = str(ROOT / "immich-share")
TTL_RE = re.compile(r"^\d+[hdj]$")
INGEST_EVERY = 45
# Telemetry older than this is reported as stale rather than trusted.
STALE_AFTER = 3 * INGEST_EVERY
LOCKOUT_FAILURES = 10
LOCKOUT_WINDOW = 300
LOG_REPEAT_EVERY = 300
MAX_BODY = 65536


def _load_cli_module():
    """Import the CLI as a module so its config, secret and Immich code is reused."""
    loader = importlib.machinery.SourceFileLoader("immich_share_cli", CLI)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


cli = _load_cli_module()
KEY_RE = cli.KEY_RE
UUID_RE = cli.UUID_RE

# Runtime settings, populated by activate(); None until then.
S: SimpleNamespace | None = None

_dblock = threading.Lock()
_auth_lock = threading.Lock()
_auth_failures: dict[str, list[tuple[float, bytes]]] = {}
_log_lock = threading.Lock()
_log_last: dict[str, float] = {}
_log_suppressed: dict[str, int] = {}


# ─── Logging (stderr, rate limited per category) ──────────────────


def log(kind, message, every=LOG_REPEAT_EVERY):
    """Write one line to stderr, repeating a category at most once per ``every`` s."""
    now = time.monotonic()
    with _log_lock:
        last = _log_last.get(kind)
        if last is not None and now - last < every:
            _log_suppressed[kind] = _log_suppressed.get(kind, 0) + 1
            return False
        suppressed = _log_suppressed.pop(kind, 0)
        _log_last[kind] = now
    suffix = f" ({suppressed} similar messages suppressed)" if suppressed else ""
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(
        f"{stamp} [photo-share-monitor] {kind}: {message}{suffix}",
        file=sys.stderr,
        flush=True,
    )
    return True


def _exc_summary(exc):
    return f"{type(exc).__name__}: {str(exc)[:200]}"


# ─── Settings ─────────────────────────────────────────────────────

# Same shape cli.Edge accepts: an SSH alias or user@host (bracketed IPv6 allowed).
_SSH_TARGET_RE = re.compile(r"(?:[A-Za-z0-9_.-]+@)?(?:[A-Za-z0-9_.-]+|\[[0-9A-Fa-f:]+\])")


def _ssh_target(cfg):
    """The [vps] ssh target the monitor polls.

    Only this key is needed here; constructing cli.Edge would also demand the
    caddy_*_cmd and [nas] forward_*_cmd keys that a monitor-only host may omit.
    """
    try:
        target = cfg["vps"]["ssh"].strip()
    except KeyError as exc:
        raise RuntimeError("[vps] ssh is required") from exc
    if not _SSH_TARGET_RE.fullmatch(target):
        raise RuntimeError("invalid [vps] ssh target; use an SSH alias or user@host")
    return target


def load_settings(config_path=None, environ=None):
    """Parse and validate configuration without touching the filesystem otherwise.

    Raises RuntimeError for monitor-specific problems and SystemExit (via the
    CLI's die()) for problems the CLI itself would refuse.
    """
    environ = os.environ if environ is None else environ
    cfg = cli.load_config(config_path)
    immich = cli.Immich(cfg)
    vps_ssh = _ssh_target(cfg)

    # Tailnet-only bind. The safe default is 127.0.0.1; use the tailnet address
    # to access the console from another device. Never use a wildcard.
    bind = environ.get("PHOTO_SHARE_BIND") or cfg.get(
        "monitor", "bind", fallback="127.0.0.1"
    )
    bind = bind.strip()
    if not bind:
        raise RuntimeError("[monitor] bind must not be empty")
    try:
        bind_addr = ipaddress.ip_address(bind.strip("[]"))
    except ValueError:
        bind_addr = None
    if bind == "*" or (bind_addr is not None and bind_addr.is_unspecified):
        raise RuntimeError("wildcard monitor binds are forbidden")
    if bind_addr is not None:
        bind = str(bind_addr)
    bind_is_loopback = cli._loopback_host(bind)

    # DNS rebinding defense: accept only these Host values. A browser cannot
    # forge Host, so a malicious page rebound to localhost or the tailnet address
    # is rejected. Add a tailnet hostname to [monitor] allowed_hosts when needed.
    extra_hosts = {
        h.strip().lower()
        for h in cfg.get("monitor", "allowed_hosts", fallback="").split(",")
        if h.strip()
    }
    allowed_hosts = {"127.0.0.1", "localhost", "::1", bind.lower()} | extra_hosts

    user = cfg.get("monitor", "username", fallback="immich-share")
    password_path = cfg.get("monitor", "password_file", fallback="").strip()
    if not password_path:
        raise RuntimeError(
            "the monitor requires [monitor] password_file, including on loopback"
        )
    password = cli.read_private_secret(
        Path(password_path).expanduser(), "monitor password"
    )
    if len(password) < 16:
        raise RuntimeError("monitor password must contain at least 16 characters")
    if not bind_is_loopback and not cfg.getboolean(
        "monitor", "allow_http_over_private_tunnel", fallback=False
    ):
        raise RuntimeError(
            "a non-loopback monitor bind requires explicit confirmation of an encrypted private tunnel"
        )
    retention_days = cfg.getint("monitor", "telemetry_retention_days", fallback=90)
    if not 1 <= retention_days <= 3650:
        raise RuntimeError("telemetry_retention_days must be between 1 and 3650")
    expected_peers = cfg.getint("controller", "expected_wireguard_peers", fallback=2)
    if not 1 <= expected_peers <= 64:
        raise RuntimeError("expected_wireguard_peers must be between 1 and 64")

    data_dir = Path.home() / "photo-share-monitor"
    return SimpleNamespace(
        cfg=cfg,
        immich=immich,
        vps_ssh=vps_ssh,
        bind=bind,
        port=int(environ.get("PHOTO_SHARE_PORT") or PORT),
        allowed_hosts=allowed_hosts,
        user=user,
        password=password,
        retention_days=retention_days,
        expected_peers=expected_peers,
        data_dir=data_dir,
        db=data_dir / "telemetry.db",
        salt=None,
    )


def _salt_uninitialised(path):
    """True when no salt exists yet or a crashed first start left an empty file."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return True
    return stat.S_ISREG(info.st_mode) and info.st_size == 0


def _load_salt(path):
    """Create the client-address hashing salt privately once; never share it.

    The salt is written to a private sibling file, fsynced and renamed into
    place, so a crash can never leave a permanently empty ``ip.salt`` behind.
    """
    if _salt_uninitialised(path):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        try:
            fd = os.open(tmp, flags, 0o600)
        except FileExistsError:
            # Leftover of an earlier crash under a recycled pid: it holds no
            # secret anyone depends on, so start over.
            os.unlink(tmp)
            fd = os.open(tmp, flags, 0o600)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(secrets.token_hex(16))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    return cli.read_private_secret(path, "telemetry salt")


def activate(settings):
    """Install settings globally and prepare private storage."""
    global S
    settings.data_dir.mkdir(exist_ok=True, mode=0o700)
    settings.data_dir.chmod(0o700)
    settings.salt = _load_salt(settings.data_dir / "ip.salt")
    S = settings
    _init_db()
    return settings


# ─── SQLite ───────────────────────────────────────────────────────


def _db():
    c = sqlite3.connect(S.db, timeout=10)
    c.row_factory = sqlite3.Row
    return c


@contextmanager
def _conn():
    """Serialized connection that commits on success and always closes."""
    with _dblock:
        c = _db()
        try:
            with c:
                yield c
        finally:
            c.close()


def _init_db():
    with _conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS shares(
            key TEXT PRIMARY KEY, album TEXT, for_label TEXT,
            first_seen REAL, last_seen REAL);
        CREATE TABLE IF NOT EXISTS events(
            ts REAL, key TEXT, ip_hash TEXT, action TEXT, status INTEGER);
        CREATE INDEX IF NOT EXISTS ix_events_key ON events(key);
        CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
        CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
        """)
    S.db.chmod(0o600)


def _purge_old_events():
    cutoff = time.time() - S.retention_days * 86400
    with _conn() as c:
        c.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        # A share row is history for its events; drop it only once none remain.
        c.execute(
            "DELETE FROM shares WHERE last_seen < ? "
            "AND key NOT IN (SELECT DISTINCT key FROM events)",
            (cutoff,),
        )


def _meta_get(k, default=None):
    with _conn() as c:
        r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r["v"] if r else default


def _meta_rows(c, keys):
    """Several meta values in one query, as a dict (missing keys are absent)."""
    marks = ",".join("?" * len(keys))
    return {
        r["k"]: r["v"]
        for r in c.execute(f"SELECT k, v FROM meta WHERE k IN ({marks})", tuple(keys))
    }


def _meta_put(c, k, v):
    c.execute(
        "INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=?",
        (k, str(v), str(v)),
    )


def _meta_set(k, v):
    with _conn() as c:
        _meta_put(c, k, v)


def _iphash(ip):
    return hashlib.sha256(f"{S.salt}:{ip}".encode()).hexdigest()[:16]


# ─── Immich (through the CLI client) ──────────────────────────────


def _immich_shares():
    """Active links as shown by the console. May raise SystemExit via die()."""
    out, now = [], datetime.now(timezone.utc)
    links = S.immich.list_links()
    if not isinstance(links, list):
        # A failed poll must not discard the only copy of an invitation.
        raise ValueError("invalid Immich share list")
    for link in links:
        exp = link.get("expiresAt")
        expd = datetime.fromisoformat(exp.replace("Z", "+00:00")) if exp else None
        if expd is not None and expd <= now:
            continue
        key = link.get("key", "")
        if not isinstance(key, str) or not KEY_RE.match(key):
            continue
        out.append(
            {
                "key": key,
                "ref": _share_ref(key)[:8].upper(),
                "allowDownload": link.get("allowDownload"),
                "for": link.get("description") or "",
                "album": (link.get("album") or {}).get("albumName", ""),
                "expires_in": _time_left(expd - now) if expd else "∞",
            }
        )
    return out


def _albums():
    albums = S.immich.list_albums()
    rows = []
    for album in albums:
        if not isinstance(album, dict):
            continue
        album_id = str(album.get("id", ""))
        if not UUID_RE.fullmatch(album_id):
            continue
        rows.append(
            (str(album.get("albumName", "")), album.get("assetCount"), album_id)
        )
    return sorted(rows)


def _preview_request(path, body=None):
    """Optional Immich data, with redirects refused and no upstream error body logged."""
    req = urllib.request.Request(
        S.immich.url + "/api" + path,
        headers={"x-api-key": S.immich.api_key, "Content-Type": "application/json"},
        data=json.dumps(body).encode() if body is not None else None,
    )
    try:
        with cli.HTTP_OPENER.open(req, timeout=5) as response:
            if body is not None:
                total = json.loads(response.read(4096)).get("total")
                return total if type(total) is int and total >= 0 else None
            mime = response.headers.get_content_type()
            if mime not in {"image/jpeg", "image/png", "image/webp", "image/avif"}:
                return None
            limit = 4 * 1024 * 1024
            image = response.read(limit + 1)
            if image and len(image) <= limit:
                return f"data:{mime};base64," + base64.b64encode(image).decode("ascii")
    except (OSError, ValueError, AttributeError, HTTPException):
        pass
    return None


def _album_preview(album_id):
    # Only the thumbnail selected by Immich for an owned album is addressable.
    album = next((a for a in S.immich.list_albums() if a.get("id") == album_id), None)
    if not album:
        return None
    preview = {}
    cover = album.get("albumThumbnailAssetId")
    if isinstance(cover, str) and UUID_RE.fullmatch(cover):
        preview["cover"] = _preview_request(f"/assets/{cover}/thumbnail?size=preview")
    total = album.get("assetCount")
    if type(total) is int and total >= 0:
        preview["total"] = total
        counts = {}
        for kind in ("IMAGE", "VIDEO"):
            count = _preview_request("/search/statistics", {"albumIds": [album_id], "type": kind})
            if count is None:
                break
            counts[kind] = count
        # Older servers may ignore filters. Never report a partial or global count.
        if len(counts) == 2 and sum(counts.values()) == total:
            preview.update(photos=counts["IMAGE"], videos=counts["VIDEO"])
    return preview


def _time_left(td):
    """Round up the last displayed unit so a fresh seven-day share reads 7 d."""
    minutes = -(-td // timedelta(minutes=1))
    if minutes < 60:
        return f"{minutes} min"
    if minutes < 1440:
        hours, remainder = divmod(minutes, 60)
        return f"{hours} h" + (f" {remainder} min" if remainder else "")
    days, hours = divmod((minutes + 59) // 60, 24)
    return f"{days} d" + (f" {hours} h" if hours else "")


def _human_delta(td):
    s = int(td.total_seconds())
    if s < 3600:
        return f"{s // 60} min"
    if s < 86400:
        return f"{s // 3600} h"
    return f"{s // 86400} d"


# Actual IPP routes observed on 2026-08-25: the size segment conveys intent.
_SIZE_ACTION = {"thumbnail": "thumb", "preview": "view", "original": "download"}
_LOG_ACTIONS = {"gallery", "view", "download", "thumb"}


def _share_ref(key):
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _classify(method, uri):
    """Return (key, action): thumbnail=navigation, preview=view, original=download."""
    u = uri.split("?")[0]
    m = re.match(
        r"^/share/(?:photo|video)/([A-Za-z0-9_-]{8,})/[0-9a-fA-F-]+/(thumbnail|preview|original)$",
        u,
    )
    if m:
        return m.group(1), _SIZE_ACTION[m.group(2)]
    m = re.match(r"^/(?:share|s)/([A-Za-z0-9_-]{8,})/?$", u)
    if m:
        return m.group(1), "gallery"
    return None, None


# ─── Caddy log ingestion into SQLite ──────────────────────────────


def _vps_fetch():
    """Use one SSH call to retrieve WireGuard handshakes and the Caddy log tail."""
    p = subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ConnectTimeout=6",
            S.vps_ssh,
            "sudo -n wg show wg0 latest-handshakes; echo '==='; "
            "docker exec caddy tail -n 8000 /data/access.log 2>/dev/null",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if p.returncode != 0:
        raise RuntimeError(
            f"ssh exit {p.returncode}: {(p.stderr or '').strip()[:200] or 'no output'}"
        )
    wg, sep, log_tail = p.stdout.partition("===\n")
    if not sep:
        raise RuntimeError("unexpected remote output (missing separator)")
    return wg, log_tail


def _count_peers(wg, now):
    peers = 0
    for ln in wg.strip().splitlines():
        stamp = ln.split("\t")[-1]
        if stamp.isdigit() and now - int(stamp) < 300:
            peers += 1
    return peers


def _ingest_once():
    try:
        wg, log_tail = _vps_fetch()
    except (subprocess.SubprocessError, OSError, RuntimeError) as exc:
        log("ingest", f"VPS telemetry fetch failed: {_exc_summary(exc)}")
        return False
    now = time.time()
    peers_up = _count_peers(wg, now)
    last_ts = float(_meta_get("last_event_ts", 0) or 0)
    # May raise SystemExit (die() in the CLI client); nothing is stamped then.
    shares = {s["key"]: s for s in _immich_shares()}
    share_refs = {_share_ref(key): key for key in shares}
    rows, maxts = [], last_ts
    for line in log_tail.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        ts = e.get("ts", 0)
        if not isinstance(ts, (int, float)) or ts <= last_ts:
            continue
        maxts = max(maxts, ts)
        req = e.get("request") or {}
        if not isinstance(req, dict):
            req = {}
        status = e.get("status")
        ip = _iphash(str(req.get("client_ip") or req.get("remote_ip") or "?"))
        if status == 429:  # Caddy rate limit; possible password brute force.
            rows.append((ts, "", ip, "ratelimit", 429))
            continue
        key = share_refs.get(e.get("share_ref"))
        action = e.get("share_action")
        if not key or action not in _LOG_ACTIONS:
            # Historical entries created before full URI redaction used the path.
            key, action = _classify(
                str(req.get("method", "")), str(req.get("uri", ""))
            )
        if not key or status not in (200, 206):
            continue
        rows.append((ts, key, ip, action, status))
    with _conn() as c:
        if rows:
            c.executemany(
                "INSERT INTO events(ts,key,ip_hash,action,status) VALUES(?,?,?,?,?)",
                rows,
            )
        # Upsert every cycle so album/recipient labels stay current even when
        # no visitor activity occurred.
        for k, s in shares.items():
            c.execute(
                """INSERT INTO shares(key,album,for_label,first_seen,last_seen)
                         VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET
                         album=excluded.album, for_label=excluded.for_label, last_seen=excluded.last_seen""",
                (k, s["album"], s["for"], now, now),
            )
        # Freshness is recorded in the same transaction as the data it vouches
        # for: a failed Immich half must never make the telemetry look fresh.
        _meta_put(c, "peers_up", peers_up)
        _meta_put(c, "last_ingest", int(now))
        if rows:
            _meta_put(c, "last_event_ts", maxts)
    return True


def _ingest_loop():
    while True:
        try:
            _ingest_once()
            last_purge = float(_meta_get("last_purge", 0) or 0)
            if time.time() - last_purge > 86400:
                _purge_old_events()
                _meta_set("last_purge", int(time.time()))
        except SystemExit as exc:
            # die() inside the CLI client (for example Immich unreachable).
            log("ingest", f"CLI helper aborted during ingest (exit {exc.code})")
        except Exception as exc:
            log("ingest", f"ingest cycle failed: {_exc_summary(exc)}")
        time.sleep(INGEST_EVERY)


# ─── Statistics queries ───────────────────────────────────────────


def _share_stats(c, keys):
    """Per-share counters for ``keys`` with a single GROUP BY (uses ix_events_key)."""
    stats = {k: {"opens": 0, "views": 0, "downloads": 0, "visitors": 0} for k in keys}
    if not stats:
        return stats
    marks = ",".join("?" * len(stats))
    rows = c.execute(
        f"""SELECT key,
        SUM(action='gallery') opens, SUM(action='view') views,
        SUM(action='download') downloads, COUNT(DISTINCT ip_hash) visitors
        FROM events WHERE key IN ({marks}) GROUP BY key""",
        tuple(stats),
    )
    for r in rows:
        stats[r["key"]] = {
            "opens": r["opens"] or 0,
            "views": r["views"] or 0,
            "downloads": r["downloads"] or 0,
            "visitors": r["visitors"] or 0,
        }
    return stats


def _console_snapshot(share_keys=()):
    """Telemetry, recent 429 count and per-share statistics from one connection."""
    with _conn() as c:
        meta = _meta_rows(c, ("last_ingest", "peers_up"))
        ratelimit = _ratelimit_15m(c)
        stats = _share_stats(c, share_keys)
    return _telemetry(meta=meta), ratelimit, stats


def _album_stats():
    with _conn() as c:
        rows = c.execute("""SELECT s.album album,
            COUNT(DISTINCT s.key) shares,
            SUM(e.action='gallery') opens,
            SUM(e.action='view') views,
            SUM(e.action='download') downloads,
            COUNT(DISTINCT e.ip_hash) visitors
            FROM shares s LEFT JOIN events e ON e.key=s.key
            GROUP BY s.album HAVING opens>0 OR downloads>0
            ORDER BY downloads DESC, opens DESC""").fetchall()
    return [
        {
            "album": r["album"],
            "shares": r["shares"],
            "opens": r["opens"] or 0,
            "views": r["views"] or 0,
            "downloads": r["downloads"] or 0,
            "visitors": r["visitors"] or 0,
        }
        for r in rows
    ]


def _telemetry(now=None, meta=None):
    """Tunnel telemetry with explicit freshness; peers are never assumed."""
    now = time.time() if now is None else now
    if meta is None:
        with _conn() as c:
            meta = _meta_rows(c, ("last_ingest", "peers_up"))
    last = meta.get("last_ingest")
    peers = meta.get("peers_up")
    result = {
        "status": "unknown",
        "peers": None,
        "expected_peers": S.expected_peers,
        "age": None,
        "stale_after": STALE_AFTER,
    }
    if last is None or peers is None:
        return result
    try:
        age = max(0, int(now - float(last)))
        peers_up = int(peers)
    except ValueError:
        return result
    result["age"] = age
    if age > STALE_AFTER:
        result["status"] = "stale"
        return result
    result["status"] = "ok"
    result["peers"] = peers_up
    return result


def _tunnel(tel=None):
    tel = _telemetry() if tel is None else tel
    if tel["status"] == "ok":
        return f"{tel['peers']}/{tel['expected_peers']}"
    if tel["status"] == "stale":
        return f"stale ({_human_delta(timedelta(seconds=tel['age']))})"
    return "unknown"


def _ratelimit_15m(c):
    """Caddy 429 responses recorded in the last 15 minutes."""
    r = c.execute(
        "SELECT COUNT(*) n FROM events WHERE action='ratelimit' AND ts>?",
        (time.time() - 900,),
    ).fetchone()
    return r["n"] or 0


# ─── HTML console ─────────────────────────────────────────────────

SCRIPT = r"""
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[<>&"']/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;',"'":'&#39;'}[c]));
const languageKey='immich-share.uiLanguage';
let fr=navigator.language.startsWith('fr');
try{
 const saved=localStorage.getItem(languageKey);
 if(saved==='fr'||saved==='en')fr=saved==='fr'
}catch{} // Storage may be disabled.
const t=(f,e)=>fr?f:e;
// Keep both translations for labels that change while a request is in flight.
const labels=new Map(Array.from(document.querySelectorAll('[data-en]'),n=>[n,[n.textContent,n.dataset.en]]));
function label(node,f,e=f){
 labels.set(node,[f,e]);
 node.textContent=t(f,e)
}
function translate(){
 document.documentElement.lang=t('fr','en');
 for(const [node,words] of labels)node.textContent=t(...words);
 const button=$('#uiLang');
 button.title=t('Passer en anglais','Switch to French');
 button.setAttribute('aria-label',button.title);
 $('#ttl').setAttribute('aria-label',t('Durée personnalisée','Custom duration'));
 $('#ttl').placeholder=t('12h / 7j','12h / 7d');
 $('#guests').setAttribute('aria-label',t('Destinataire','Recipient'));
 const prompt=$('#guests option[value=""]');
 if(prompt)prompt.text=t('Choisir une invitation','Choose an invitation')
}
translate();
function toast(m){
 const el=$('#toast');el.textContent=m;el.hidden=false;
 clearTimeout(el.timer);el.timer=setTimeout(()=>el.hidden=true,2400)
}
async function j(u,o){
 try{return await (await fetch(u,o)).json()}
 catch(e){return {error:t('Aucune réponse. Vérifie les partages actifs avant de réessayer.','No response. Check active shares before retrying.')}}
}
let albums=[];
async function previewAlbum(){
 const id=$('#album').value;
 const [name,count]=albums.find(a=>a[2]===id);
 const image=$('#cover');
 image.hidden=true;image.removeAttribute('src');
 $('#albumTitle').textContent=name;
 label($('#counts'),count==null?'':count+' éléments',count==null?'':count+' items');
 const data=await j('/albums/'+encodeURIComponent(id)+'/preview');
 if($('#album').value!==id)return;
 if(data.cover){
   image.onload=()=>image.hidden=false;
   image.onerror=()=>image.hidden=true;
   image.src=data.cover;
 }
 if(data.photos!=null && data.videos!=null){
   const media=(n,label)=>n+' '+label+(n===1?'':'s');
   const counts=video=>media(data.photos,'photo')+'  ·  '+media(data.videos,video);
   label($('#counts'),counts('vidéo'),counts('video'))
 }
}
$('#album').onchange=previewAlbum;
async function loadAlbums(){
 const a=await j('/albums');
 if(!Array.isArray(a)||!a.length){
   label($('#failure'),a.error||'Aucun album disponible.',a.error||'No albums available.');return
 }
 $('#album').innerHTML=a.map(x=>`<option value="${esc(x[2])}">${esc(x[0])} · ${esc(x[1]??'?')}</option>`).join('');
 albums=a;previewAlbum();$('#create').disabled=false;
}
function pill(d){
 const x=d.telemetry||{};
 const ok=x.status==='ok'&&x.peers!=null&&x.peers>=x.expected_peers;
 $('#pill').classList.toggle('ok',ok&&!d.ratelimit_15m);
 $('#pilltxt').textContent=ok?t('Tunnel connecté','Tunnel connected'):t('Tunnel à vérifier','Check tunnel');
 $('#health').textContent='WireGuard '+(d.tunnel||'—')+' · '+(x.status||'—')+' · '+(d.ratelimit_15m??'—')+t(' limites atteintes / 15 min',' rate-limit hits / 15 min');
}
let shareRevision=0,lastShares,lastStats;
async function loadShares(){
 const revision=++shareRevision;
 const d=await j('/shares');
 if(revision!==shareRevision)return;
 lastShares=d;drawShares(d,true)
}
function drawShares(d,syncInvitations=false){
 pill(d);
 const box=$('#shares');
 if(d.error||!Array.isArray(d.shares)){
   box.textContent=d.error||t('Indisponible','Unavailable');$('#count').textContent='—';return
 }
 const duplicates=duplicateKeys(d.shares);
 // A language change may redraw an older list while a new share is being created.
 if(syncInvitations){
   const active=new Set(d.shares.map(s=>s.key));
   pruneInvitations(key=>!active.has(key));
   updateLabels(duplicates)
 }
 $('#count').textContent=d.shares.length;
 if(!d.shares.length){box.innerHTML=`<div class="empty">${t('Aucun partage actif.','No active shares.')}</div>`;return}
 const metrics=[['opens',t('Ouvertures','Opens')],['downloads',t('Téléchargements','Downloads')],['visitors',t('Visiteurs','Visitors')]];
 box.innerHTML=`<table><thead><tr><th>${t('Destinataire','Recipient')}</th><th>Album</th>
 ${metrics.map(([,label])=>`<th>${label}</th>`).join('')}<th>${t('Expire dans','Expires in')}</th><th></th></tr></thead><tbody>`+
 d.shares.map(s=>`<tr><td class="person"><strong>${esc(s.for||'—')}</strong>${duplicates.has(s.key)?`<small>#${esc(s.ref)}${s.allowDownload==null?'':' · '+accessLabel(s)}</small>`:''}</td><td class="albumName">${esc(s.album)}</td>
 ${metrics.map(([key,label])=>`<td class="metric"><span>${label}</span>${esc(s[key])}</td>`).join('')}
 <td class="expires"><span>${t('Expire dans','Expires in')} </span>${esc(fr?s.expires_in.replace(' d',' j'):s.expires_in)}</td>
 <td class="end"><button class="close" data-k="${esc(s.key)}">${t('Fermer','Close')}</button></td></tr>`).join('')+'</tbody></table>';
 box.querySelectorAll('.close').forEach((b,i)=>{
   const share=d.shares[i];
   b.onclick=()=>closeShare(share.key,guestLabel(share,duplicates))
 })
}
async function loadStats(){
 lastStats=await j('/stats');drawStats(lastStats)
}
function drawStats(a){
 const box=$('#stats');
 if(!Array.isArray(a)){box.textContent=a.error||t('Indisponible','Unavailable');return}
 if(!a.length){box.innerHTML=`<div class=empty>${t('Aucune activité enregistrée.','No activity recorded yet.')}</div>`;return}
 const metrics=[['shares',t('Partages','Shares')],['opens',t('Ouvertures','Opens')],['views',t('Vues','Photo views')],['downloads',t('Téléchargements','Downloads')],['visitors',t('Visiteurs','Visitors')]];
 box.innerHTML=`<table><thead><tr><th>Album</th>${metrics.map(([,label])=>`<th>${label}</th>`).join('')}</tr></thead><tbody>`+
 a.map(s=>`<tr><td class="albumName">${esc(s.album)}</td>${metrics.map(([key,label])=>`<td class="metric"><span>${label}</span>${esc(s[key])}</td>`).join('')}</tr>`).join('')+'</tbody></table>'
}
async function closeShare(k,label){
 if(!confirm(t('Fermer ce partage et désactiver son lien ?','Close this share and disable its link?')+'\n'+label))return;
 const d=await j('/shares/'+encodeURIComponent(k)+'/close',{method:'POST',headers:{'X-PS':'1'}});
 if(d.closed){
   pruneInvitations(key=>key===k);
 }
 toast(d.closed?t('Partage fermé','Share closed'):d.message||d.error);loadShares()
}
async function copyText(node){
 try{await navigator.clipboard.writeText(node.textContent);toast(t('Copié dans le presse-papiers','Copied to clipboard'))}
 catch(e){
   window.getSelection().selectAllChildren(node);
   toast(t('Texte sélectionné. Copie-le manuellement.','Text selected. Copy it manually.'))
 }
}
const invitations=new Map();
const guests=$('#guests');
function accessLabel(d){
 return d.allowDownload?t('Téléchargements autorisés','Downloads allowed'):t('Consultation seule','View only')
}
function guestName(d){return [d.for,d.album].filter(Boolean).join(' · ')||'—'}
function duplicateKeys(shares){
 const seen=new Map(),duplicates=new Set();
 for(const s of shares){
   const label=guestName(s).normalize().trim().replace(/\s+/g,' ').toLowerCase();
   if(seen.has(label)){duplicates.add(seen.get(label));duplicates.add(s.key)}
   seen.set(label,s.key)
 }
 return duplicates
}
function guestLabel(d,duplicates){
 return (duplicates.has(d.key)?'#'+d.ref+' · ':'')+guestName(d)
}
function updateLabels(duplicates){
 for(const option of guests.options){
   const d=invitations.get(option.value);
   if(!d)continue;
   const label=guestLabel(d,duplicates);
   if(option.text!==label)option.text=label
 }
}
let expiryTimer;
function scheduleExpiry(){
 clearTimeout(expiryTimer);
 let next=Infinity;
 for(const d of invitations.values())next=Math.min(next,Date.parse(d.expiresAt));
 if(Number.isFinite(next))expiryTimer=setTimeout(expireInvitations,Math.min(next-Date.now()+1,2147483647))
}
function expireInvitations(){
 pruneInvitations((key,d)=>Date.parse(d.expiresAt)<=Date.now());
 scheduleExpiry()
}
function pruneInvitations(remove){
 const selected=guests.value;
 const previousSize=invitations.size;
 for(const option of Array.from(guests.options)){
   const key=option.value;
   if(key&&remove(key,invitations.get(key))){
     invitations.delete(key);option.remove()
   }
 }
 if(previousSize===invitations.size)return;
 if(!invitations.size)guests.replaceChildren();
 else if(!selected||invitations.has(selected))return;
 else{
   // Never silently switch the copy buttons to another recipient.
   const prompt=new Option(t('Choisir une invitation','Choose an invitation'),'');
   prompt.disabled=true;guests.add(prompt,0);guests.value=''
 }
 $('#inactive').hidden=false;
 resetUnlock()
}
function showInvitation(name,d){
 // Ignore list responses which started before this share existed.
 shareRevision++;
 $('#inactive').hidden=true;
 guests.querySelector('option[value=""]')?.remove();
 invitations.set(d.key,{...d,for:name});
 guests.add(new Option('',d.key),0);
 guests.selectedIndex=0;
 updateLabels(duplicateKeys(invitations.values()));
 resetUnlock();scheduleExpiry()
}
let qrRevision=0;
function resetQR(){
 qrRevision++;
 $('#qrImage').hidden=true;$('#qrImage').removeAttribute('src');
 $('#downloadQR').hidden=true;$('#downloadQR').removeAttribute('href');
 $('#qrPassword').onclick=null
}
async function loadQR(d){
 const revision=qrRevision;
 const combined=$('#unlock').checked;
 const data={key:d.key};
 if(combined)data.password=d.password;
 label($('#qrStatus'),'Création du QR code…','Creating QR code…');
 $('#qrPassword').hidden=combined;
 $('#qrPassword').onclick=async()=>{
   try{await navigator.clipboard.writeText(d.password);toast(t('Mot de passe copié','Password copied'))}
   catch(e){$('#two').checked=true;render();$('#copyPassword').click()}
 };
 const result=await j('/shares/qr',{method:'POST',headers:{'Content-Type':'application/json','X-PS':'1'},body:JSON.stringify(data)});
 if(revision!==qrRevision)return;
 if(result.inactive){
   pruneInvitations(key=>key===d.key);
   loadShares();return
 }
 if(result.unavailable){
   label($('#qrStatus'),'Immich indisponible. Réessaie dans un instant.','Immich unavailable. Try again shortly.');return
 }
 if(!result.image){
   label($('#qrStatus'),'QR code indisponible. Vérifie qrencode ou copie le lien.','QR unavailable. Check qrencode or copy the link.');return
 }
 label($('#qrStatus'),'');
 $('#qrImage').src=result.image;$('#qrImage').hidden=false;
 $('#downloadQR').href=result.image;$('#downloadQR').hidden=false
}
function render(keepQR=false){
 if(!keepQR)resetQR();
 const qr=$('#qrMode').checked;
 const d=invitations.get(guests.value),one=$('#one').checked;
 $('#qrPanel').hidden=!d||!qr;$('#textPanel').hidden=!d||qr;
 $('#preview').classList.toggle('ready',invitations.size>0);
 $('#prepared').hidden=!invitations.size;
 $('#placeholder').hidden=!!invitations.size;
 $('#clear').hidden=!invitations.size;
 $('#access').textContent='';
 $('#modeHint').hidden=!d&&!!invitations.size;
 $('#second').hidden=one;
 $('#modeHint').textContent=one
  ?t('Toute personne qui reçoit le message peut ouvrir l’album.','Anyone with this message can open the album.')
  :t('Envoie le lien et le mot de passe par deux canaux différents.','Send the link and password through different channels.');
 $('#example').textContent=one?t('Lien et mot de passe réunis, prêts à coller dans WhatsApp.','Link and password together, ready to paste into WhatsApp.'):
 t('Deux textes à copier, par exemple pour WhatsApp et SMS.','Two messages to copy, for example for WhatsApp and SMS.');
 if(qr){
   $('#example').textContent=t('Crée un partage pour afficher et télécharger son QR code.','Create a share to display and download its QR code.');
   $('#modeHint').textContent=t('Le QR code est généré localement.','The QR code is generated locally.');
 }
 $('#text').replaceChildren();$('#secret').replaceChildren();
 $('#copyLink').onclick=null;$('#copyPassword').onclick=null;
 if(!d)return;
 $('#access').textContent=accessLabel(d);
 if(qr){
   const end=new Date(d.expiresAt).toLocaleString(fr?'fr-FR':'en-GB',{dateStyle:'medium',timeStyle:'short'});
   $('#access').textContent+=t(' · Expire le ',' · Expires ')+end;
   const combined=$('#unlock').checked;
   $('#modeHint').textContent=combined?
     t('Toute personne qui scanne ce code peut ouvrir l’album.','Anyone scanning this code can open the album.'):
     t('Ce QR code contient uniquement le lien. Transmets le mot de passe séparément.','This QR code contains only the link. Send the password separately.');
   if(!keepQR)loadQR(d);
   return
 }
 $('#text').lang=$('#secret').lang=d.lang;
 const url=document.createElement('span');url.className='url';url.textContent=d.link;
 const message=one?d.combinedInvitation:d.invitation;
 const at=message.indexOf(d.link);
 $('#text').replaceChildren(d.note?d.note+'\n\n':message.slice(0,at),url,message.slice(at+d.link.length));
 if(!one){
   const password=document.createElement('span');
   password.textContent=d.password;
   $('#secret').replaceChildren(d.passwordMessage.slice(0,-d.password.length),password);
   $('#copyPassword').onclick=()=>copyText(password)
 }
 $('#copyText').textContent=one?t('Copier le message complet','Copy complete message'):t('Copier le message 1','Copy message 1');
 $('#copyLink').onclick=()=>copyText(url)
}
$('#copyText').onclick=()=>copyText($('#text'));
$('#copySecret').onclick=()=>copyText($('#secret'));
function resetUnlock(){ $('#unlock').checked=false;render() }
guests.onchange=()=>{
 $('#inactive').hidden=true;
 guests.querySelector('option[value=""]')?.remove();
 resetUnlock()
};
$('#unlock').onchange=()=>render();
function notePlaceholder(){
 $('#note').placeholder=$('#lang').value==='fr'?'Salut ! Voici le lien vers l’album photo 📷':'Hi! Here’s the photo album 📷'
}
$('#lang').onchange=notePlaceholder;
notePlaceholder();
$('#modes').onchange=resetUnlock;
$('#clear').onclick=()=>{
 if(!confirm(t('Effacer les messages affichés ? Les liens restent actifs. Les mots de passe ne seront plus affichés.','Clear messages? Links stay active. Passwords cannot be retrieved again.')))return;
 $('#inactive').hidden=true;
 guests.replaceChildren();invitations.clear();scheduleExpiry();resetUnlock()
};
$('#duration').onchange=()=>{$('#custom').hidden=$('#duration').value!=='custom'};
$('#form').onsubmit=async event=>{
 event.preventDefault();
 const names=$('#for').value.split(',').map(s=>s.trim());
 const failure=$('#failure');label(failure,'');
 if(names.some(n=>n.length>80)||names.length>1&&(names.includes('')||new Set(names.map(n=>n.toLowerCase())).size!==names.length)){
   label(failure,'Utilise des noms différents de 80 caractères maximum, séparés par des virgules.','Use distinct names of up to 80 characters, separated by commas.');return
 }
 const note=$('#note').value.trim();
 const duration=$('#duration').value;
 const body={album:$('#album').value,ttl:duration==='custom'?$('#ttl').value.trim():duration,lang:$('#lang').value};
 if(!body.album){label(failure,'Choisis un album.','Choose an album first.');return}
 if(!/^[1-9][0-9]*[hdj]$/.test(body.ttl)){label(failure,'Indique une durée, par exemple 12h ou 7j.','Enter a duration such as 12h or 7d.');return}
 if($('#downloads').value!=='default')body.allowDownload=$('#downloads').value==='on';
 const b=$('#create span');$('#album').disabled=true;$('#fields').disabled=true;$('#clear').disabled=true;
 try{
   for(const [i,name] of names.entries()){
     const progress=(i+1)+' / '+names.length;
     label(b,'Création '+progress,'Creating '+progress);
     const d=await j('/shares/open',{method:'POST',headers:{'Content-Type':'application/json','X-PS':'1'},body:JSON.stringify({...body,for:name})});
     if(!d.invitation){
       const reason=text=>(name?name+' — ':'')+(d.message||d.error||text);
       label(failure,reason('Vérifie les partages actifs.'),reason('Check active shares.'));
       $('#for').value=names.slice(i).join(', ');return
     }
     showInvitation(name,{...d,note,lang:body.lang})
   }
   $('#for').value='';$('#note').value='';
   if(matchMedia('(max-width: 800px)').matches)$('#preview').scrollIntoView({block:'start'})
 }finally{$('#album').disabled=false;$('#fields').disabled=false;$('#clear').disabled=false;label(b,'Créer le partage','Create share');loadShares()}
};
function tab(stats){
 $('#sharing').hidden=stats;$('#activity').hidden=!stats;
 $('#shareTab').setAttribute('aria-pressed',!stats);$('#statsTab').setAttribute('aria-pressed',stats);
 if(stats)loadStats()
}
$('#shareTab').onclick=()=>tab(false);
$('#statsTab').onclick=()=>tab(true);
function refresh(){loadShares();if(!$('#activity').hidden)loadStats()}
// Timers can be suspended while the tab is in the background.
document.addEventListener('visibilitychange',()=>{
 if(!document.hidden){expireInvitations();refresh()}
});
$('#preview').addEventListener('click',event=>{
 const d=invitations.get(guests.value);
 if(d&&Date.parse(d.expiresAt)<=Date.now()){
   event.preventDefault();event.stopPropagation();expireInvitations()
 }
},true);
$('#uiLang').onclick=()=>{
 fr=!fr;
 translate();
 try{localStorage.setItem(languageKey,document.documentElement.lang)}catch{}
 $('#toast').hidden=true;
 if(lastShares)drawShares(lastShares);
 if(lastStats)drawStats(lastStats);
 render(true)
};
render();loadAlbums();refresh();setInterval(refresh,15000);
"""

PAGE_TEMPLATE = r"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Immich Share</title>
<style>
:root{--ink:#17243f;--sub:#5b6982;--line:#dfe4ee;--bg:#f4f6fb;--blue:#354cdd;--pale:#edf1ff}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;color:var(--ink);background:var(--bg);font:15px/1.48 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{width:min(1080px,92%);margin:auto}
header{background:white;border-bottom:1px solid var(--line)}
.bar,.brand,nav,.line,.status summary,button{display:flex;align-items:center}
.bar{min-height:74px;gap:24px}
.bar nav{margin-left:26px}
.brand{font-size:21px;font-weight:720;letter-spacing:-.9px;white-space:nowrap;gap:10px}
.brand span{color:var(--blue)}
.brand svg{height:36px;width:36px}
nav{gap:26px;align-self:stretch}
button,select,input{font:inherit;color:inherit}
button,select,summary,.segment label{cursor:pointer}
button{border:none;background:none;justify-content:center;gap:8px;font-size:14px;font-weight:600;padding:0}
button:disabled,fieldset:disabled{opacity:.6;cursor:wait}
button:hover{color:var(--blue)}
button:focus-visible,summary:focus-visible,.segment input:focus-visible+span{outline:3px solid #8797fb;outline-offset:3px}
svg{display:block;flex-shrink:0}
nav button{height:100%;border-bottom:3px solid transparent;padding:4px 3px 0;color:var(--sub)}
nav [aria-pressed=true]{color:var(--blue);border-color:currentColor}
.status{position:relative;margin-left:auto}
#uiLang{height:36px;padding:0 10px;gap:7px;border:1px solid var(--line);border-radius:10px;font-size:13px}
#uiLang:hover{background:var(--pale)}
#uiLang svg{width:21px;border-radius:3px;box-shadow:0 0 0 1px #17243f12}
html[lang=fr] #uiLang .en,html[lang=en] #uiLang .fr{display:none}
summary{list-style:none}summary::-webkit-details-marker{display:none}
.status summary{gap:8px;font-size:13px;font-weight:550;color:var(--sub)}
.status summary:before{content:"";width:7px;height:7px;border-radius:50%;background:#df8722;box-shadow:0 0 0 4px #fff3df}
.status.ok summary:before{background:#12976b;box-shadow:0 0 0 4px #e2f7ef}
#health{position:absolute;z-index:2;right:0;top:32px;padding:12px 16px;font-size:13px;background:var(--ink);color:white;white-space:nowrap;border-radius:10px}
h1,h2,h3,p{margin:0}
main.wrap{padding:36px 0 60px}
h1{font-size:clamp(28px,3vw,36px);line-height:1.2;font-weight:700;letter-spacing:-1.35px;margin-bottom:24px}
h2{font-size:19px;letter-spacing:-.55px;line-height:1.35}
h3{font-size:17px;letter-spacing:-.3px}
.columns{display:grid;grid-template-columns:1.04fr 1fr;gap:24px;align-items:start}
.panel{min-width:0;background:white;box-shadow:0 3px 8px #16264504,0 1px 2px #16264504;border:1px solid var(--line);border-radius:20px;overflow:hidden}
.pad{padding:26px 28px}
fieldset{padding:0;margin:0;border:none;min-width:0}
#fields,.grid{display:grid;gap:20px}
.grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
#fields>div{min-width:0}
label:not(.segment label){display:block;font-weight:590;font-size:14px;letter-spacing:-.12px;margin-bottom:7px}
label small{color:var(--sub);font-weight:400;font-size:13px}
select,input:not([type=radio],[type=checkbox]){width:100%;border:1px solid #ced6e3;border-radius:11px;background:white;height:46px;padding:0 13px;font-size:15px;outline:none}
select{appearance:none;padding-right:32px;text-overflow:ellipsis}
select:focus,input:not([type=radio],[type=checkbox]):focus{border-color:var(--blue);box-shadow:0 0 0 3px var(--pale)}
.control{position:relative}
.control:after,.status summary:after{content:'';border:solid var(--sub);border-width:0 1.7px 1.7px 0;transform:rotate(45deg);width:6px;height:6px;pointer-events:none}
.control:after{position:absolute;right:18px;top:calc(50% - 5px)}
.status summary:after{margin:-3px 0 0 3px}
.icon{position:absolute;top:13px;left:14px;pointer-events:none;color:#687896}
.icon+select,.icon+input:not([type=radio],[type=checkbox]){padding-left:44px}
.hint,.empty,#access{font-size:13px;color:var(--sub);line-height:1.48}
.hint{margin-top:7px}
#failure{color:#ae3243;overflow-wrap:anywhere}
#failure:not(:empty),#custom{margin-top:10px}
.primary{min-height:48px;width:100%;border-radius:12px;color:white;background:var(--blue);font-size:15px;box-shadow:0 3px 6px #3445cd19}
.primary:hover{background:#263bc7;color:white}
#preview{scroll-margin:12px}

.line{justify-content:space-between;gap:10px}
.segment{display:grid;grid-template-columns:1.13fr 1.24fr 1fr;gap:4px;background:#eff2f8;padding:4px;border-radius:12px;margin:17px 0 14px}
.segment label{position:relative}
.segment input{position:absolute;opacity:0}
.segment span{display:flex;align-items:center;justify-content:center;gap:7px;min-height:37px;font-size:14px;font-weight:600;color:var(--sub);border-radius:9px}
.segment :checked+span{color:var(--blue);background:white;box-shadow:0 1px 4px #273a6524}
#placeholder{padding:15px 0 12px}
#placeholder h3{margin-bottom:5px}
#example{color:var(--sub);font-size:14px}
#modeHint{display:flex;align-items:start;gap:9px;color:#425471;background:#f3f6fc;padding:12px 14px;border-radius:11px;margin-top:14px;font-size:13px}
#modeHint:before{content:'i';border:1.5px solid;border-radius:50%;line-height:14px;min-width:14px;text-align:center;margin-top:1px;font-size:11px;font-weight:650}
#preview:has(#one:checked) #modeHint{background:#fff5e3;color:#875022}
#guests{font-weight:600;height:39px;font-size:14px}
#access{margin:5px 0 12px}
.bubble{padding:14px 16px;border:1px solid #dae2fe;background:#f2f5ff;border-radius:12px 12px 12px 3px;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.5;font-size:14px}
.url{color:#203ed6}
.actions{display:flex;gap:12px;align-items:center;margin-top:10px;flex-wrap:wrap}
.copy{color:white;background:var(--blue);border-radius:10px;padding:10px 14px;font-size:13px}
.copy:hover{background:#243ac5;color:white}
.quiet{color:var(--sub);font-size:13px;min-height:36px}
#second{margin-top:16px}
#secret{background:#f6f7fa;border-color:#e4e8f0}
#copySecret{background:var(--pale);color:var(--blue)}#copySecret:hover{background:#dce4ff}
.list{margin-top:24px}
.list h2{display:flex;align-items:center;gap:10px;padding:23px 26px 18px}
#count{background:var(--pale);color:var(--blue);padding:2px 9px;border-radius:12px;font-size:13px}
.empty{padding:16px 26px 28px}
table{width:100%;border-collapse:collapse;font-size:14px;text-align:left;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
th{font-size:12px;font-weight:550;color:var(--sub);background:#f8f9fc}
th,td{padding:12px 15px;border-top:1px solid #e8ebf3}
th:first-child,td:first-child{padding-left:26px}
td:last-child{padding-right:26px}
td.metric,th:nth-child(n+3),#stats th:nth-child(2){text-align:center}
.person small{display:block;color:var(--sub);margin-top:4px}
td.metric span,.expires span{display:none}
.expires{text-align:center;color:var(--sub);white-space:nowrap}
.close{color:#b03b51;font-size:13px;margin-left:auto;padding:7px 12px;border:1px solid var(--line);border-radius:9px}
.close:hover{background:#fff1f4;color:#952537}
#toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);background:var(--ink);color:white;box-shadow:0 4px 24px #17243f33;padding:12px 18px;border-radius:12px;width:max-content;max-width:95%;pointer-events:none}
@media(max-width:970px){
 .wrap{width:94%}.bar{gap:18px}.bar nav{margin-left:10px}.pad{padding:22px}.columns{gap:16px}th,td{padding:12px 8px}
}
@media(max-width:800px){
 .wrap{width:min(92%,560px)}.bar{flex-wrap:wrap;gap:0;min-height:0;padding-top:16px}
 .bar nav{margin-left:0}#uiLang{margin-left:16px;height:40px}
 .brand{font-size:19px;gap:7px}.brand svg{width:30px;height:30px}
 .status summary{font-size:12px}nav{width:100%;order:3;gap:20px;margin-top:5px;height:46px}
 main.wrap{padding-top:23px}h1{margin-bottom:16px}
 .columns{grid-template-columns:minmax(0,1fr)}.pad{padding:20px}.panel{border-radius:16px}
 #fields{gap:16px}.grid{gap:10px}.landscape{height:100px}
 select,input:not([type=radio],[type=checkbox]){font-size:16px}
 .segment span{font-size:13px;gap:5px}.list{margin-top:16px}
 .list h2{padding:19px 20px}
 table,tbody{display:block}thead{display:none}
 tr{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px 6px;padding:18px 20px;border-top:1px solid var(--line);align-items:center}
 td,td:first-child,td:last-child{padding:0;border:0}
 .person,.albumName{grid-column:1/-1}
 .person+.albumName{color:var(--sub);margin-top:-10px}
 td.metric,.expires{text-align:left;font-weight:600}
 td.metric span,.expires span{display:block;font-size:11px;color:var(--sub);font-weight:450}
 .expires{grid-column:span 2}.close{min-height:40px}
}
@media(max-width:460px){
 .bar{display:grid;grid-template-columns:1fr auto}
 #uiLang{grid-area:1/2;justify-self:end}
 .status{grid-area:2/2}
 #health{max-width:90vw;white-space:normal;width:max-content}
}
@media(max-width:360px){.grid{grid-template-columns:1fr}nav{gap:12px}}
@media(max-width:390px){.pad{padding:16px}.segment svg{display:none}.grid label{font-size:13px}.status summary:after{display:none}}

main.wrap{padding-top:22px}
.hero{position:relative;isolation:isolate;display:flex;align-items:end;justify-content:space-between;gap:18px;min-height:235px;overflow:hidden;padding:32px;margin-bottom:22px;border-radius:22px;color:white;background:#34466c}
.hero:after,.landscape,#cover{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;object-position:center 55%;z-index:-2}
.hero:after{content:"";z-index:-1;background:linear-gradient(0deg,#071532dd,transparent 75%),linear-gradient(90deg,#09173c55,transparent 75%)}
.caption{min-width:0;text-shadow:0 1px 5px #09173555}
.caption label{font-size:12px;letter-spacing:1.3px;text-transform:uppercase;opacity:.9}
#albumTitle{margin:0 0 6px;overflow-wrap:anywhere;font-weight:650}
#counts{font-size:14px;font-weight:550}
.picker{position:relative;flex-shrink:0;display:flex;align-items:center;gap:10px;border:1px solid #ffffff99;background:#0d183c55;backdrop-filter:blur(12px);padding:11px 16px;border-radius:12px;font-size:14px;font-weight:600}
.picker select{position:absolute;inset:0;opacity:0;height:100%}
.picker:focus-within{outline:3px solid white;outline-offset:3px}
#fields{gap:16px}
textarea{width:100%;display:block;resize:vertical;min-height:70px;font:inherit;color:inherit;padding:12px 14px;border:1px solid #ced6e3;border-radius:11px}
textarea:focus{outline:2px solid var(--blue)}
#qrBox{background:white;border:1px solid var(--line);border-radius:14px;min-height:206px;display:grid;place-items:center;padding:8px;margin:12px 0}
#qrImage{width:202px;max-width:100%;image-rendering:pixelated}
#qrStatus{color:var(--sub);max-width:270px;text-align:center}
#qrPanel .qrChoice{display:flex;gap:8px;align-items:center;cursor:pointer;margin:14px 0}
#unlock{accent-color:var(--blue);width:17px;height:17px;cursor:pointer;margin:0}
#downloadQR{text-decoration:none;line-height:20px}
#preview:has(#qrMode:checked):has(#unlock:checked) #modeHint{background:#fff5e3;color:#875022}
#placeholder{border:1px dashed #cbd4e4;border-radius:14px;background:#fafbff;padding:28px 20px;text-align:center}
#placeholder h3{margin-bottom:10px}
@media(max-width:1020px){.segment svg{display:none}.segment span{font-size:13px}}
@media(max-width:800px){
 .hero{min-height:215px;padding:18px;margin-bottom:16px;flex-direction:column-reverse;align-items:stretch}
 .picker{align-self:flex-end;background:#0b153a80;padding:9px 13px;font-size:13px}
 main.wrap{padding-top:14px}.caption label{font-size:10px}
 #counts{font-size:13px}.segment span{font-size:12px;line-height:1.1;text-align:center}
 textarea{font-size:16px}
}
</style></head>
<body>
<header><div class="wrap bar">
<div class="brand"><svg viewBox="0 0 36 36" aria-hidden="true"><rect width="36" height="36" rx="11" fill="#354cdd"/><rect x="11" y="7" width="17" height="19" rx="3" transform="rotate(12 19 16)" fill="#a2c2ff"/><rect x="7" y="10" width="18" height="18" rx="4" fill="white"/><circle cx="12" cy="15" r="2" fill="#f3a43e"/><path d="M9 24l4-5 3 3 4-6 3 5v4H9Z" fill="#354cdd"/></svg>
<div>Immich <span>Share</span></div></div>
<nav><button id="shareTab" aria-pressed="true" data-en="Sharing">Partages</button><button id="statsTab" aria-pressed="false" data-en="Statistics">Statistiques</button></nav>
<details class="status" id="pill"><summary><span id="pilltxt">WireGuard</span></summary><div id="health"></div></details>
<button id="uiLang" type="button" aria-label="Passer en anglais">
<svg class="fr" viewBox="0 0 24 16" aria-hidden="true"><path fill="#002395" d="M0 0h8v16H0z"/><path fill="#fff" d="M8 0h8v16H8z"/><path fill="#ed2939" d="M16 0h8v16h-8z"/></svg>
<svg class="en" viewBox="0 0 24 16" aria-hidden="true"><rect width="24" height="16" fill="#012169"/><path stroke="#fff" stroke-width="3.5" d="m0 0 24 16M0 16 24 0"/><path stroke="#c8102e" stroke-width="1.5" d="m0 0 24 16M0 16 24 0"/><path stroke="#fff" stroke-width="6" d="M12 0v16M0 8h24"/><path stroke="#c8102e" stroke-width="3.5" d="M12 0v16M0 8h24"/></svg>
<span data-en="EN">FR</span>
</button>
</div></header>
<main class="wrap">
<section id="sharing">
<div class="hero">
<svg class="landscape" viewBox="0 0 640 168" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
<defs>
<linearGradient id="sky" x2="0" y2="1"><stop stop-color="#b2c9ff"/><stop offset=".7" stop-color="#ffe2c5"/></linearGradient>
<linearGradient id="water" x2="0" y2="1"><stop stop-color="#b6def9"/><stop offset="1" stop-color="#6f9ded"/></linearGradient>
<path id="pine" d="M0 0l-5 15 3-1-6 10 4-1-7 11 10-2v7h2v-7l10 2-7-11 4 1-6-10 3 1Z"/>
</defs>
<rect width="640" height="168" fill="url(#sky)"/>
<circle cx="426" cy="69" r="36" fill="#fff5c3"/>
<path fill="#fff2e4" opacity=".8" d="M0 36h70q20-18 37-3 23-5 42 5H0M449 28h45q14-18 30-7 15-1 26 6h31l-4 3H456"/>
<path fill="#b5abe7" d="M0 87l97-25 41 13 43-20 21 5 38-15 35 18 42-15 67 37 26-10 30 4 52-28 60 15 88-38v130H0"/>
<path fill="#8294dd" d="M0 68l90-17 68 23 62-48 59 42 24-9 47 28 88 26 42-54 21 1 36-33 26 16 24-4 53 24v93H0"/>
<path fill="#f3f5ff" d="M179 58l41-32 44 31-31-12 5 10-22-15-13 12 4-10zm327 0 31-31 26 16-17-2 6 9-17-12-5 9-4-3Z"/>
<path fill="#536fc5" d="M0 85l64-12 43 7 28-14 92 33 73-25 79 32 41 2 52-30 20-6 51-18 97 24v78H0"/>
<path fill="#304e9a" d="M0 50l57 11 120 48 46 8 37 9H0M640 41l-78 27-102 44-77 15h257"/>
<path fill="url(#water)" d="M0 120h640v48H0Z"/>
<path fill="#f8eee0" d="M310 128h98l-50 2zm34 7h64l-12 2zm-66 16h111l-43 2zm-75-11h97l-40 1z"/>
<path fill="#203972" d="M0 62l83 37 79 22 85 10-92 3-85 20L0 162M640 66l-87 30-60 24-63 7 130 7 80 20"/>
<g fill="#132c64">
<use href="#pine" transform="translate(48 46) scale(2.4)"/><use href="#pine" transform="translate(86 75) scale(1.7)"/>
<use href="#pine" transform="translate(114 95)"/><use href="#pine" transform="translate(580 65) scale(2.25)"/>
<use href="#pine" transform="translate(611 42) scale(3)"/><use href="#pine" transform="translate(548 85) scale(1.5)"/>
<path d="M0 93l58 20 85 39 45 16H0m640-53-85 24-120 29h205"/>
</g>
<path d="M293 27q6-1 10 4 4-5 10-4m-1 13q4-1 8 3 3-4 8-3" stroke="#304674" stroke-width="2" fill="none" stroke-linecap="round"/>
</svg>
<img id="cover" alt="" hidden>
<div class="caption">
<label for="album" data-en="Selected album">Album sélectionné</label>
<h1 id="albumTitle" dir="auto">…</h1>
<p id="counts"></p>
</div>
<div class="picker"><span data-en="Change album">Changer d’album</span>
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m6 9 6 6 6-6"/></svg>
<select id="album"></select></div>
</div>
<div class="columns">
<form class="panel pad" id="form" autocomplete="off">
<fieldset id="fields">
<h2 data-en="Share settings">Options de partage</h2>
<div><label for="for"><span data-en="Recipients">Destinataires</span> <small data-en="(optional)">(facultatif)</small></label>
<div style="position:relative"><svg class="icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="10" cy="8" r="4"/><path d="M3 21v-2a7 6 0 0 1 14 0v2m2-15q5 3 0 6m1 3q3 1 3 5"/></svg>
<input id="for" placeholder="Alex, Sam"></div><p class="hint" data-en="Separate names with commas. Each guest gets a unique link.">Sépare les prénoms par des virgules. Chacun aura son propre lien.</p></div>
<div class="grid">
<div><label for="duration" data-en="Duration">Durée</label><div class="control"><select id="duration">
<option value="24h" data-en="1 day">1 jour</option><option value="48h" selected data-en="2 days">2 jours</option>
<option value="3d" data-en="3 days">3 jours</option><option value="7d" data-en="7 days">7 jours</option>
<option value="14d" data-en="14 days">14 jours</option><option value="30d" data-en="30 days">30 jours</option>
<option value="custom" data-en="Custom">Autre durée</option></select></div>
<div id="custom" hidden><input id="ttl" aria-label="Durée personnalisée" placeholder="12h / 7j"></div></div>
<div><label for="lang" data-en="Message language">Langue du message</label><div class="control"><select id="lang"><option value="fr">Français</option><option value="en">English</option></select></div></div>
</div>
<div><label for="downloads" data-en="Downloads">Téléchargements</label><div class="control"><select id="downloads">
<option value="default" data-en="Use server setting">Réglage du serveur</option><option value="on" data-en="Allow downloads">Autoriser les téléchargements</option><option value="off" data-en="View only">Consultation seule</option></select></div></div>
<div><label for="note"><span data-en="Personal message">Message personnalisé</span> <small data-en="(optional)">(facultatif)</small></label>
<textarea id="note" rows="2" maxlength="500" spellcheck="false"></textarea></div>
<button class="primary" id="create" disabled><span data-en="Create share">Créer le partage</span>
<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M5 12h14m-6-6 6 6-6 6"/></svg></button>
</fieldset><div id="failure" role="alert"></div></form>
<section id="preview" class="panel">


<div class="pad">
<div class="line"><h2 data-en="Invitation">Invitation</h2><button class="quiet" id="clear" hidden data-en="Clear messages">Effacer les messages</button></div>
<fieldset id="modes" class="segment" aria-label="Format">
<label><input type="radio" name="mode" id="one"><span><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M20 14a4 4 0 0 1-4 4h-6l-6 4v-5q-2-1-2-4V8q0-4 5-4h9q5 0 5 4Z"/></svg><b data-en="One message">Un message</b></span></label>
<label><input type="radio" name="mode" id="two" checked><span><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M6 16l-3 3V7q0-3 3-3h9q3 0 3 3v5q0 3-3 3H7Z M9 18h8l4 3v-10"/></svg><b data-en="Two messages">Deux messages</b></span></label>
<label><input type="radio" name="mode" id="qrMode"><span><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 13v4h4v4m-5-1h2m5-7v3h2"/></svg><b data-en="QR code">QR code</b></span></label>
</fieldset>
<p id="inactive" role="status" class="hint" hidden data-en="This share has expired or been closed.">Ce partage a expiré ou a été fermé.</p>
<div id="placeholder"><h3 data-en="Your invitation will appear here">Ton invitation apparaîtra ici</h3><p id="example"></p></div>
<div id="prepared" hidden>
<div class="control"><select id="guests" aria-label="Destinataire"></select></div><p id="access"></p>
<div id="qrPanel" hidden>
<div id="qrBox"><img id="qrImage" alt="QR code" hidden><span id="qrStatus" role="status"></span></div>
<label class="qrChoice"><input type="checkbox" id="unlock"><span data-en="Include password in QR code">Inclure le mot de passe dans le QR code</span></label>
<div class="actions"><a id="downloadQR" class="copy" download="immich-share.png" hidden data-en="Download PNG">Télécharger le PNG</a>
<button id="qrPassword" class="quiet" data-en="Copy password">Copier le mot de passe</button></div>
</div>
<div id="textPanel"><div id="text" class="bubble"></div>
<div class="actions"><button id="copyText" class="copy"></button><button id="copyLink" class="quiet" data-en="Copy link">Copier le lien</button></div>
<div id="second"><div id="secret" class="bubble"></div><div class="actions"><button id="copySecret" class="copy" data-en="Copy message 2">Copier le message 2</button>
<button id="copyPassword" class="quiet" data-en="Copy password">Copier le mot de passe</button></div></div>
</div>
</div><p id="modeHint"></p></div></section>
</div>
<section class="panel list"><h2><span data-en="Active shares">Partages actifs</span><span id="count">—</span></h2>
<div id="shares"></div></section></section>
<section id="activity" hidden><h1 data-en="Album statistics">Statistiques par album</h1>
<div class="panel list" id="stats"></div><p class="hint" data-en="Visitor counts are estimated from hashed IP addresses. Statistics remain after expiry.">Les visiteurs sont estimés à partir des adresses IP hachées. Les statistiques restent disponibles après expiration.</p></section>
</main><div id="toast" role="status" hidden></div>
<script>@@SCRIPT@@</script></body></html>
"""

PAGE = PAGE_TEMPLATE.replace("@@SCRIPT@@", SCRIPT)
# CSP hash of the single inline script: XSS cannot execute injected script.
SCRIPT_HASH = "sha256-" + base64.b64encode(
    hashlib.sha256(SCRIPT.encode("utf-8")).digest()
).decode()
CSP = (
    f"default-src 'self'; style-src 'unsafe-inline'; script-src '{SCRIPT_HASH}'; "
    "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'"
)


def _devhub():
    tel, ratelimit, _ = _console_snapshot()
    dls = sum(a["downloads"] for a in _album_stats())
    active = len(_immich_shares())
    metrics = [
        {"id": "active", "label": "Active shares", "value": str(active), "type": "text"},
        {
            "id": "ratelimit_429",
            "label": "Caddy 429 rate-limit hits /15 min",
            "value": str(ratelimit),
            "type": "text",
        },
        {"id": "downloads", "label": "Downloads", "value": str(dls), "type": "text"},
        {"id": "tunnel", "label": "Tunnel WG", "value": _tunnel(tel), "type": "text"},
        {
            "id": "telemetry",
            "label": "Telemetry freshness",
            "value": tel["status"],
            "type": "text",
        },
    ]
    healthy = (
        tel["status"] == "ok"
        and tel["peers"] is not None
        and tel["peers"] >= tel["expected_peers"]
    )
    return {
        "devhub": 1,
        "id": "photo-share",
        "name": "Photo Share",
        "version": "2.1.0",
        "status": "ok" if healthy else "warn",
        "telemetry": tel,
        "metrics": metrics,
        "services": [],
    }


# ─── CLI invocation ───────────────────────────────────────────────


def _run_cli(args, timeout=180):
    p = subprocess.run([CLI] + args, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def parse_open_output(stdout):
    """Validate the JSON object printed by ``immich-share open --json``."""
    try:
        obj = json.loads(stdout)
    except ValueError as exc:
        raise ValueError("stdout is not JSON") from exc
    if not isinstance(obj, dict):
        raise ValueError("stdout is not a JSON object")
    key = obj.get("key")
    link = obj.get("link")
    password = obj.get("password")
    if not isinstance(key, str) or not KEY_RE.fullmatch(key):
        raise ValueError("missing or invalid key")
    if not isinstance(link, str) or link != f"{S.immich.public_base}/share/{key}":
        raise ValueError("missing or invalid link")
    if not isinstance(password, str) or not password:
        raise ValueError("missing password")
    expires = obj.get("expiresAt")
    album = obj.get("album")
    return {
        "key": key,
        "ref": _share_ref(key)[:8].upper(),
        "link": link,
        "password": password,
        "expiresAt": expires if isinstance(expires, str) else "",
        "album": album.get("name", "") if isinstance(album, dict) else "",
        "allowDownload": bool(obj.get("allowDownload", True)),
    }


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _cli_error_message(stderr, stdout):
    """Operator-facing summary of a failed CLI run: the last non-empty line."""
    text = stderr or stdout or ""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    last = lines[-1] if lines else "command failed"
    last = _CONTROL_RE.sub(" ", last)
    if last.startswith("❌"):
        last = last[1:].strip()
    return last[:200]


# ─── HTTP ─────────────────────────────────────────────────────────


class H(BaseHTTPRequestHandler):
    server_version = "photo-share-monitor"
    sys_version = ""

    def version_string(self):
        return self.server_version

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    # Request lines are not logged: paths embed share keys.
    def log_request(self, *a):
        pass

    def log_error(self, fmt, *a):
        # The stdlib passes (code, message) where message can quote the raw
        # request line; keep only the numeric code.
        code = a[0] if a and isinstance(a[0], int) else None
        log("http", f"code {code}" if code is not None else "request error")

    def send_error(self, code, message=None, explain=None):
        # The default body repeats the request line ("Bad request syntax (...)").
        super().send_error(code, "request rejected", "")

    def log_message(self, fmt, *a):
        log("http", fmt % a if a else fmt)

    def _security_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)

    def _send(self, code, body, content_type, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        for name, value in extra:
            self.send_header(name, value)
        self._security_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj, extra=()):
        self._send(code, json.dumps(obj).encode(), "application/json", extra)

    def _html(self, s):
        self._send(200, s.encode(), "text/html; charset=utf-8")

    def _host_ok(self):
        host = self.headers.get("Host", "").rsplit(":", 1)[0].strip("[]").lower()
        return host in S.allowed_hosts

    def _auth_ok(self):
        client = self.client_address[0]
        value = self.headers.get("Authorization")
        if value is None:
            # A browser's first request or a cross-site <img> load carries no
            # credentials; that is a challenge, not a failed guess.
            return False
        expected = "Basic " + base64.b64encode(
            f"{S.user}:{S.password}".encode()
        ).decode()
        try:
            valid = hmac.compare_digest(
                value.encode("utf-8", "surrogateescape"), expected.encode("utf-8")
            )
        except (TypeError, UnicodeError):
            valid = False
        try:
            fingerprint = hashlib.sha256(
                value.encode("utf-8", "surrogateescape")
            ).digest()
        except (TypeError, UnicodeError):
            fingerprint = hashlib.sha256(b"invalid-authorization").digest()
        now = time.monotonic()
        with _auth_lock:
            recent = [
                (stamp, digest)
                for stamp, digest in _auth_failures.get(client, [])
                if now - stamp < LOCKOUT_WINDOW
            ]
            if len(recent) >= LOCKOUT_FAILURES:
                # A real lockout is checked before accepting even a correct
                # credential. Further requests do not extend it, so access is
                # restored after the last counted distinct guess expires.
                _auth_failures[client] = recent
                log("auth", f"lockout active for {client}")
                return False
            if valid:
                _auth_failures.pop(client, None)
                return True
            # A stale browser tab replaying one old Basic credential counts as
            # one failed guess. Distinct guesses still trigger the lockout.
            if not any(hmac.compare_digest(digest, fingerprint) for _, digest in recent):
                recent.append((now, fingerprint))
            _auth_failures[client] = recent
            if len(recent) >= LOCKOUT_FAILURES:
                log("auth", f"too many failed logins from {client}; locked out")
        return False

    def _access_ok(self):
        if not self._host_ok():
            self._json(403, {"error": "forbidden host"})
            return False
        if not self._auth_ok():
            self._json(
                401,
                {"error": "authentication required"},
                extra=(
                    (
                        "WWW-Authenticate",
                        'Basic realm="immich-share", charset="UTF-8"',
                    ),
                ),
            )
            return False
        return True

    def _dispatch(self, handler):
        """Run a handler; never leak an exception message to the client."""
        try:
            handler()
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            pass
        except SystemExit as exc:
            # die() inside the CLI client already wrote its reason to stderr.
            log("handler", f"CLI helper aborted while serving {self.command} (exit {exc.code})")
            self._json(502, {"error": "upstream error"})
        except Exception as exc:
            log("handler", f"unhandled error serving {self.command}: {_exc_summary(exc)}")
            self._json(500, {"error": "internal error"})

    def do_GET(self):
        self._dispatch(self._get)

    def do_POST(self):
        self._dispatch(self._post)

    def _get(self):
        if not self._access_ok():
            return
        if self.path == "/health":
            return self._json(200, {"ok": True})
        if self.path in ("/", ""):
            return self._html(PAGE)
        if self.path == "/devhub":
            try:
                return self._json(200, _devhub())
            except SystemExit as exc:
                log("devhub", f"CLI helper aborted (exit {exc.code})")
            except Exception as exc:
                log("devhub", f"failed: {_exc_summary(exc)}")
            return self._json(
                200,
                {
                    "devhub": 1,
                    "id": "photo-share",
                    "name": "Photo Share",
                    "status": "error",
                    "metrics": [],
                    "services": [],
                },
            )
        if self.path == "/albums":
            return self._json(200, _albums())
        preview = re.fullmatch(r"/albums/([^/]+)/preview", self.path)
        if preview and UUID_RE.fullmatch(preview[1]):
            data = _album_preview(preview[1])
            if data is None:
                return self._json(404, {"error": "album unavailable"})
            return self._json(200, data)
        if self.path == "/shares":
            shares, error = [], None
            try:
                shares = _immich_shares()
            except SystemExit as exc:
                log("shares", f"CLI helper aborted listing links (exit {exc.code})")
                error = "Immich unavailable"
            except Exception as exc:
                log("shares", f"listing links failed: {_exc_summary(exc)}")
                error = "Immich unavailable"
            # One sqlite connection for telemetry, 429s and every share's stats.
            tel, ratelimit, stats = _console_snapshot([s["key"] for s in shares])
            base = {
                "tunnel": _tunnel(tel),
                "telemetry": tel,
                "peers": tel["peers"],
                "ratelimit_15m": ratelimit,
            }
            if error is not None:
                return self._json(502, {**base, "shares": [], "error": error})
            sh = [{**s, **stats[s["key"]]} for s in shares]
            return self._json(200, {**base, "shares": sh})
        if self.path == "/stats":
            return self._json(200, _album_stats())
        self._json(404, {"error": "not found"})

    def _read_json_body(self):
        """Return (data, error_response) for a small JSON object body."""
        raw_len = self.headers.get("Content-Length")
        try:
            n = int(raw_len) if raw_len is not None else 0
        except ValueError:
            return None, (400, {"message": "bad length"})
        if n < 0:
            return None, (400, {"message": "bad length"})
        if n > MAX_BODY:
            return None, (413, {"message": "payload too large"})
        if n == 0:
            return {}, None
        try:
            raw = self.rfile.read(n).decode("utf-8")
        except (OSError, UnicodeDecodeError):
            return None, (400, {"message": "bad request body"})
        if not raw.strip():
            return {}, None
        try:
            data = json.loads(raw)
        except ValueError:
            return None, (400, {"message": "bad request body"})
        if not isinstance(data, dict):
            return None, (400, {"message": "bad request body"})
        return data, None

    def _post(self):
        if not self._access_ok():
            return
        # CSRF: a custom header cannot be sent in a simple cross-origin request;
        # it would require a preflight that this server does not allow.
        if self.headers.get("X-PS") != "1":
            return self._json(403, {"message": "forbidden"})
        data, error = self._read_json_body()
        if error is not None:
            return self._json(*error)
        if self.path == "/shares/qr":
            key = data.get("key")
            password = data.get("password", "")
            if (
                set(data) - {"key", "password"}
                or not isinstance(key, str) or not KEY_RE.fullmatch(key)
                or not isinstance(password, str)
                or ("password" in data and not re.fullmatch(r"[a-z0-9]{5}(?:\.[a-z0-9]{5}){3}", password))
            ):
                return self._json(400, {"error": "invalid QR request"})
            try:
                active = any(share["key"] == key for share in _immich_shares())
            except (SystemExit, Exception):
                return self._json(502, {"unavailable": True, "error": "Immich unavailable"})
            if not active:
                return self._json(410, {"inactive": True})
            url = cli.qr_share_url(f"{S.immich.public_base}/share/{key}", password, bool(password))
            png = cli.render_qr(url, png=True)
            if not png:
                return self._json(503, {"error": "qrencode unavailable"})
            return self._json(200, {"image": "data:image/png;base64," + base64.b64encode(png).decode("ascii")})
        if self.path == "/shares/open":
            album = str(data.get("album") or "").strip()
            ttl = str(data.get("ttl") or "48h").strip()
            who = str(data.get("for") or "").strip()
            lang = data.get("lang", "fr")
            if lang not in ("fr", "en") or len(who) > 80:
                return self._json(400, {"message": "Invalid language or recipient"})
            if not album:
                return self._json(400, {"message": "❌ Album is required"})
            if not TTL_RE.match(ttl):
                return self._json(400, {"message": "❌ Invalid duration"})
            args = ["open", "--json", f"--ttl={ttl}"]
            if "allowDownload" in data:
                if not isinstance(data["allowDownload"], bool):
                    return self._json(400, {"message": "Invalid download setting"})
                args.append("--download" if data["allowDownload"] else "--no-download")
            if who:
                args.append(f"--for={who}")
            args += ["--", album]
            try:
                rc, out, err = _run_cli(args)
            except (subprocess.SubprocessError, OSError) as exc:
                log("cli", f"open could not run: {_exc_summary(exc)}")
                return self._json(502, {"message": "❌ share tool unavailable"})
            if rc != 0:
                log("cli", f"open exited {rc}: {_cli_error_message(err, '')}")
                return self._json(502, {"message": f"❌ {_cli_error_message(err, '')}"})
            try:
                created = parse_open_output(out)
                invitation = cli.invitation_text(created["link"], created["expiresAt"], lang)
                combined = cli.invitation_text(
                    created["link"], created["expiresAt"], lang, password=created["password"]
                )
            except ValueError:
                # Never log stdout: on success it would contain the password.
                log("cli", "open produced unusable --json output")
                return self._json(502, {"message": "❌ share tool returned unexpected output"})
            return self._json(
                200,
                {
                    "message": "✅ Share created",
                    **created,
                    "invitation": invitation,
                    "combinedInvitation": combined,
                    "passwordMessage": cli.password_message(created["password"], lang),
                },
            )
        m = re.match(r"^/shares/([A-Za-z0-9_-]{8,128})/close$", self.path)
        if m:
            key = m.group(1)
            if not KEY_RE.match(key):
                return self._json(400, {"message": "❌ invalid key"})
            try:
                rc, out, err = _run_cli(["close", "--", key])
            except (subprocess.SubprocessError, OSError) as exc:
                log("cli", f"close could not run: {_exc_summary(exc)}")
                return self._json(502, {"message": "❌ share tool unavailable"})
            if rc != 0:
                log("cli", f"close exited {rc}: {_cli_error_message(err, out)}")
                return self._json(502, {"message": f"❌ {_cli_error_message(err, out)}"})
            return self._json(200, {"message": "✅ Share closed", "closed": True})
        self._json(404, {"message": "not found"})


def make_server(bind, port, handler=H):
    """Bind on IPv4 or IPv6 depending on the configured address."""
    try:
        family = (
            socket.AF_INET6
            if ipaddress.ip_address(bind).version == 6
            else socket.AF_INET
        )
    except ValueError:
        family = socket.AF_INET

    class Server(ThreadingHTTPServer):
        address_family = family
        daemon_threads = True
        allow_reuse_address = True

    return Server((bind, port), handler)


def _config_error(exc):
    if isinstance(exc, KeyError):
        return f"missing configuration key {exc.args[0]!r}" if exc.args else "missing configuration key"
    return str(exc)


def main():
    try:
        settings = load_settings()
        activate(settings)
    except (RuntimeError, KeyError, ValueError, configparser.Error) as exc:
        # A configuration problem is reported once, not as a traceback that
        # launchd would restart into forever.
        print(f"❌ {_config_error(exc)}", file=sys.stderr)
        return 1
    except SystemExit as exc:
        # die() in the CLI helpers (secrets, salt) already explained itself.
        return exc.code if isinstance(exc.code, int) else 1
    threading.Thread(target=_ingest_loop, daemon=True).start()
    server = make_server(S.bind, S.port)
    print(f"[photo-share-monitor] :{S.port} (db {S.db})")
    print(f"[photo-share-monitor] bind {S.bind}:{S.port}")
    print(f"[photo-share-monitor] Server header: {H.server_version}")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
