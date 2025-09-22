# run_tools/fetch_unique.py
import argparse
import concurrent.futures
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import io
import json
import os
from pathlib import Path
import random
import re
import shutil
import string
import subprocess
import sys
import threading
import time
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

import requests

# --------- Constants and Mappings ---------
MIME_TO_EXT = {
    'text/css': '.css',
    'application/javascript': '.js',
    'text/javascript': '.js',
    'image/jpeg': '.jpg',
    'image/png': '.png',
    'image/gif': '.gif',
    'image/webp': '.webp',
    'image/svg+xml': '.svg',
    'application/pdf': '.pdf',
    'text/html': '.html',
    'text/plain': '.txt',
    'application/json': '.json',
}

WINDOWS_RESERVED_NAMES = {
    'CON', 'PRN', 'AUX', 'NUL',
    'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
    'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
}

WAYBACK_HOST = "web.archive.org"

# --------- Helpers ---------
def iso_utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def windows_path_str(p: Path) -> str:
    return str(p).replace('/', '\\')

def safe_filename(digest: str, extension: str) -> str:
    clean_digest = re.sub(r'[<>:"/\\|?*]', '_', digest or '')
    if len(clean_digest) > 100:
        clean_digest = clean_digest[:100]
    if not extension.startswith('.'):
        extension = ('.' + extension) if extension else ''
    name = f"digest_{clean_digest}{extension}"
    base, ext = os.path.splitext(name)
    base_upper = base.upper()
    for reserved in WINDOWS_RESERVED_NAMES:
        if base_upper == reserved or base_upper.startswith(reserved + '.'):
            base = '_' + base  # avoid reserved names
    return base + ext

def get_extension(content_type: str, url: str) -> str:
    ct = (content_type or '').split(';')[0].strip().lower()
    if ct in MIME_TO_EXT:
        return MIME_TO_EXT[ct]
    # fallback to URL extension
    try:
        path = urlparse(url).path
        _, ext = os.path.splitext(path)
        return ext if ext else ''
    except Exception:
        return ''

def ensure_dir(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        return True
    except Exception:
        return False

def normalize_url(u: str) -> Optional[str]:
    try:
        p = urlparse(u.strip())
        if not p.scheme:
            return None
        if p.scheme not in ('http', 'https'):
            return None
        # drop fragment
        p = p._replace(fragment='')
        return urlunparse(p)
    except Exception:
        return None

def strip_wayback_prefix(u: str) -> Tuple[Optional[str], Optional[str]]:
    """
    If URL is a wayback rewritten asset URL, return (timestamp, original_url)
    Supports prefixes: id_, im_, js_, cs_, if_
    """
    try:
        pu = urlparse(u)
        if pu.netloc != WAYBACK_HOST:
            return None, None
        parts = pu.path.split('/', 4)
        # Expected: /web/{timestamp}{prefix}_/http(s)://...
        if len(parts) < 4:
            return None, None
        if parts[1] != 'web':
            return None, None
        ts_and_prefix = parts[2]
        m = re.match(r'^(\d{14})(?:[a-z]{2}_)?$', ts_and_prefix)
        # Or allow paths like 20250101id_ or 20250101120000im_
        m2 = re.match(r'^(\d{8,14})(?:[a-z]{2}_)?$', ts_and_prefix)
        m = m or m2
        if not m:
            return None, None
        ts = m.group(1).ljust(14, '0') if len(m.group(1)) < 14 else m.group(1)
        if len(parts) >= 4:
            rest = parts[3:]  # remaining path including original scheme/host
            orig = '/' + '/'.join(rest)
            # Join with scheme from path like /http://example.com/...
            if orig.startswith('/http'):
                orig = orig[1:]  # remove leading slash
            # Prepend query if any
            if pu.query:
                orig = orig + '?' + pu.query
            return ts, orig
        return ts, None
    except Exception:
        return None, None

def human_speed(bytes_per_sec: float) -> str:
    if bytes_per_sec >= 1024 * 1024:
        return f"{bytes_per_sec/1024/1024:.1f} MB/s"
    elif bytes_per_sec >= 1024:
        return f"{bytes_per_sec/1024:.1f} KB/s"
    else:
        return f"{bytes_per_sec:.0f} B/s"

def progress_bar(fraction: float, width: int = 20) -> str:
    done = int(fraction * width)
    return '█' * done + '░' * (width - done)

def sanitize_path_component(comp: str) -> str:
    comp = re.sub(r'[<>:"/\\|?*]', '_', comp)
    comp = comp.strip()
    if comp == '' or comp.upper() in WINDOWS_RESERVED_NAMES:
        comp = f"_{comp}" if comp else "_"
    return comp

# --------- Download Manager ---------
class DownloadManager:
    def __init__(self, max_workers: int, wait_seconds: float, tries: int, timeout: int, user_agent: Optional[str] = None):
        self.max_workers = min(max_workers, 8)
        self.wait_seconds = max(0.0, wait_seconds)
        self.tries = max(1, tries)
        self.timeout = timeout
        self.user_agent = user_agent or 'WaybackOSINT/1.0'
        self._local = threading.local()

    def _session(self) -> requests.Session:
        if not hasattr(self._local, 'session'):
            s = requests.Session()
            s.headers.update({'User-Agent': self.user_agent})
            s.max_redirects = 5
            self._local.session = s
        return self._local.session

    def _rate_limit(self):
        now = time.time()
        last = getattr(self._local, 'last_request_time', 0)
        wait = self.wait_seconds + random.uniform(0, self.wait_seconds * 0.2 if self.wait_seconds > 0 else 0.05)
        sleep_for = max(0.0, (last + wait) - now)
        if sleep_for > 0:
            time.sleep(sleep_for)
        self._local.last_request_time = time.time()

    def get_stream(self, url: str, stream: bool = True) -> Tuple[Optional[requests.Response], Optional[Exception]]:
        backoff = self.wait_seconds
        for attempt in range(1, self.tries + 1):
            try:
                self._rate_limit()
                resp = self._session().get(url, stream=stream, timeout=self.timeout, allow_redirects=True)
                if resp.status_code == 429 or 500 <= resp.status_code < 600:
                    # backoff and retry
                    time.sleep(backoff * attempt + random.uniform(0, 0.2))
                    continue
                return resp, None
            except Exception as e:
                if attempt >= self.tries:
                    return None, e
                time.sleep(backoff * attempt + random.uniform(0, 0.2))
        return None, Exception("Unknown download error")

# --------- Wget Runner ---------
def run_wget_windows(cmd_args: List[str], cwd: Path, timeout_seconds: int) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            cmd_args,
            cwd=cwd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False
        )
        return result
    except subprocess.TimeoutExpired as e:
        cp = subprocess.CompletedProcess(cmd_args, returncode=124, stdout="", stderr=str(e))
        return cp

# --------- Core Fetch Logic ---------
class FetchUnique:
    def __init__(self, args):
        self.plans_file = Path(args.plans)
        self.mirror_dir = Path(args.mirror)
        self.out_json = Path(args.out_json)
        self.concurrency = min(int(args.concurrency or 4), 8)
        self.wait_seconds = float(args.wait or 0.5)
        self.max_tries = int(args.tries or 2)
        self.timeout_seconds = int(args.timeout or 45)
        self.user_agent = args.user_agent or 'WaybackOSINT/1.0 (+win)'
        self.assets_dir = self.mirror_dir / 'assets'
        self.pages_dir = self.mirror_dir / 'pages'
        self.manager = DownloadManager(self.concurrency, self.wait_seconds, self.max_tries, self.timeout_seconds, self.user_agent)
        self.errors: List[Dict] = []
        self.stats = {
            "pass_a_assets": 0,
            "pass_a_skipped": 0,
            "pass_a_failed": 0,
            "pass_b_pages": 0,
            "pass_b_failed": 0,
            "pass_c_backfilled": 0,
            "total_bytes_downloaded": 0,
            "total_time_seconds": 0.0
        }
        self.progress_lock = threading.Lock()
        self.progress = {
            "A": {"done": 0, "total": 0, "bytes": 0, "start": 0.0},
            "B": {"done": 0, "total": 0, "bytes": 0, "start": 0.0},
            "C": {"done": 0, "total": 0, "bytes": 0, "start": 0.0},
        }
        self.stop_progress = threading.Event()
        self.manifest = {
            "module": "fetch_unique",
            "timestamp": iso_utc_now(),
            "config": {
                "plans_file": windows_path_str(self.plans_file),
                "mirror_dir": windows_path_str(self.mirror_dir),
                "concurrency": self.concurrency,
                "wait_seconds": self.wait_seconds,
                "max_tries": self.max_tries,
                "timeout_seconds": self.timeout_seconds
            },
            "data": {"assets": [], "pages": []},
            "stats": self.stats,
            "errors": self.errors
        }

    def log_error(self, level: str, stage: str, message: str, context: Dict, recoverable: bool):
        self.errors.append({
            "timestamp": iso_utc_now(),
            "level": level,
            "stage": stage,
            "message": message,
            "context": context,
            "recoverable": recoverable
        })

    def load_plans(self) -> Tuple[List[Dict], List[Dict]]:
        if not self.plans_file.exists():
            self.log_error("ERROR", "init", "Plans JSON file missing", {"plans_file": windows_path_str(self.plans_file)}, False)
            self.fatal_exit()
        try:
            with open(self.plans_file, 'r', encoding='utf-8') as f:
                plans = json.load(f)
            assets = plans.get("assets", [])
            pages = plans.get("pages", [])
            if not isinstance(assets, list) or not isinstance(pages, list):
                raise ValueError("Invalid plans structure")
            return assets, pages
        except Exception as e:
            self.log_error("ERROR", "init", f"Plans JSON corrupted: {e}", {"plans_file": windows_path_str(self.plans_file)}, False)
            self.fatal_exit()
            return [], []

    def init_dirs(self):
        if not ensure_dir(self.mirror_dir) or not ensure_dir(self.assets_dir) or not ensure_dir(self.pages_dir):
            self.log_error("ERROR", "init", "Cannot create output directories", {"mirror_dir": windows_path_str(self.mirror_dir)}, False)
            self.fatal_exit()

    def fatal_exit(self):
        self.write_manifest()
        sys.exit(6)

    # ----- Asset Download -----
    def existing_digest_file(self, digest: str) -> Optional[Path]:
        if not digest:
            return None
        pattern = f"digest_{re.escape(digest)}"
        # scan for any extension
        for p in self.assets_dir.glob(f"{pattern}.*"):
            if p.is_file():
                return p
        # also check without extension
        p2 = self.assets_dir / f"{pattern}"
        if p2.exists():
            return p2
        return None

    def compute_md5_file(self, path: Path) -> str:
        md5 = hashlib.md5()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                md5.update(chunk)
        return md5.hexdigest()

    def asset_download_task(self, item: Dict, source: str, planned_set: Set[str]) -> Optional[Dict]:
        rep_ts = item.get("rep_timestamp") or item.get("timestamp") or ""
        original_url = item.get("original_url")
        if not original_url:
            return None
        digest_hint = (item.get("digest") or "").strip().lower()
        # Dedup by existing file
        if digest_hint:
            exist = self.existing_digest_file(digest_hint)
            if exist:
                sz = exist.stat().st_size
                self.stats["pass_a_skipped"] += 1
                with self.progress_lock:
                    self.progress["A" if source == "plan" else "C"]["done"] += 1
                entry = {
                    "rep_timestamp": rep_ts,
                    "original_url": original_url,
                    "replay_url": f"https://{WAYBACK_HOST}/web/{rep_ts}id_/{original_url}",
                    "local_path": windows_path_str(exist),
                    "digest": digest_hint,
                    "bytes": sz,
                    "content_type": get_extension("", exist.name)[1:] if '.' in exist.name else "",
                    "source": source
                }
                self.manifest["data"]["assets"].append(entry)
                return entry
        # Download
        wayback_url = f"https://{WAYBACK_HOST}/web/{rep_ts}id_/{original_url}"
        tmp_path = self.assets_dir / f"__tmp_{threading.get_ident()}_{int(time.time()*1000)}_{random.randint(1000,9999)}"
        total_bytes = 0
        content_type = ""
        http_status = 0
        success = False
        resp: Optional[requests.Response] = None
        err: Optional[Exception] = None
        try:
            resp, err = self.manager.get_stream(wayback_url, stream=True)
            if resp is None:
                raise err or Exception("No response")
            http_status = resp.status_code
            if http_status != 200:
                raise Exception(f"HTTP {http_status}")
            content_type = resp.headers.get('content-type', '')
            md5 = hashlib.md5()
            with open(tmp_path, 'wb') as f:
                for chunk in resp.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    f.write(chunk)
                    total_bytes += len(chunk)
                    md5.update(chunk)
            computed_digest = md5.hexdigest()
            use_digest = (digest_hint or computed_digest)
            ext = get_extension(content_type, original_url)
            target_name = safe_filename(use_digest, ext)
            target_path = self.assets_dir / target_name
            # If already exists with same digest/ext, remove temp and mark as success
            if target_path.exists():
                try:
                    tmp_path.unlink(missing_ok=True)  # type: ignore
                except Exception:
                    pass
            else:
                # If exists with any extension but same digest, reuse
                exist2 = self.existing_digest_file(use_digest)
                if exist2 and exist2 != target_path:
                    try:
                        tmp_path.unlink(missing_ok=True)  # type: ignore
                    except Exception:
                        pass
                    target_path = exist2
                else:
                    shutil.move(str(tmp_path), str(target_path))
            entry = {
                "rep_timestamp": rep_ts,
                "original_url": original_url,
                "replay_url": wayback_url,
                "local_path": windows_path_str(target_path),
                "digest": use_digest,
                "bytes": total_bytes,
                "content_type": (content_type.split(';')[0] if content_type else ""),
                "source": source
            }
            self.manifest["data"]["assets"].append(entry)
            self.stats["total_bytes_downloaded"] += total_bytes
            with self.progress_lock:
                key = "A" if source == "plan" else "C"
                self.progress[key]["bytes"] += total_bytes
                self.progress[key]["done"] += 1
            success = True
            return entry
        except Exception as e:
            self.stats["pass_a_failed"] += 1 if source == "plan" else 0
            self.log_error("ERROR", "pass_a_download" if source == "plan" else "pass_c_backfill", str(e), {
                "original_url": original_url,
                "replay_url": f"https://{WAYBACK_HOST}/web/{rep_ts}id_/{original_url}",
                "attempt": self.max_tries,
                "max_attempts": self.max_tries
            }, True)
            with self.progress_lock:
                key = "A" if source == "plan" else "C"
                self.progress[key]["done"] += 1
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except Exception:
                pass
            return None
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass

    # ----- Page Download (wget) -----
    def wget_page_task(self, item: Dict) -> Optional[Dict]:
        ts = item.get("timestamp") or item.get("rep_timestamp") or ""
        original_url = item.get("original_url")
        if not original_url:
            return None
        ts_dir = self.pages_dir / f"ts_{ts}"
        ensure_dir(ts_dir)
        wayback_url = f"https://{WAYBACK_HOST}/web/{ts}/{original_url}"
        include_dirs = f"/web/{ts}/,/web/{ts}im_/,/web/{ts}js_/,/web/{ts}cs_/,/web/{ts}if_/,/web/{ts}id_/"
        cmd = [
            "wget",
            "--page-requisites",
            "--no-parent",
            "--adjust-extension",
            f"--domains={WAYBACK_HOST}",
            f"--include-directories={include_dirs}",
            f"--wait={self.wait_seconds}",
            "--random-wait",
            f"--tries={self.max_tries}",
            f"--timeout={self.timeout_seconds}",
            "--restrict-file-names=windows",
            f'--directory-prefix={str(ts_dir)}',
            f'--user-agent={self.user_agent}',
            wayback_url
        ]
        start = time.time()
        cp = run_wget_windows(cmd, cwd=ts_dir, timeout_seconds=self.timeout_seconds + 10)
        elapsed = time.time() - start
        stdout = cp.stdout or ""
        stderr = cp.stderr or ""
        # parse HTTP status from stdout
        http_status = 0
        m = re.findall(r'HTTP.*?(\d{3})', stdout)
        if m:
            try:
                http_status = int(m[-1])
            except Exception:
                http_status = 0
        if cp.returncode != 0:
            self.stats["pass_b_failed"] += 1
            self.log_error("ERROR", "pass_b_wget", f"wget failed with code {cp.returncode}", {
                "timestamp": ts,
                "original_url": original_url,
                "replay_url": wayback_url,
                "returncode": cp.returncode,
                "stdout_tail": stdout[-500:],
                "stderr_tail": stderr[-500:]
            }, True)
        # Determine a probable local main file
        parsed = urlparse(original_url)
        host = sanitize_path_component(parsed.netloc or "site")
        path = parsed.path or "/"
        if path.endswith('/'):
            path = path + "index.html"
        elif not os.path.splitext(path)[1]:
            path = path + ".html"
        path_components = [host] + [sanitize_path_component(p) for p in path.strip('/').split('/')]
        main_path_guess = ts_dir.joinpath(*path_components)
        bytes_size = main_path_guess.stat().st_size if main_path_guess.exists() else 0
        # Update stats
        self.stats["total_bytes_downloaded"] += bytes_size
        with self.progress_lock:
            self.progress["B"]["bytes"] += bytes_size
            self.progress["B"]["done"] += 1
        entry = {
            "timestamp": ts,
            "original_url": original_url,
            "replay_url": wayback_url,
            "local_path": windows_path_str(main_path_guess if main_path_guess.exists() else ts_dir),
            "bytes": bytes_size,
            "content_type": "text/html",
            "http_status": http_status
        }
        self.manifest["data"]["pages"].append(entry)
        return entry

    # ----- Backfill Discovery -----
    def extract_urls_from_text(self, text: str) -> List[str]:
        urls = []
        # src|href="..."
        for m in re.findall(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', text, flags=re.IGNORECASE):
            urls.append(m)
        # url(...)
        for m in re.findall(r'url\(\s*[\'"]?([^\'")]+)[\'"]?\s*\)', text, flags=re.IGNORECASE):
            urls.append(m)
        # @import '...'
        for m in re.findall(r'@import\s*[\'"]([^\'"]+)[\'"]', text, flags=re.IGNORECASE):
            urls.append(m)
        # style="...url(...)..."
        for m in re.findall(r'style\s*=\s*"[^\"]*url\(\s*[\'"]?([^\'")]+)[\'"]?\s*\)[^\"]*"', text, flags=re.IGNORECASE):
            urls.append(m)
        return urls

    def discover_backfill_assets(self, pages: List[Dict], planned_assets_set: Set[str]) -> List[Dict]:
        found: Dict[Tuple[str, str], Dict] = {}
        # Map page file to base original URL
        for p in pages:
            ts = p.get("timestamp") or ""
            base_url = p.get("original_url") or ""
            # Scan directory ts_{ts}
            ts_dir = self.pages_dir / f"ts_{ts}"
            if not ts_dir.exists():
                continue
            for root, _, files in os.walk(ts_dir):
                for fn in files:
                    if not fn.lower().endswith(('.html', '.htm', '.css')):
                        continue
                    fpath = Path(root) / fn
                    try:
                        with open(fpath, 'r', encoding='utf-8', errors='ignore') as fh:
                            content = fh.read()
                    except Exception:
                        continue
                    candidates = self.extract_urls_from_text(content)
                    for cu in candidates:
                        if cu.startswith('data:') or cu.startswith('mailto:'):
                            continue
                        ts2, orig_from_wayback = strip_wayback_prefix(cu)
                        if orig_from_wayback:
                            norm = normalize_url(orig_from_wayback)
                            use_ts = ts2 or ts
                        else:
                            norm = normalize_url(urljoin(base_url, cu))
                            use_ts = ts
                        if not norm:
                            continue
                        if urlparse(norm).netloc.lower() == WAYBACK_HOST:
                            continue
                        key = (use_ts, norm)
                        if norm in planned_assets_set:
                            continue
                        if key in found:
                            continue
                        found[key] = {"rep_timestamp": use_ts, "original_url": norm}
        return list(found.values())

    # ----- Progress Thread -----
    def progress_thread(self):
        while not self.stop_progress.is_set():
            lines = []
            now = time.time()
            with self.progress_lock:
                for key, name in (("A", "Pass A - Assets"), ("B", "Pass B - Pages"), ("C", "Pass C - Backfill")):
                    pr = self.progress[key]
                    total = pr["total"] or 1
                    done = pr["done"]
                    frac = min(1.0, max(0.0, done / total))
                    bar = progress_bar(frac, 20)
                    elapsed = max(0.001, (now - (pr["start"] or now)))
                    speed = pr["bytes"] / elapsed
                    if done > 0:
                        rate = done / elapsed
                        eta = int((total - done) / rate) if rate > 0 else 0
                    else:
                        eta = 0
                    if key == "B":
                        status = "Completed" if done >= total else ""
                        line = f"{name}: {bar} {int(frac*100)}% ({done}/{total}) - {status}".rstrip()
                    else:
                        line = f"{name}: {bar} {int(frac*100)}% ({done}/{total}) - {human_speed(speed)} - ETA {eta//60}:{eta%60:02d}"
                    lines.append(line)
            txt = "\n".join(lines)
            print(txt, file=sys.stderr, end="\r" + ("\x1b[2K" * 2))
            time.sleep(2.0)
        # Final print with newline
        with self.progress_lock:
            prA = self.progress["A"]; prB = self.progress["B"]; prC = self.progress["C"]
            lines = []
            for key, name, pr in (("A", "Pass A - Assets", prA), ("B", "Pass B - Pages", prB), ("C", "Pass C - Backfill", prC)):
                total = pr["total"] or 1
                done = pr["done"]
                frac = min(1.0, max(0.0, done / total))
                bar = progress_bar(frac, 20)
                if key == "B":
                    line = f"{name}: {bar} {int(frac*100)}% ({done}/{total}) - Completed "
                elif key == "C":
                    line = f"{name}: {bar} {int(frac*100)}% ({done}/{total} new assets found)"
                else:
                    line = f"{name}: {bar} {int(frac*100)}% ({done}/{total})"
                lines.append(line)
            print("\n".join(lines), file=sys.stderr)

    # ----- Execution -----
    def run(self):
        start_time = time.time()
        self.init_dirs()
        assets_plan, pages_plan = self.load_plans()
        planned_assets_set: Set[str] = set()
        for a in assets_plan:
            u = a.get("original_url")
            if u:
                norm = normalize_url(u)
                if norm:
                    planned_assets_set.add(norm)
        # Pass A
        self.progress["A"]["total"] = len(assets_plan)
        self.progress["A"]["start"] = time.time()
        progress_thr = threading.Thread(target=self.progress_thread, daemon=True)
        progress_thr.start()
        assets_success = 0
        if assets_plan:
            with ThreadPoolExecutor(max_workers=self.manager.max_workers) as ex:
                futures = [ex.submit(self.asset_download_task, a, "plan", planned_assets_set) for a in assets_plan]
                for fut in as_completed(futures):
                    res = fut.result()
                    if res:
                        assets_success += 1
            self.stats["pass_a_assets"] = assets_success
        # Pass B
        self.progress["B"]["total"] = len(pages_plan)
        self.progress["B"]["start"] = time.time()
        pages_success = 0
        if pages_plan:
            with ThreadPoolExecutor(max_workers=min(self.manager.max_workers, 4)) as ex:
                futures = [ex.submit(self.wget_page_task, p) for p in pages_plan]
                for fut in as_completed(futures):
                    res = fut.result()
                    if res:
                        pages_success += 1
            self.stats["pass_b_pages"] = pages_success
        # Pass C - Backfill
        backfill_candidates = self.discover_backfill_assets(self.manifest["data"]["pages"], planned_assets_set)
        self.progress["C"]["total"] = len(backfill_candidates)
        self.progress["C"]["start"] = time.time()
        backfill_success = 0
        if backfill_candidates:
            with ThreadPoolExecutor(max_workers=self.manager.max_workers) as ex:
                futures = [ex.submit(self.asset_download_task, a, "backfill", planned_assets_set) for a in backfill_candidates]
                for fut in as_completed(futures):
                    res = fut.result()
                    if res:
                        backfill_success += 1
            self.stats["pass_c_backfilled"] = backfill_success
        # Stop progress
        self.stop_progress.set()
        progress_thr.join(timeout=1.0)
        # Finalize
        total_time = time.time() - start_time
        self.stats["total_time_seconds"] = round(total_time, 2)
        self.write_manifest()
        # Fatal condition: All downloads fail
        if assets_success == 0 and pages_success == 0 and backfill_success == 0:
            self.log_error("ERROR", "final", "All downloads failed (nothing succeeded)", {}, False)
            self.write_manifest()
            sys.exit(6)

    def write_manifest(self):
        try:
            ensure_dir(self.out_json.parent)
            with open(self.out_json, 'w', encoding='utf-8') as f:
                json.dump(self.manifest, f, indent=2)
        except Exception as e:
            # If we cannot write manifest, treat as fatal
            print(f"ERROR: Failed to write manifest: {e}", file=sys.stderr)

# --------- CLI ---------
def parse_args():
    parser = argparse.ArgumentParser(description="Fetch unique assets and pages from Wayback Machine.")
    parser.add_argument('--plans', required=True, help='Input plans JSON from plan_builder.py')
    parser.add_argument('--mirror', required=True, help='Base directory for downloaded content')
    parser.add_argument('--out-json', required=True, help='Output downloads manifest JSON')
    parser.add_argument('--concurrency', type=int, default=4, help='Max concurrent downloads (default: 4, max: 8)')
    parser.add_argument('--wait', type=float, default=0.5, help='Wait seconds between requests (default: 0.5)')
    parser.add_argument('--tries', type=int, default=2, help='Max retry attempts per download (default: 2)')
    parser.add_argument('--timeout', type=int, default=45, help='HTTP/wget timeout seconds (default: 45)')
    parser.add_argument('--user-agent', type=str, default='WaybackOSINT/1.0 (+win)', help='HTTP User-Agent header')
    return parser.parse_args()

def main():
    args = parse_args()
    fu = FetchUnique(args)
    fu.run()

if __name__ == '__main__':
    main()
