# run_tools/intel_scan.py
import argparse
import concurrent.futures
import json
import os
import re
import sys
import threading
import time
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# ----------------------------
# Constants and Regex Patterns
# ----------------------------

URL_PATTERNS_RAW = [
    r'(?:src|href|action|data-url)\s*=\s*["\']([^"\']+)["\']',  # HTML attrs
    r'url\s*\(\s*["\']?([^"\')\s]+)["\']?\s*\)',                # CSS url()
    r'\b(?:https?|ftp)://[^\s<>"\']+',                          # Standalone URLs
    r'["\'](?:https?|ftp)://[^"\']+["\']',                      # Quoted URLs
]
URL_PATTERNS = [re.compile(p, re.IGNORECASE) for p in URL_PATTERNS_RAW]

INCLUDE_EXTS = {
    ".html", ".htm", ".css", ".js", ".txt", ".xml", ".json", ".php", ".asp", ".jsp",
    ".py", ".java", ".cpp", ".c", ".cs", ".rb", ".go", ".rs",
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml",
    ".csv", ".tsv", ".sql", ".log",
}
EXCLUDE_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".ico",
    ".mp4", ".avi", ".mp3", ".wav", ".pdf", ".zip", ".rar", ".exe", ".dll",
}

# ----------------------------
# Data Classes
# ----------------------------

@dataclass
class CompiledRule:
    category: str
    name: str
    pattern: re.Pattern
    description: str = ""

@dataclass
class MatchHit:
    category: str
    rule_name: str
    match: str
    start: int
    end: int
    context_left: str
    context_right: str

@dataclass
class ProcessResult:
    file_rel_path: str
    urls: List[str]
    matches: List[MatchHit]
    timed_out: bool
    error_message: Optional[str] = None

# ----------------------------
# Utilities
# ----------------------------

def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def progress_bar(percent: float, width: int = 20) -> str:
    filled = int(round(width * percent))
    return "█" * filled + "░" * (width - filled)

def ensure_parent_dir(path: Path):
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)

def decode_file_content(file_path: Path, size_limit: int) -> Optional[str]:
    with open(file_path, 'rb') as f:
        raw_bytes = f.read(size_limit)
    encodings = ['utf-8', 'utf-8', 'cp1252', 'iso-8859-1']
    error_modes = ['strict', 'replace', 'replace', 'replace']
    for encoding, errors in zip(encodings, error_modes):
        try:
            return raw_bytes.decode(encoding, errors=errors)
        except UnicodeDecodeError:
            continue
    return ''.join(chr(b) for b in raw_bytes if 32 <= b <= 126)

def extract_context(text: str, match_start: int, match_end: int, context_chars: int = 50) -> Tuple[str, str]:
    left_start = max(0, match_start - context_chars)
    right_end = min(len(text), match_end + context_chars)
    left_context = text[left_start:match_start]
    right_context = text[match_end:right_end]
    left_context = ' '.join(left_context.split())
    right_context = ' '.join(right_context.split())
    return left_context, right_context

def load_blocklist(block_hosts_file: Path) -> Set[str]:
    if not block_hosts_file or not block_hosts_file.exists():
        return set()
    blocked_hosts = set()
    with open(block_hosts_file, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip().lower()
            if line and not line.startswith('#'):
                blocked_hosts.add(line)
    return blocked_hosts

def is_url_blocked(url: str, blocked_hosts: Set[str]) -> bool:
    try:
        hostname = urllib.parse.urlparse(url).netloc.lower()
        # Strip credentials if present
        if '@' in hostname:
            hostname = hostname.split('@', 1)[-1]
        return hostname in blocked_hosts
    except Exception:
        return False

def load_and_compile_rules(rules_file: Path) -> List[CompiledRule]:
    with open(rules_file, 'r', encoding='utf-8') as f:
        rules_data = json.load(f)
    compiled_rules: List[CompiledRule] = []
    for rule in rules_data.get('rules', []):
        try:
            flags = 0
            if 'IGNORECASE' in rule.get('flags', []):
                flags |= re.IGNORECASE
            if 'MULTILINE' in rule.get('flags', []):
                flags |= re.MULTILINE
            if 'DOTALL' in rule.get('flags', []):
                flags |= re.DOTALL
            compiled_pattern = re.compile(rule['pattern'], flags)
            compiled_rules.append(CompiledRule(
                category=rule['category'],
                name=rule['name'],
                pattern=compiled_pattern,
                description=rule.get('description', '')
            ))
        except re.error as e:
            # Malformed regex: recoverable
            # We'll skip adding this rule and log later in errors
            compiled_rules.append(CompiledRule(
                category=rule.get('category', 'unknown'),
                name=f"{rule.get('name', 'unnamed')} (INVALID REGEX: {e})",
                pattern=re.compile(r'(?!x)x'),  # never matches
                description=rule.get('description', '')
            ))
    return compiled_rules

def deobfuscate_url(url: str) -> str:
    s = url.strip()
    # Remove wrapping quotes
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        s = s[1:-1]
    # Assemble fragments like "ht" + "tp://example.com"
    if '+' in s:
        tmp = re.sub(r'\s*\+\s*', '', s)
        tmp = tmp.replace('"', '').replace("'", '')
        s = tmp
    # Protocol substitution (hxxp, h**p)
    s = re.sub(r'(?i)h(?:xx|\*\*)p(s?)://', r'http\1://', s)
    # Bracket removal
    s = s.replace('[.]', '.').replace('[:]', ':')
    # Hex decoding of \xNN sequences
    def _hex_sub(m):
        try:
            return bytes.fromhex(m.group(1)).decode('latin1')
        except Exception:
            return m.group(0)
    s = re.sub(r'\\x([0-9a-fA-F]{2})', _hex_sub, s)
    # Validate URL
    try:
        parsed = urllib.parse.urlparse(s)
        if parsed.scheme.lower() in ('http', 'https', 'ftp') and parsed.netloc:
            return urllib.parse.urlunparse(parsed)
    except Exception:
        pass
    return url.strip()

def normalize_url(url: str) -> Optional[str]:
    try:
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in ('http', 'https', 'ftp'):
            return None
        netloc = parsed.netloc
        # Remove credentials
        if '@' in netloc:
            creds, host = netloc.rsplit('@', 1)
        else:
            host = netloc
        # Handle default ports
        host_lower = host.lower()
        if ':' in host_lower:
            hostname, port = host_lower.rsplit(':', 1)
            if (scheme == 'http' and port == '80') or (scheme == 'https' and port == '443'):
                host_lower = hostname
        path = re.sub(r'/+', '/', parsed.path or '/')
        if path != '/' and path.endswith('/'):
            path = path[:-1]
        query = parsed.query or ''
        # Drop fragment
        normalized = urllib.parse.urlunparse((scheme, host_lower, path, '', query, ''))
        return normalized
    except Exception:
        return None

def extract_urls_from_text(text: str) -> List[str]:
    urls: List[str] = []
    # First two patterns use captured groups, others may not
    # Pattern 1
    for m in URL_PATTERNS[0].finditer(text):
        urls.append(m.group(1))
    # Pattern 2
    for m in URL_PATTERNS[1].finditer(text):
        urls.append(m.group(1))
    # Pattern 3 and 4
    for idx in (2, 3):
        for m in URL_PATTERNS[idx].finditer(text):
            val = m.group(0)
            if val.startswith('"') or val.startswith("'"):
                val = val[1:-1]
            urls.append(val)
    return urls

def load_analyze_assets_map(mirror_dir: Path) -> Dict[str, str]:
    """
    Attempt to load analyze_assets.json which may contain content-type mappings.
    Expected structure (best-effort):
    {
        "relative/path/file.html": {"content_type": "text/html"}, ...
    }
    or {"files": {"relative/path": {"content_type": "..."}}}
    """
    path = mirror_dir / "analyze_assets.json"
    if not path.exists():
        return {}
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        mapping: Dict[str, str] = {}
        if isinstance(data, dict):
            if 'files' in data and isinstance(data['files'], dict):
                for k, v in data['files'].items():
                    if isinstance(v, dict) and 'content_type' in v:
                        mapping[str(k)] = str(v['content_type'])
            else:
                # flat mapping
                for k, v in data.items():
                    if isinstance(v, dict) and 'content_type' in v:
                        mapping[str(k)] = str(v['content_type'])
        return mapping
    except Exception:
        return {}

def is_text_content_type(ct: str) -> bool:
    ct = ct.lower()
    if ct.startswith('text/'):
        return True
    for allowed in ('application/json', 'application/javascript', 'application/x-javascript',
                    'application/xml', 'application/xhtml+xml', 'application/x-www-form-urlencoded'):
        if ct.startswith(allowed):
            return True
    return False

def should_scan_file(path: Path, mirror_dir: Path, analyze_map: Dict[str, str], size_limit: int) -> Tuple[bool, str]:
    try:
        st = path.stat()
    except Exception:
        return (False, "stat_error")
    if st.st_size > size_limit:
        return (False, "too_large")
    if path.is_dir():
        return (False, "directory")
    ext = path.suffix.lower()
    if ext in EXCLUDE_EXTS:
        return (False, "excluded_ext")
    if ext in INCLUDE_EXTS:
        return (True, "included_ext")
    if ext == '':
        return (True, "no_ext")
    # Fallback to analyze_assets.json
    rel = str(path.relative_to(mirror_dir).as_posix())
    ct = analyze_map.get(rel)
    if ct and is_text_content_type(ct):
        return (True, "content_type_text")
    if ct and not is_text_content_type(ct):
        return (False, "content_type_binary")
    return (False, "unknown_ext")
    
# ----------------------------
# Timeout (Cross-platform)
# ----------------------------

def process_with_timeout(func, args, timeout_seconds):
    result = [None]
    exception = [None]
    def target():
        try:
            result[0] = func(*args)
        except Exception as e:
            exception[0] = e
    thread = threading.Thread(target=target)
    thread.daemon = True
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        raise TimeoutError(f"Processing timeout after {timeout_seconds} seconds")
    if exception[0]:
        raise exception[0]
    return result[0]

# ----------------------------
# Intel Scanner
# ----------------------------

class IntelScanner:
    def __init__(self, rules: List[CompiledRule], size_limit: int, max_workers: int, file_timeout: int, mirror_dir: Path):
        self.rules = rules
        self.size_limit = size_limit
        self.max_workers = min(max_workers, 8)
        self.file_timeout = file_timeout
        self.mirror_dir = mirror_dir

        self.results_lock = threading.Lock()
        self.progress_lock = threading.Lock()
        self.last_progress_time = 0.0

        # Aggregated data
        self.normalized_url_counts: Counter = Counter()
        self.url_first_seen: Dict[str, str] = {}
        self.raw_urls_found = 0

        self.regex_hits: List[Dict] = []
        self.matches_by_category: Counter = Counter()
        self.files_with_matches_set: Set[str] = set()

        # Stats
        self.files_total = 0
        self.files_processed = 0
        self.files_timed_out = 0
        self.errors: List[Dict] = []
        self.files_with_errors = 0

    def log_error(self, level: str, stage: str, message: str, context: Dict, recoverable: bool):
        entry = {
            "timestamp": utc_now_iso(),
            "level": level,
            "stage": stage,
            "message": message,
            "context": context,
            "recoverable": recoverable
        }
        with self.results_lock:
            self.errors.append(entry)
            if recoverable:
                self.files_with_errors += 1

    def update_progress(self):
        with self.progress_lock:
            now = time.time()
            if now - self.last_progress_time < 2.0:
                return
            self.last_progress_time = now
            percent = (self.files_processed / self.files_total) if self.files_total else 0.0
            bar = progress_bar(percent)
            print(f"Intel Scan: Scanning files... {bar} {int(percent*100)}% ({self.files_processed}/{self.files_total}) - {self.raw_urls_found} URLs found", flush=True)

    def scan_single_file(self, fpath: Path) -> ProcessResult:
        rel_path = str(fpath.relative_to(self.mirror_dir).as_posix())
        def _worker(path: Path) -> ProcessResult:
            try:
                text = decode_file_content(path, self.size_limit)
                if text is None:
                    raise IOError("Decoding returned None")
                urls_raw = extract_urls_from_text(text)
                urls_final: List[str] = []
                for u in urls_raw:
                    clean = deobfuscate_url(u)
                    norm = normalize_url(clean)
                    if norm:
                        urls_final.append(norm)
                # Regex matches
                matches: List[MatchHit] = []
                for rule in self.rules:
                    for m in rule.pattern.finditer(text):
                        start, end = m.span()
                        match_text = m.group(0)
                        cl, cr = extract_context(text, start, end)
                        matches.append(MatchHit(
                            category=rule.category,
                            rule_name=rule.name,
                            match=match_text,
                            start=start,
                            end=end,
                            context_left=cl,
                            context_right=cr
                        ))
                return ProcessResult(file_rel_path=rel_path, urls=urls_final, matches=matches, timed_out=False)
            except Exception as e:
                return ProcessResult(file_rel_path=rel_path, urls=[], matches=[], timed_out=False, error_message=str(e))
        try:
            result: ProcessResult = process_with_timeout(_worker, (fpath,), self.file_timeout)
            return result
        except TimeoutError as te:
            return ProcessResult(file_rel_path=rel_path, urls=[], matches=[], timed_out=True, error_message=str(te))
        except Exception as e:
            return ProcessResult(file_rel_path=rel_path, urls=[], matches=[], timed_out=False, error_message=str(e))

    def merge_results(self, result: ProcessResult):
        with self.results_lock:
            self.files_processed += 1
            if result.timed_out:
                self.files_timed_out += 1
                self.log_error("ERROR", "file_scanning", "File processing timeout exceeded", {
                    "file_path": result.file_rel_path,
                    "file_size_bytes": None,
                    "timeout_seconds": self.file_timeout,
                    "partial_results": {"urls_found": 0, "matches_found": 0}
                }, recoverable=True)
            elif result.error_message:
                self.log_error("ERROR", "file_scanning", f"Failed to process file: {result.error_message}", {
                    "file_path": result.file_rel_path
                }, recoverable=True)
            # URLs
            for u in result.urls:
                self.normalized_url_counts[u] += 1
                self.raw_urls_found += 1
                if u not in self.url_first_seen:
                    self.url_first_seen[u] = result.file_rel_path
            # Matches
            if result.matches:
                self.files_with_matches_set.add(result.file_rel_path)
            for mh in result.matches:
                self.regex_hits.append({
                    "local_path": result.file_rel_path,
                    "category": mh.category,
                    "match": mh.match,
                    "start": mh.start,
                    "end": mh.end,
                    "context_left": mh.context_left,
                    "context_right": mh.context_right,
                    "rule_name": mh.rule_name
                })
                self.matches_by_category[mh.category] += 1

    def scan_files_parallel(self, file_list: List[Path]):
        self.files_total = len(file_list)
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.scan_single_file, f): f for f in file_list}
            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                    self.merge_results(result)
                    self.update_progress()
                except Exception as e:
                    fpath = futures[future]
                    rel_path = str(fpath.relative_to(self.mirror_dir).as_posix())
                    self.log_error("ERROR", "file_scanning", f"Unhandled exception: {e}", {
                        "file_path": rel_path
                    }, recoverable=True)

# ----------------------------
# Main
# ----------------------------

def main():
    parser = argparse.ArgumentParser(description="INTEL_SCAN: Scan files for intelligence, extract URLs, apply blocklists, deduplicate.")
    parser.add_argument("--mirror", required=True, help="Mirror directory containing downloaded files")
    parser.add_argument("--rules", required=True, help="JSON file containing regex rules for scanning")
    parser.add_argument("--out-urls", required=True, help="Output file for extracted URLs")
    parser.add_argument("--out-hits", required=True, help="Output file for regex pattern matches")
    parser.add_argument("--block-hosts", help="Text file with hostnames to filter from URLs")
    parser.add_argument("--scan-size-limit", type=int, default=10485760, help="Max file size to scan in bytes (default: 10MB)")
    parser.add_argument("--concurrency", type=int, default=4, help="Max concurrent file processing (default: 4, max: 8)")
    parser.add_argument("--file-timeout-seconds", type=int, default=10, help="Max time to spend scanning each file (default: 10s)")
    args = parser.parse_args()

    start_time = time.time()

    mirror_dir = Path(args.mirror)
    rules_file = Path(args.rules)
    out_urls_path = Path(args["out-urls"]) if isinstance(args, dict) and "out-urls" in args else Path(getattr(args, "out_urls"))
    out_hits_path = Path(args["out-hits"]) if isinstance(args, dict) and "out-hits" in args else Path(getattr(args, "out_hits"))
    block_hosts_path = Path(args.block_hosts) if args.block_hosts else None
    size_limit = int(args.scan_size_limit)
    concurrency = int(args.concurrency)
    file_timeout = int(args.file_timeout_seconds)

    # Fatal checks
    if not mirror_dir.exists() or not mirror_dir.is_dir():
        print("ERROR: Mirror directory doesn't exist", file=sys.stderr)
        sys.exit(4)
    if not rules_file.exists():
        print("ERROR: Rules file missing", file=sys.stderr)
        sys.exit(4)

    # Progress: Loading rules
    print("Intel Scan: Loading rules... ", end="", flush=True)
    try:
        rules = load_and_compile_rules(rules_file)
        print(f"({len(rules)} rules loaded)", flush=True)
    except Exception:
        print("(FAILED)", flush=True)
        sys.exit(4)

    # Load blocklist
    blocked_hosts = load_blocklist(block_hosts_path) if block_hosts_path else set()

    # Build file list
    analyze_map = load_analyze_assets_map(mirror_dir)
    files_to_scan: List[Path] = []
    files_skipped = 0
    for root, dirs, files in os.walk(mirror_dir):
        for name in files:
            fpath = Path(root) / name
            should, reason = should_scan_file(fpath, mirror_dir, analyze_map, size_limit)
            if should:
                files_to_scan.append(fpath)
            else:
                files_skipped += 1

    # Initialize scanner
    scanner = IntelScanner(rules, size_limit, concurrency, file_timeout, mirror_dir)

    # Scan in parallel
    scanner.scan_files_parallel(files_to_scan)

    # Post-scan progress
    if scanner.files_timed_out > 0:
        print(f"Intel Scan: Processing timeouts... {scanner.files_timed_out} files timed out", flush=True)
    else:
        print("Intel Scan: Processing timeouts... 0 files timed out", flush=True)

    # Dedup (already counted); just report
    unique_urls_count = len(scanner.normalized_url_counts)
    print(f"Intel Scan: Deduplicating URLs... {progress_bar(1.0)} 100% ({unique_urls_count} unique URLs)", flush=True)

    # Apply blocklist
    urls_blocked = 0
    final_url_records: List[Tuple[str, int, str]] = []  # (url, count, first_seen)
    for url, count in scanner.normalized_url_counts.items():
        if blocked_hosts and is_url_blocked(url, blocked_hosts):
            urls_blocked += 1
            continue
        first = scanner.url_first_seen.get(url, "")
        final_url_records.append((url, count, first))
    print(f"Intel Scan: Applying blocklist... ({urls_blocked} URLs blocked)", flush=True)

    # Sort URLs
    final_url_records.sort(key=lambda x: (-x[1], x[0]))

    # Prepare outputs
    processing_time_seconds = round(time.time() - start_time, 1)

    # Write URLs JSON
    urls_json = {
        "module": "intel_scan",
        "timestamp": utc_now_iso(),
        "config": {
            "mirror_dir": str(mirror_dir),
            "rules_file": str(rules_file),
            "block_hosts_file": str(block_hosts_path) if block_hosts_path else None,
            "scan_size_limit": size_limit,
            "file_timeout_seconds": file_timeout
        },
        "data": [
            {
                "final_url": url,
                "first_seen_local_path": first_path,
                "count": count
            } for (url, count, first_path) in final_url_records
        ],
        "stats": {
            "files_scanned": scanner.files_processed,
            "files_skipped": files_skipped,
            "files_timed_out": scanner.files_timed_out,
            "raw_urls_found": scanner.raw_urls_found,
            "unique_urls_after_dedup": unique_urls_count,
            "urls_blocked": urls_blocked,
            "processing_time_seconds": processing_time_seconds
        },
        "errors": scanner.errors
    }
    try:
        ensure_parent_dir(out_urls_path)
        with open(out_urls_path, 'w', encoding='utf-8') as f:
            json.dump(urls_json, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"ERROR: Cannot write URL output: {e}", file=sys.stderr)
        sys.exit(4)

    # Prepare regex hits JSON
    categories = sorted({r.category for r in rules})
    total_matches = len(scanner.regex_hits)
    hits_json = {
        "module": "intel_scan",
        "timestamp": utc_now_iso(),
        "config": {
            "total_rules_loaded": len(rules),
            "categories": categories
        },
        "data": scanner.regex_hits,
        "stats": {
            "total_matches": total_matches,
            "matches_by_category": dict(scanner.matches_by_category),
            "files_with_matches": len(scanner.files_with_matches_set)
        },
        "errors": scanner.errors
    }
    try:
        ensure_parent_dir(out_hits_path)
        with open(out_hits_path, 'w', encoding='utf-8') as f:
            json.dump(hits_json, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"ERROR: Cannot write hits output: {e}", file=sys.stderr)
        sys.exit(4)

    # Final progress line
    print(f"Intel Scan: {progress_bar(1.0)} 100% Complete - {len(final_url_records)} URLs, {total_matches} regex matches", flush=True)

if __name__ == "__main__":
    main()
