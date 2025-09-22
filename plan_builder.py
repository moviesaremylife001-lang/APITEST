# run_tools/plan_builder.py
import argparse
import json
import sys
import re
from pathlib import Path
from urllib.parse import urlparse, urlunparse
from datetime import datetime, timezone
import time

PAGE_EXTS = {".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".cgi"}

def iso_utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def normalize_url(url: str) -> str:
    """
    1. Parse URL with urllib.parse.urlparse()
    2. Scheme: lowercase (http, https only)
    3. Host: lowercase
    4. Port: remove default ports (80 for http, 443 for https)
    5. Path: collapse multiple slashes (//) to single (/)
    6. Keep query parameters and path exactly as-is (besides (5))
    7. Remove fragment (#anchor)
    8. Rejoin with urllib.parse.urlunparse()
    """
    if not isinstance(url, str) or not url:
        raise ValueError("URL is empty or not a string")
    p = urlparse(url)
    scheme = (p.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported scheme: {scheme!r}")
    hostname = p.hostname.lower() if p.hostname else ""
    if not hostname:
        raise ValueError("Hostname missing")
    # Determine port handling
    port = p.port
    userinfo = ""
    if p.username:
        userinfo = p.username
        if p.password is not None:
            userinfo += f":{p.password}"
        userinfo += "@"
    # Remove default ports
    default_port = 80 if scheme == "http" else 443
    netloc = f"{userinfo}{hostname}"
    if port and port != default_port:
        netloc = f"{netloc}:{port}"
    # Collapse multiple slashes in path
    path = p.path or ""
    if path:
        path = re.sub(r"/{2,}", "/", path)
    query = p.query or ""
    fragment = ""  # remove fragment
    new_parts = (scheme, netloc, path, p.params, query, fragment)
    return urlunparse(new_parts)

def is_page_url(norm_url: str) -> bool:
    # Heuristic based on extension or lack thereof
    p = urlparse(norm_url)
    path = p.path or ""
    if not path or path.endswith("/"):
        return True
    filename = path.rsplit("/", 1)[-1]
    if "." not in filename:
        return True
    ext = "." + filename.split(".")[-1]
    return ext.lower() in PAGE_EXTS

def read_blocklist(path: Path) -> set:
    blocked = set()
    try:
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                blocked.add(s.lower())
    except OSError as e:
        raise
    return blocked

def validate_output_dir(out_path: Path):
    parent = out_path.parent
    if parent and not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)

def load_cdx_json(path: Path):
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"ERROR: Input CDX file not found: {path}", file=sys.stderr)
        sys.exit(3)
    except OSError as e:
        print(f"ERROR: Cannot read CDX input file: {e}", file=sys.stderr)
        sys.exit(4)
    except json.JSONDecodeError as e:
        print(f"ERROR: Malformed JSON in CDX file: {e}", file=sys.stderr)
        sys.exit(7)
    if not isinstance(data, list):
        print("ERROR: CDX JSON must be a list of capture objects", file=sys.stderr)
        sys.exit(7)
    return data

def parse_args():
    ap = argparse.ArgumentParser(prog="plan_builder.py", add_help=True)
    ap.add_argument("--cdx", required=True, help="Input CDX JSON file path")
    ap.add_argument("--out-json", required=True, help="Output plans JSON file path")
    ap.add_argument("--block-hosts", help="Text file with hostnames to block for assets")
    ap.add_argument("--only-page", help="Restrict to single page URL (overrides domain scope)")
    return ap.parse_args()

def validate_inputs(args):
    cdx_path = Path(args.cdx)
    if not cdx_path.exists():
        print(f"ERROR: CDX input file missing: {cdx_path}", file=sys.stderr)
        sys.exit(3)
    # Block hosts file if provided
    block_hosts_path = None
    blocked_hosts = set()
    if args.block_hosts:
        block_hosts_path = Path(args.block_hosts)
        if not block_hosts_path.exists():
            print(f"ERROR: Block hosts file missing: {block_hosts_path}", file=sys.stderr)
            sys.exit(3)
        try:
            blocked_hosts = read_blocklist(block_hosts_path)
        except OSError as e:
            print(f"ERROR: Cannot read block hosts file: {e}", file=sys.stderr)
            sys.exit(4)
    # Validate --only-page if provided
    normalized_only_page = None
    if args.only_page:
        try:
            normalized_only_page = normalize_url(args.only_page)
        except Exception as e:
            print(f"ERROR: --only-page must be a valid HTTP/HTTPS URL: {e}", file=sys.stderr)
            sys.exit(2)
    # Validate output path creatable
    out_path = Path(args.out_json)
    try:
        validate_output_dir(out_path)
    except OSError as e:
        print(f"ERROR: Cannot create output directory: {e}", file=sys.stderr)
        sys.exit(4)
    return cdx_path, out_path, block_hosts_path, blocked_hosts, normalized_only_page

def host_from_url(norm_url: str) -> str:
    return (urlparse(norm_url).hostname or "").lower()

def main():
    args = parse_args()
    cdx_path, out_path, block_hosts_path, blocked_hosts, normalized_only_page = validate_inputs(args)
    start_time = time.time()
    cdx_list = load_cdx_json(cdx_path)
    total_in = len(cdx_list)

    errors = []
    pages_map = {}  # key: (url, day) -> {"timestamp": ts, "url": url}
    assets_by_digest = {}  # key: digest -> {"ts": ts, "url": url, "digest": digest, "host": host}
    assets_by_url = {}  # key: url -> {"ts": ts, "url": url, "digest": "", "host": host}

    # Progress: Normalizing
    processed = 0
    print(f"Plan Building: Normalizing URLs... (0/{total_in} processed)")
    sys.stdout.flush()
    progress_step = max(1, total_in // 10) if total_in else 1

    for idx, cap in enumerate(cdx_list):
        processed += 1
        # Validate per-capture fields
        if not isinstance(cap, dict):
            errors.append({
                "timestamp": iso_utc_now(),
                "level": "WARNING",
                "stage": "input_validation",
                "message": "Capture is not an object",
                "context": {"capture_index": idx},
                "recoverable": True
            })
            continue
        ts = cap.get("timestamp")
        url = cap.get("original_url")
        if not ts or not isinstance(ts, str):
            errors.append({
                "timestamp": iso_utc_now(),
                "level": "WARNING",
                "stage": "input_validation",
                "message": "Missing or invalid timestamp",
                "context": {"capture_index": idx},
                "recoverable": True
            })
            continue
        # Basic timestamp sanity (YYYYMMDDHHMMSS)
        if not re.fullmatch(r"\d{14}", ts):
            errors.append({
                "timestamp": iso_utc_now(),
                "level": "WARNING",
                "stage": "input_validation",
                "message": "Timestamp not in YYYYMMDDHHMMSS format",
                "context": {"capture_index": idx, "timestamp": ts},
                "recoverable": True
            })
            continue
        if not url or not isinstance(url, str):
            errors.append({
                "timestamp": iso_utc_now(),
                "level": "WARNING",
                "stage": "input_validation",
                "message": "Missing or invalid original_url",
                "context": {"capture_index": idx},
                "recoverable": True
            })
            continue
        try:
            norm_url = normalize_url(url)
        except Exception as e:
            errors.append({
                "timestamp": iso_utc_now(),
                "level": "WARNING",
                "stage": "normalization",
                "message": "Invalid URL could not be normalized",
                "context": {"original_url": url, "capture_index": idx, "error": str(e)},
                "recoverable": True
            })
            continue

        # Apply --only-page filter if provided
        if normalized_only_page and norm_url != normalized_only_page:
            if processed % progress_step == 0 or processed == total_in:
                print(f"Plan Building: Normalizing URLs... ({processed}/{total_in} processed)")
                sys.stdout.flush()
            continue

        # Classification and collection
        try:
            if is_page_url(norm_url):
                day = ts[:10 - 2] if False else ts[:8]  # keep YYYYMMDD
                key = (norm_url, day)
                rec = pages_map.get(key)
                if rec is None or ts < rec["timestamp"] or (ts == rec["timestamp"] and norm_url < rec["url"]):
                    pages_map[key] = {"timestamp": ts, "url": norm_url}
            else:
                digest = cap.get("digest")
                digest = "" if digest is None else str(digest)
                dig = digest.strip()
                host = (cap.get("original_host") or host_from_url(norm_url) or "").lower()
                if dig:
                    rec = assets_by_digest.get(dig)
                    if rec is None or ts < rec["ts"] or (ts == rec["ts"] and norm_url < rec["url"]):
                        assets_by_digest[dig] = {"ts": ts, "url": norm_url, "digest": dig, "host": host}
                else:
                    rec = assets_by_url.get(norm_url)
                    if rec is None or ts < rec["ts"]:
                        assets_by_url[norm_url] = {"ts": ts, "url": norm_url, "digest": "", "host": host}
        except Exception as e:
            errors.append({
                "timestamp": iso_utc_now(),
                "level": "WARNING",
                "stage": "classification",
                "message": "Unexpected error during classification",
                "context": {"capture_index": idx, "error": str(e)},
                "recoverable": True
            })
            continue

        if processed % progress_step == 0 or processed == total_in:
            print(f"Plan Building: Normalizing URLs... ({processed}/{total_in} processed)")
            sys.stdout.flush()

    # Build pages output
    pages_list = [{"timestamp": v["timestamp"], "original_url": v["url"]} for v in pages_map.values()]
    pages_list.sort(key=lambda x: (x["timestamp"], x["original_url"]))

    # Build assets output before blocklist
    assets_combined = []
    for dig, v in assets_by_digest.items():
        assets_combined.append({"rep_timestamp": v["ts"], "original_url": v["url"], "digest": v["digest"], "host": v["host"]})
    for url_key, v in assets_by_url.items():
        assets_combined.append({"rep_timestamp": v["ts"], "original_url": v["url"], "digest": v["digest"], "host": v["host"]})

    print(f"Plan Building: Classifying content... (pages: {len(pages_list)}, assets: {len(assets_combined)})")
    sys.stdout.flush()

    # Apply blocklist to assets
    blocked_count = 0
    if blocked_hosts:
        new_assets = []
        for a in assets_combined:
            host = (a.get("host") or host_from_url(a["original_url"])).lower()
            if host in blocked_hosts:
                blocked_count += 1
            else:
                new_assets.append(a)
        assets_combined = new_assets
    else:
        blocked_count = 0

    print(f"Plan Building: Applying blocklist... ({blocked_count} assets blocked)")
    sys.stdout.flush()

    # Remove helper 'host' field and sort deterministically
    for a in assets_combined:
        if "host" in a:
            del a["host"]
    assets_combined.sort(key=lambda x: (x["rep_timestamp"], x["original_url"]))

    # Prepare output JSON
    end_time = time.time()
    out_obj = {
        "module": "plan_builder",
        "timestamp": iso_utc_now(),
        "config": {
            "cdx_file": str(cdx_path),
            "block_hosts_file": str(block_hosts_path) if block_hosts_path else None,
            "only_page": normalized_only_page if normalized_only_page else None,
            "blocked_hosts_count": len(blocked_hosts)
        },
        "data": {
            "pages": pages_list,
            "assets": assets_combined
        },
        "stats": {
            "total_cdx_captures": sum(1 for _ in cdx_list) if not normalized_only_page else (len(pages_list) + len(assets_by_digest) + len(assets_by_url)),
            "unique_pages": len(pages_list),
            "unique_assets": len(assets_combined),
            "assets_blocked": blocked_count,
            "processing_time_seconds": round(end_time - start_time, 3)
        },
        "errors": errors
    }

    # Write output
    try:
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(out_obj, f, ensure_ascii=False, indent=2)
    except OSError as e:
        print(f"ERROR: Cannot write output file: {e}", file=sys.stderr)
        sys.exit(4)

    print("Plan Building: ████████████████ 100% Complete")
    sys.exit(0)

if __name__ == "__main__":
    main()
