#!/usr/bin/env python3
import argparse
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlparse, urlunparse
from datetime import datetime
from collections import defaultdict
from typing import Dict, List, Set, Tuple, Optional

def normalize_url(url: str) -> str:
    """Normalize URL according to spec."""
    try:
        parsed = urlparse(url)
        
        # Only http/https
        if parsed.scheme.lower() not in ('http', 'https'):
            return url
        
        # Lowercase scheme and host
        scheme = parsed.scheme.lower()
        netloc = parsed.hostname.lower() if parsed.hostname else ''
        
        # Add port if non-default
        port = parsed.port
        if port and not ((scheme == 'http' and port == 80) or 
                        (scheme == 'https' and port == 443)):
            netloc = f"{netloc}:{port}"
        
        # Collapse multiple slashes in path
        path = parsed.path
        while '//' in path:
            path = path.replace('//', '/')
        
        # Reconstruct without fragment
        return urlunparse((scheme, netloc, path, parsed.params, 
                          parsed.query, ''))
    except:
        return url

def is_page_url(url: str) -> bool:
    """Determine if URL is a page based on extension."""
    page_exts = {'.html', '.htm', '.php', '.asp', '.aspx', '.jsp', '.cgi'}
    
    try:
        path = urlparse(url).path.lower()
        if '.' not in path.split('/')[-1]:  # No extension
            return True
        
        for ext in page_exts:
            if path.endswith(ext):
                return True
        return False
    except:
        return False

def load_blocklist(filepath: Path) -> Set[str]:
    """Load hostname blocklist."""
    hosts = set()
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    hosts.add(line.lower())
    except Exception as e:
        print(f"Error reading blocklist: {e}", file=sys.stderr)
        sys.exit(4)
    return hosts

def show_progress(message: str, current: int = 0, total: int = 0):
    """Display progress information."""
    if total > 0:
        percent = int((current / total) * 100)
        bar_length = 20
        filled = int(bar_length * current / total)
        bar = '█' * filled + '░' * (bar_length - filled)
        print(f"\rPlan Building: {message} {bar} {percent}% ({current}/{total})", 
              end='', flush=True)
    else:
        print(f"\rPlan Building: {message}", end='', flush=True)

def main():
    parser = argparse.ArgumentParser(description='Build download plans from CDX data')
    parser.add_argument('--cdx', required=True, help='Input CDX JSON file')
    parser.add_argument('--out-json', required=True, help='Output plans JSON file')
    parser.add_argument('--block-hosts', help='Text file with hostnames to block')
    parser.add_argument('--only-page', help='Restrict to single page URL')
    
    args = parser.parse_args()
    start_time = time.time()
    
    # Validate inputs
    cdx_path = Path(args.cdx)
    if not cdx_path.exists():
        print(f"Error: CDX file not found: {args.cdx}", file=sys.stderr)
        sys.exit(3)
    
    out_path = Path(args.out_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Load blocklist
    blocked_hosts = set()
    if args.block_hosts:
        block_path = Path(args.block_hosts)
        if not block_path.exists():
            print(f"Error: Block hosts file not found: {args.block_hosts}", 
                  file=sys.stderr)
            sys.exit(3)
        blocked_hosts = load_blocklist(block_path)
    
    # Normalize only-page URL if provided
    only_page_normalized = None
    if args.only_page:
        if not args.only_page.startswith(('http://', 'https://')):
            print(f"Error: --only-page must be valid HTTP/HTTPS URL", file=sys.stderr)
            sys.exit(2)
        only_page_normalized = normalize_url(args.only_page)
    
    # Load CDX data
    try:
        with open(cdx_path, 'r', encoding='utf-8') as f:
            cdx_data = json.load(f)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in CDX file: {e}", file=sys.stderr)
        sys.exit(7)
    except Exception as e:
        print(f"Error reading CDX file: {e}", file=sys.stderr)
        sys.exit(4)
    
    # Extract captures
    if 'data' not in cdx_data or 'captures' not in cdx_data['data']:
        print("Error: CDX file missing data.captures", file=sys.stderr)
        sys.exit(7)
    
    captures = cdx_data['data']['captures']
    total_captures = len(captures)
    
    # Process captures
    pages_by_url_day = defaultdict(list)
    assets_by_digest = defaultdict(list)
    assets_by_url = defaultdict(list)
    errors = []
    assets_blocked = 0
    
    show_progress("Normalizing URLs...", 0, total_captures)
    
    for idx, capture in enumerate(captures):
        show_progress("Normalizing URLs...", idx + 1, total_captures)
        
        try:
            # Required fields
            if 'original_url' not in capture or 'timestamp' not in capture:
                errors.append({
                    "timestamp": datetime.utcnow().isoformat() + 'Z',
                    "level": "WARNING",
                    "stage": "data_validation",
                    "message": "Capture missing required fields",
                    "context": {"capture_index": idx},
                    "recoverable": True
                })
                continue
            
            orig_url = capture['original_url']
            timestamp = capture['timestamp']
            
            # Normalize URL
            normalized_url = normalize_url(orig_url)
            
            # Apply only-page filter
            if only_page_normalized and normalized_url != only_page_normalized:
                continue
            
            # Extract host for blocklist check
            try:
                host = urlparse(orig_url).hostname.lower() if urlparse(orig_url).hostname else ''
            except:
                host = ''
            
            # Classify as page or asset
            if is_page_url(normalized_url):
                # Pages: group by URL and day
                day = timestamp[:8]  # YYYYMMDD
                key = (normalized_url, day)
                pages_by_url_day[key].append({
                    'timestamp': timestamp,
                    'original_url': normalized_url
                })
            else:
                # Assets: check blocklist
                if host in blocked_hosts:
                    assets_blocked += 1
                    continue
                
                # Create asset entry
                asset = {
                    'rep_timestamp': timestamp,
                    'original_url': normalized_url,
                    'digest': capture.get('digest', '')
                }
                
                # Group by digest if available, else by URL
                if asset['digest']:
                    assets_by_digest[asset['digest']].append(asset)
                else:
                    assets_by_url[normalized_url].append(asset)
                    
        except Exception as e:
            errors.append({
                "timestamp": datetime.utcnow().isoformat() + 'Z',
                "level": "WARNING",
                "stage": "url_processing",
                "message": str(e),
                "context": {"original_url": capture.get('original_url', ''), 
                           "capture_index": idx},
                "recoverable": True
            })
    
    print()  # New line after progress
    
    # Build pages plan (first per URL per day)
    show_progress("Building pages plan...")
    pages_plan = []
    for (url, day), captures in pages_by_url_day.items():
        # Sort by timestamp and take first
        captures.sort(key=lambda x: x['timestamp'])
        pages_plan.append(captures[0])
    
    # Sort pages by timestamp then URL
    pages_plan.sort(key=lambda x: (x['timestamp'], x['original_url']))
    
    # Build assets plan (deduplicated)
    show_progress("Building assets plan...")
    assets_plan = []
    
    # Process digest-grouped assets
    for digest, assets in assets_by_digest.items():
        # Sort by timestamp and take first
        assets.sort(key=lambda x: x['rep_timestamp'])
        assets_plan.append(assets[0])
    
    # Process URL-grouped assets (no digest)
    for url, assets in assets_by_url.items():
        # Sort by timestamp and take first
        assets.sort(key=lambda x: x['rep_timestamp'])
        assets_plan.append(assets[0])
    
    # Sort assets by timestamp then URL
    assets_plan.sort(key=lambda x: (x['rep_timestamp'], x['original_url']))
    
    print()  # New line
    show_progress("████████████████████ 100% Complete")
    print()  # Final newline
    
    # Build output
    output = {
        "module": "plan_builder",
        "timestamp": datetime.utcnow().isoformat() + 'Z',
        "config": {
            "cdx_file": str(cdx_path),
            "block_hosts_file": str(args.block_hosts) if args.block_hosts else None,
            "only_page": args.only_page,
            "blocked_hosts_count": len(blocked_hosts)
        },
        "data": {
            "pages": pages_plan,
            "assets": assets_plan
        },
        "stats": {
            "total_cdx_captures": total_captures,
            "unique_pages": len(pages_plan),
            "unique_assets": len(assets_plan),
            "assets_blocked": assets_blocked,
            "processing_time_seconds": round(time.time() - start_time, 1)
        },
        "errors": errors
    }
    
    # Write output
    try:
        with open(out_path, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"Error writing output file: {e}", file=sys.stderr)
        sys.exit(4)
    
    print(f"Plans written to: {out_path}")
    print(f"Pages: {len(pages_plan)}, Assets: {len(assets_plan)}")

if __name__ == '__main__':
    main()
