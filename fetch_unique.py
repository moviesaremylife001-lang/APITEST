#!/usr/bin/env python3
"""
fetch_unique.py - Download unique assets and pages from Wayback Machine
"""

import argparse
import json
import hashlib
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Set
from urllib.parse import urljoin, urlparse

import requests
from tqdm import tqdm


MIME_TO_EXT = {
    'text/css': '.css',
    'application/javascript': '.js',
    'text/javascript': '.js',
    'image/jpeg': '.jpg',
    'image/png': '.png',
    'image/gif': '.gif',
    'image/svg+xml': '.svg',
    'image/webp': '.webp',
    'image/x-icon': '.ico',
    'application/pdf': '.pdf',
    'text/html': '.html',
    'application/json': '.json',
    'application/xml': '.xml',
    'text/xml': '.xml',
    'application/font-woff': '.woff',
    'application/font-woff2': '.woff2',
    'font/woff': '.woff',
    'font/woff2': '.woff2',
    'font/ttf': '.ttf',
    'font/otf': '.otf',
    'application/x-font-ttf': '.ttf',
    'application/x-font-otf': '.otf',
}

BLOCKLIST_DOMAINS = {
    'web.archive.org', 'archive.org', 'archive.is',
    'google-analytics.com', 'googletagmanager.com',
    'doubleclick.net', 'facebook.com', 'twitter.com',
    'googleapis.com', 'gstatic.com', 'cloudflare.com',
    'jquery.com', 'bootstrapcdn.com', 'unpkg.com',
    'cdnjs.cloudflare.com', 'cdn.jsdelivr.net'
}


class DownloadManager:
    def __init__(self, max_workers: int, wait_seconds: float, max_tries: int, 
                 timeout_seconds: int, user_agent: str):
        self.max_workers = min(max_workers, 8)
        self.wait_seconds = wait_seconds
        self.max_tries = max_tries
        self.timeout_seconds = timeout_seconds
        self.user_agent = user_agent
        self.last_request_time = threading.local()
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': user_agent})
        
    def _rate_limit(self):
        """Enforce rate limiting per thread"""
        if not hasattr(self.last_request_time, 'time'):
            self.last_request_time.time = 0
            
        elapsed = time.time() - self.last_request_time.time
        if elapsed < self.wait_seconds:
            sleep_time = self.wait_seconds - elapsed + (0.1 * time.time() % 1)
            time.sleep(sleep_time)
            
        self.last_request_time.time = time.time()
        
    def download_asset(self, url: str, output_path: Path, 
                      expected_digest: Optional[str] = None) -> Tuple[bool, int, str, str]:
        """Download asset with streaming and digest verification"""
        for attempt in range(self.max_tries):
            try:
                self._rate_limit()
                
                response = self.session.get(url, stream=True, timeout=self.timeout_seconds)
                response.raise_for_status()
                
                content_type = response.headers.get('content-type', '').split(';')[0].strip()
                total_bytes = 0
                hasher = hashlib.md5()
                
                temp_path = output_path.with_suffix('.tmp')
                temp_path.parent.mkdir(parents=True, exist_ok=True)
                
                with open(temp_path, 'wb') as f:
                    for chunk in response.iter_content(chunk_size=8192):
                        if chunk:
                            f.write(chunk)
                            hasher.update(chunk)
                            total_bytes += len(chunk)
                            
                digest = hasher.hexdigest()
                
                if expected_digest and expected_digest != digest:
                    temp_path.unlink()
                    return False, 0, content_type, digest
                    
                # Determine final filename
                ext = get_extension(content_type, url)
                final_path = output_path.parent / safe_filename(digest, ext)
                
                if final_path.exists():
                    temp_path.unlink()
                    return True, total_bytes, content_type, digest
                    
                temp_path.rename(final_path)
                return True, total_bytes, content_type, digest
                
            except Exception as e:
                if attempt < self.max_tries - 1:
                    time.sleep(2 ** attempt)
                    continue
                return False, 0, '', ''
                
        return False, 0, '', ''


def get_extension(content_type: str, url: str) -> str:
    """Determine file extension from content type or URL"""
    if content_type and content_type in MIME_TO_EXT:
        return MIME_TO_EXT[content_type]
        
    parsed = urlparse(url)
    path = parsed.path.rstrip('/')
    if '.' in path:
        ext = path.split('.')[-1].lower()
        if len(ext) <= 4 and ext.isalnum():
            return f'.{ext}'
            
    return ''


def safe_filename(digest: str, extension: str) -> str:
    """Create safe Windows filename"""
    clean_digest = re.sub(r'[<>:"/\\|?*]', '_', digest)
    if len(clean_digest) > 100:
        clean_digest = clean_digest[:100]
    return f"digest_{clean_digest}{extension}"


def normalize_url(url: str) -> str:
    """Normalize URL for consistency"""
    url = url.strip()
    if url.startswith('//'):
        url = 'http:' + url
    elif not url.startswith(('http://', 'https://')):
        url = 'http://' + url
        
    parsed = urlparse(url.lower())
    path = parsed.path.rstrip('/') or '/'
    
    normalized = f"{parsed.scheme}://{parsed.netloc}{path}"
    if parsed.query:
        normalized += f"?{parsed.query}"
        
    return normalized


def extract_asset_urls(content: str, base_url: str) -> Set[str]:
    """Extract asset URLs from HTML/CSS content"""
    urls = set()
    
    # HTML patterns
    html_patterns = [
        r'<img[^>]+src=["\']([^"\']+)["\']',
        r'<script[^>]+src=["\']([^"\']+)["\']',
        r'<link[^>]+href=["\']([^"\']+)["\']',
        r'<video[^>]+src=["\']([^"\']+)["\']',
        r'<audio[^>]+src=["\']([^"\']+)["\']',
        r'<source[^>]+src=["\']([^"\']+)["\']',
        r'background-image:\s*url\(["\']?([^"\')\s]+)["\']?\)',
    ]
    
    # CSS patterns
    css_patterns = [
        r'url\(["\']?([^"\')\s]+)["\']?\)',
        r'@import\s+["\']([^"\']+)["\']',
        r'@import\s+url\(["\']?([^"\')\s]+)["\']?\)',
    ]
    
    all_patterns = html_patterns + css_patterns
    
    for pattern in all_patterns:
        for match in re.finditer(pattern, content, re.IGNORECASE):
            url = match.group(1)
            if url and not url.startswith(('data:', 'javascript:', '#')):
                absolute_url = urljoin(base_url, url)
                normalized = normalize_url(absolute_url)
                
                parsed = urlparse(normalized)
                if parsed.netloc and parsed.netloc not in BLOCKLIST_DOMAINS:
                    urls.add(normalized)
                    
    return urls


def run_wget_windows(cmd_args: List[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    """Run wget with Windows compatibility"""
    try:
        result = subprocess.run(
            cmd_args,
            cwd=cwd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )
        return result
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            args=cmd_args,
            returncode=-1,
            stdout='',
            stderr='Timeout expired'
        )


def download_page_wget(timestamp: str, original_url: str, mirror_dir: Path,
                      wait: float, tries: int, timeout: int, user_agent: str) -> Tuple[bool, Path, int]:
    """Download page with requisites using wget"""
    wayback_url = f"https://web.archive.org/web/{timestamp}/{original_url}"
    page_dir = mirror_dir / 'pages' / f'ts_{timestamp}'
    page_dir.mkdir(parents=True, exist_ok=True)
    
    cmd_args = [
        'wget',
        '--page-requisites',
        '--no-parent',
        '--adjust-extension',
        '--domains=web.archive.org',
        f'--include-directories=/web/{timestamp}/,/web/{timestamp}im_/,/web/{timestamp}js_/,/web/{timestamp}cs_/,/web/{timestamp}if_/,/web/{timestamp}id_/',
        f'--wait={wait}',
        '--random-wait',
        f'--tries={tries}',
        f'--timeout={timeout}',
        '--restrict-file-names=windows',
        f'--directory-prefix={page_dir}',
        f'--user-agent={user_agent}',
        wayback_url
    ]
    
    result = run_wget_windows(cmd_args, Path.cwd(), timeout * 2)
    
    if result.returncode == 0:
        # Find main HTML file
        parsed = urlparse(original_url)
        expected_path = page_dir / 'web.archive.org' / 'web' / timestamp / parsed.netloc
        
        for html_file in expected_path.rglob('*.html'):
            return True, html_file, html_file.stat().st_size
            
        # Try without extension
        for file in expected_path.rglob('*'):
            if file.is_file() and not file.suffix:
                return True, file, file.stat().st_size
                
    return False, Path(), 0


def main():
    parser = argparse.ArgumentParser(description='Download unique assets and pages from Wayback Machine')
    parser.add_argument('--plans', required=True, type=Path, help='Input plans JSON')
    parser.add_argument('--mirror', required=True, type=Path, help='Mirror directory')
    parser.add_argument('--out-json', required=True, type=Path, help='Output manifest JSON')
    parser.add_argument('--concurrency', type=int, default=4, help='Max concurrent downloads')
    parser.add_argument('--wait', type=float, default=0.5, help='Wait seconds between requests')
    parser.add_argument('--tries', type=int, default=2, help='Max retry attempts')
    parser.add_argument('--timeout', type=int, default=45, help='Timeout seconds')
    parser.add_argument('--user-agent', default='WaybackOSINT/1.0 (+win)', help='User-Agent header')
    
    args = parser.parse_args()
    
    # Validate inputs
    if not args.plans.exists():
        print(f"Error: Plans file not found: {args.plans}")
        return 6
        
    args.concurrency = min(args.concurrency, 8)
    
    # Load plans
    try:
        with open(args.plans, 'r', encoding='utf-8') as f:
            plans = json.load(f)
    except Exception as e:
        print(f"Error: Failed to load plans: {e}")
        return 6
        
    # Create directories
    assets_dir = args.mirror / 'assets'
    pages_dir = args.mirror / 'pages'
    
    try:
        assets_dir.mkdir(parents=True, exist_ok=True)
        pages_dir.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        print(f"Error: Failed to create directories: {e}")
        return 6
        
    # Initialize download manager
    dm = DownloadManager(args.concurrency, args.wait, args.tries, args.timeout, args.user_agent)
    
    # Results tracking
    results = {
        'module': 'fetch_unique',
        'timestamp': datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'),
        'config': {
            'plans_file': str(args.plans),
            'mirror_dir': str(args.mirror),
            'concurrency': args.concurrency,
            'wait_seconds': args.wait,
            'max_tries': args.tries,
            'timeout_seconds': args.timeout
        },
        'data': {
            'assets': [],
            'pages': []
        },
        'stats': {
            'pass_a_assets': 0,
            'pass_a_skipped': 0,
            'pass_a_failed': 0,
            'pass_b_pages': 0,
            'pass_b_failed': 0,
            'pass_c_backfilled': 0,
            'total_bytes_downloaded': 0,
            'total_time_seconds': 0
        },
        'errors': []
    }
    
    start_time = time.time()
    
    # PASS A: Download Assets
    print("\nPass A - Assets:")
    asset_urls_seen = set()
    
    with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
        futures = {}
        
        for asset in plans['data']['assets']:
            timestamp = asset['rep_timestamp']
            original_url = asset['original_url']
            digest = asset.get('digest', '')
            
            asset_urls_seen.add(normalize_url(original_url))
            
            # Build Wayback URL
            wayback_url = f"https://web.archive.org/web/{timestamp}id_/{original_url}"
            
            # Check if already exists
            if digest:
                ext = get_extension('', original_url)
                target_path = assets_dir / safe_filename(digest, ext)
                if target_path.exists():
                    results['stats']['pass_a_skipped'] += 1
                    continue
                    
            output_path = assets_dir / 'temp'
            future = executor.submit(dm.download_asset, wayback_url, output_path, digest)
            futures[future] = (timestamp, original_url, wayback_url)
            
        # Process results with progress bar
        with tqdm(total=len(futures), desc="Assets", unit="file") as pbar:
            for future in as_completed(futures):
                timestamp, original_url, wayback_url = futures[future]
                success, bytes_downloaded, content_type, actual_digest = future.result()
                
                if success:
                    ext = get_extension(content_type, original_url)
                    local_path = assets_dir / safe_filename(actual_digest, ext)
                    
                    results['data']['assets'].append({
                        'rep_timestamp': timestamp,
                        'original_url': original_url,
                        'replay_url': wayback_url,
                        'local_path': str(local_path),
                        'digest': actual_digest,
                        'bytes': bytes_downloaded,
                        'content_type': content_type,
                        'source': 'plan'
                    })
                    
                    results['stats']['pass_a_assets'] += 1
                    results['stats']['total_bytes_downloaded'] += bytes_downloaded
                else:
                    results['stats']['pass_a_failed'] += 1
                    results['errors'].append({
                        'timestamp': datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'),
                        'level': 'ERROR',
                        'stage': 'pass_a_download',
                        'message': 'Failed to download asset',
                        'context': {
                            'original_url': original_url,
                            'replay_url': wayback_url
                        },
                        'recoverable': True
                    })
                    
                pbar.update(1)
                
    # PASS B: Download Pages
    print("\nPass B - Pages:")
    downloaded_pages = []
    
    with tqdm(total=len(plans['data']['pages']), desc="Pages", unit="page") as pbar:
        for page in plans['data']['pages']:
            timestamp = page['timestamp']
            original_url = page['original_url']
            
            success, local_path, bytes_downloaded = download_page_wget(
                timestamp, original_url, args.mirror,
                args.wait, args.tries, args.timeout, args.user_agent
            )
            
            if success:
                results['data']['pages'].append({
                    'timestamp': timestamp,
                    'original_url': original_url,
                    'replay_url': f"https://web.archive.org/web/{timestamp}/{original_url}",
                    'local_path': str(local_path),
                    'bytes': bytes_downloaded,
                    'content_type': 'text/html',
                    'http_status': 200
                })
                
                results['stats']['pass_b_pages'] += 1
                results['stats']['total_bytes_downloaded'] += bytes_downloaded
                downloaded_pages.append((local_path, original_url))
            else:
                results['stats']['pass_b_failed'] += 1
                results['errors'].append({
                    'timestamp': datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'),
                    'level': 'ERROR',
                    'stage': 'pass_b_download',
                    'message': 'Failed to download page with wget',
                    'context': {
                        'original_url': original_url,
                        'timestamp': timestamp
                    },
                    'recoverable': True
                })
                
            pbar.update(1)
            
    # PASS C: Backfill Assets
    print("\nPass C - Backfill:")
    backfill_urls = set()
    
    # Scan downloaded files for asset references
    for page_path, base_url in downloaded_pages:
        try:
            with open(page_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
            found_urls = extract_asset_urls(content, base_url)
            for url in found_urls:
                normalized = normalize_url(url)
                if normalized not in asset_urls_seen:
                    backfill_urls.add(normalized)
                    
        except Exception:
            pass
            
    # Also scan CSS files
    for css_path in pages_dir.rglob('*.css'):
        try:
            with open(css_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
            # Use parent directory URL as base
            found_urls = extract_asset_urls(content, 'http://example.com/')
            for url in found_urls:
                normalized = normalize_url(url)
                if normalized not in asset_urls_seen:
                    backfill_urls.add(normalized)
                    
        except Exception:
            pass
            
    # Download backfill assets
    if backfill_urls:
        with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            futures = {}
            
            for url in backfill_urls:
                # Use recent timestamp
                timestamp = '20250101120000'
                wayback_url = f"https://web.archive.org/web/{timestamp}id_/{url}"
                output_path = assets_dir / 'temp'
                
                future = executor.submit(dm.download_asset, wayback_url, output_path)
                futures[future] = (timestamp, url, wayback_url)
                
            with tqdm(total=len(futures), desc="Backfill", unit="file") as pbar:
                for future in as_completed(futures):
                    timestamp, original_url, wayback_url = futures[future]
                    success, bytes_downloaded, content_type, actual_digest = future.result()
                    
                    if success:
                        ext = get_extension(content_type, original_url)
                        local_path = assets_dir / safe_filename(actual_digest, ext)
                        
                        results['data']['assets'].append({
                            'rep_timestamp': timestamp,
                            'original_url': original_url,
                            'replay_url': wayback_url,
                            'local_path': str(local_path),
                            'digest': actual_digest,
                            'bytes': bytes_downloaded,
                            'content_type': content_type,
                            'source': 'backfill'
                        })
                        
                        results['stats']['pass_c_backfilled'] += 1
                        results['stats']['total_bytes_downloaded'] += bytes_downloaded
                        
                    pbar.update(1)
                    
    # Calculate final stats
    results['stats']['total_time_seconds'] = round(time.time() - start_time, 1)
    
    # Check if anything succeeded
    total_success = (results['stats']['pass_a_assets'] + 
                    results['stats']['pass_b_pages'] + 
                    results['stats']['pass_c_backfilled'])
                    
    if total_success == 0 and len(plans['data']['assets']) + len(plans['data']['pages']) > 0:
        print("Error: All downloads failed")
        return 6
        
    # Write output
    try:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out_json, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
            
        print(f"\nDownload complete:")
        print(f"  Assets: {results['stats']['pass_a_assets']} downloaded, "
              f"{results['stats']['pass_a_skipped']} skipped, "
              f"{results['stats']['pass_a_failed']} failed")
        print(f"  Pages: {results['stats']['pass_b_pages']} downloaded, "
              f"{results['stats']['pass_b_failed']} failed")
        print(f"  Backfill: {results['stats']['pass_c_backfilled']} new assets")
        print(f"  Total: {results['stats']['total_bytes_downloaded']:,} bytes in "
              f"{results['stats']['total_time_seconds']}s")
              
        return 0
        
    except Exception as e:
        print(f"Error: Failed to write output: {e}")
        return 6


if __name__ == '__main__':
    exit(main())
