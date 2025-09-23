#!/usr/bin/env python3
"""
Intel Scan - Extract URLs and scan for intelligence patterns in downloaded files
"""

import argparse
import json
import re
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urlunparse

class CompiledRule:
    def __init__(self, category: str, name: str, pattern: re.Pattern, description: str):
        self.category = category
        self.name = name
        self.pattern = pattern
        self.description = description

class ProcessResult:
    def __init__(self, urls: List[str] = None, matches: List[Dict] = None, timed_out: bool = False):
        self.urls = urls or []
        self.matches = matches or []
        self.timed_out = timed_out

class IntelScanner:
    def __init__(self, max_workers: int, file_timeout: int):
        self.max_workers = min(max_workers, 8)
        self.file_timeout = file_timeout
        self.results_lock = threading.Lock()
        self.progress_lock = threading.Lock()
        self.all_urls = defaultdict(lambda: {'count': 0, 'first_seen': None})
        self.all_matches = []
        self.files_processed = 0
        self.files_timed_out = 0
        self.total_files = 0
        self.errors = []
        
    def scan_files_parallel(self, file_list: List[Path], rules: List[CompiledRule], 
                          size_limit: int, blocked_hosts: Set[str]) -> Tuple[Dict, List]:
        """Process files in parallel with progress tracking"""
        self.total_files = len(file_list)
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self.scan_single_file, f, rules, size_limit): f 
                for f in file_list
            }
            
            for future in as_completed(futures):
                try:
                    result = future.result()
                    self.merge_results(result, futures[future], blocked_hosts)
                    self.update_progress()
                except Exception as e:
                    file_path = futures[future]
                    self.log_error(f"Failed to process {file_path}: {e}")
                    
        return self.all_urls, self.all_matches
    
    def scan_single_file(self, file_path: Path, rules: List[CompiledRule], 
                        size_limit: int) -> ProcessResult:
        """Process single file with timeout protection"""
        try:
            return process_with_timeout(
                scan_file_content, 
                (file_path, rules, size_limit), 
                self.file_timeout
            )
        except TimeoutError:
            with self.progress_lock:
                self.files_timed_out += 1
            return ProcessResult(urls=[], matches=[], timed_out=True)
    
    def merge_results(self, result: ProcessResult, file_path: Path, blocked_hosts: Set[str]):
        """Merge results from single file into global results"""
        with self.results_lock:
            # Process URLs
            for url in result.urls:
                if not is_url_blocked(url, blocked_hosts):
                    normalized = normalize_url(url)
                    if normalized:
                        self.all_urls[normalized]['count'] += 1
                        if self.all_urls[normalized]['first_seen'] is None:
                            self.all_urls[normalized]['first_seen'] = str(file_path)
            
            # Process matches
            self.all_matches.extend(result.matches)
            
            self.files_processed += 1
    
    def update_progress(self):
        """Update progress display"""
        with self.progress_lock:
            percent = int((self.files_processed / self.total_files) * 100)
            urls_found = len(self.all_urls)
            bar_width = 16
            filled = int(bar_width * self.files_processed / self.total_files)
            bar = '█' * filled + '░' * (bar_width - filled)
            
            print(f"\rIntel Scan: Scanning files... {bar} {percent}% ({self.files_processed}/{self.total_files}) - {urls_found} URLs found", 
                  end='', flush=True)
    
    def log_error(self, message: str):
        """Log error for later reporting"""
        with self.results_lock:
            self.errors.append({
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'level': 'ERROR',
                'stage': 'file_scanning',
                'message': message,
                'recoverable': True
            })

def process_with_timeout(func, args, timeout_seconds):
    """Cross-platform timeout implementation using threading"""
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

def should_scan_file(file_path: Path) -> bool:
    """Determine if file should be scanned based on extension"""
    # Files to scan
    text_extensions = {'.html', '.htm', '.css', '.js', '.txt', '.xml', '.json', 
                      '.php', '.asp', '.jsp', '.py', '.java', '.cpp', '.c', 
                      '.cs', '.rb', '.go', '.rs', '.conf', '.cfg', '.ini', 
                      '.yaml', '.yml', '.toml', '.csv', '.tsv', '.sql', '.log'}
    
    # Files to skip
    skip_extensions = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.svg', 
                      '.ico', '.mp4', '.avi', '.mp3', '.wav', '.pdf', '.zip', 
                      '.rar', '.exe', '.dll'}
    
    ext = file_path.suffix.lower()
    
    # Skip known binary files
    if ext in skip_extensions:
        return False
    
    # Scan known text files
    if ext in text_extensions:
        return True
    
    # Scan files without extension
    if not ext:
        return True
    
    # Default: skip unknown extensions
    return False

def decode_file_content(file_path: Path, size_limit: int) -> Optional[str]:
    """Try multiple encoding strategies"""
    try:
        with open(file_path, 'rb') as f:
            raw_bytes = f.read(size_limit)
    except Exception:
        return None
        
    encodings = ['utf-8', 'utf-8', 'cp1252', 'iso-8859-1']
    error_modes = ['strict', 'replace', 'replace', 'replace']
    
    for encoding, errors in zip(encodings, error_modes):
        try:
            return raw_bytes.decode(encoding, errors=errors)
        except UnicodeDecodeError:
            continue
            
    # Final fallback: extract printable ASCII characters
    return ''.join(chr(b) for b in raw_bytes if 32 <= b <= 126)

def extract_urls(content: str) -> List[str]:
    """Extract URLs from content using multiple patterns"""
    urls = []
    
    # HTML attributes
    attr_pattern = r'(?:src|href|action|data-url)\s*=\s*["\']([^"\']+)["\']'
    urls.extend(re.findall(attr_pattern, content, re.IGNORECASE))
    
    # CSS url()
    css_pattern = r'url\s*\(\s*["\']?([^"\')\s]+)["\']?\s*\)'
    urls.extend(re.findall(css_pattern, content, re.IGNORECASE))
    
    # Standalone URLs
    standalone_pattern = r'\b(?:https?|ftp)://[^\s<>"\']+' 
    urls.extend(re.findall(standalone_pattern, content))
    
    # Quoted URLs
    quoted_pattern = r'["\'](?:https?|ftp)://[^"\']+["\']'
    for match in re.findall(quoted_pattern, content):
        urls.append(match.strip('"\''))
    
    # Deobfuscate URLs
    deobfuscated = []
    for url in urls:
        clean_url = deobfuscate_url(url)
        if clean_url:
            deobfuscated.append(clean_url)
    
    return deobfuscated

def deobfuscate_url(url: str) -> str:
    """Apply deobfuscation transformations"""
    # Protocol substitution
    url = re.sub(r'hxxps?', 'https', url, flags=re.IGNORECASE)
    url = re.sub(r'h\*\*ps?', 'https', url, flags=re.IGNORECASE)
    url = url.replace('hxxp://', 'http://')
    url = url.replace('hxxps://', 'https://')
    url = url.replace('h**p://', 'http://')
    url = url.replace('h**ps://', 'https://')
    
    # Bracket removal
    url = re.sub(r'\[:\]', ':', url)
    url = re.sub(r'\[\.\]', '.', url)
    url = url.replace('[:]', ':')
    url = url.replace('[.]', '.')
    
    # Basic hex decoding
    try:
        if '\\x' in url:
            parts = url.split('\\x')
            decoded_parts = [parts[0]]
            for part in parts[1:]:
                if len(part) >= 2:
                    try:
                        decoded_parts.append(chr(int(part[:2], 16)) + part[2:])
                    except ValueError:
                        decoded_parts.append('\\x' + part)
                else:
                    decoded_parts.append('\\x' + part)
            url = ''.join(decoded_parts)
    except Exception:
        pass
    
    # Validate result
    try:
        parsed = urlparse(url)
        if parsed.scheme in ('http', 'https', 'ftp') and parsed.netloc:
            return url
    except Exception:
        pass
    
    return ''

def normalize_url(url: str) -> Optional[str]:
    """Normalize URL for deduplication"""
    try:
        parsed = urlparse(url)
        
        # Convert scheme and host to lowercase
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        
        # Remove default ports
        if ':' in netloc:
            host, port = netloc.rsplit(':', 1)
            if (scheme == 'http' and port == '80') or (scheme == 'https' and port == '443'):
                netloc = host
        
        # Clean up path
        path = parsed.path
        if path:
            # Collapse multiple slashes
            path = re.sub(r'/+', '/', path)
            # Remove trailing slash for directories
            if path.endswith('/') and len(path) > 1:
                path = path[:-1]
        
        # Reconstruct URL without fragment
        normalized = urlunparse((scheme, netloc, path, parsed.params, parsed.query, ''))
        return normalized
    except Exception:
        return None

def scan_file_content(file_path: Path, rules: List[CompiledRule], 
                     size_limit: int) -> ProcessResult:
    """Scan single file for URLs and regex matches"""
    content = decode_file_content(file_path, size_limit)
    if not content:
        return ProcessResult()
    
    # Extract URLs
    urls = extract_urls(content)
    
    # Apply regex rules
    matches = []
    for rule in rules:
        for match in rule.pattern.finditer(content):
            left_context, right_context = extract_context(
                content, match.start(), match.end()
            )
            matches.append({
                'local_path': str(file_path),
                'category': rule.category,
                'match': match.group(),
                'start': match.start(),
                'end': match.end(),
                'context_left': left_context,
                'context_right': right_context,
                'rule_name': rule.name
            })
    
    return ProcessResult(urls=urls, matches=matches)

def extract_context(text: str, match_start: int, match_end: int, context_chars: int = 50) -> Tuple[str, str]:
    """Extract context around regex match"""
    left_start = max(0, match_start - context_chars)
    right_end = min(len(text), match_end + context_chars)
    
    left_context = text[left_start:match_start]
    right_context = text[match_end:right_end]
    
    # Clean up context
    left_context = ' '.join(left_context.split())
    right_context = ' '.join(right_context.split())
    
    return left_context, right_context

def load_and_compile_rules(rules_file: Path) -> List[CompiledRule]:
    """Load regex rules and compile patterns for performance"""
    with open(rules_file, 'r', encoding='utf-8') as f:
        rules_data = json.load(f)
    
    compiled_rules = []
    for rule in rules_data['rules']:
        flags = 0
        if 'IGNORECASE' in rule.get('flags', []):
            flags |= re.IGNORECASE
        if 'MULTILINE' in rule.get('flags', []):
            flags |= re.MULTILINE
        if 'DOTALL' in rule.get('flags', []):
            flags |= re.DOTALL
            
        try:
            compiled_pattern = re.compile(rule['pattern'], flags)
            compiled_rules.append(CompiledRule(
                category=rule['category'],
                name=rule['name'], 
                pattern=compiled_pattern,
                description=rule.get('description', '')
            ))
        except re.error as e:
            print(f"Warning: Failed to compile rule '{rule['name']}': {e}")
    
    return compiled_rules

def load_blocklist(block_hosts_file: Path) -> Set[str]:
    """Load blocked hostnames from text file"""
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
    """Check if URL hostname is in blocklist"""
    try:
        hostname = urlparse(url).netloc.lower()
        return hostname in blocked_hosts
    except Exception:
        return False

def collect_files_to_scan(mirror_dir: Path, size_limit: int) -> List[Path]:
    """Collect all files that should be scanned"""
    files_to_scan = []
    
    for file_path in mirror_dir.rglob('*'):
        if not file_path.is_file():
            continue
            
        # Check file size
        try:
            if file_path.stat().st_size > size_limit:
                continue
        except Exception:
            continue
        
        # Check if file should be scanned
        if should_scan_file(file_path):
            files_to_scan.append(file_path)
    
    return files_to_scan

def main():
    parser = argparse.ArgumentParser(description='Intel Scan - Extract URLs and scan for intelligence patterns')
    
    # Required arguments
    parser.add_argument('--mirror', type=Path, required=True,
                       help='Mirror directory containing downloaded files')
    parser.add_argument('--rules', type=Path, required=True,
                       help='JSON file containing regex rules for scanning')
    parser.add_argument('--out-urls', type=Path, required=True,
                       help='Output file for extracted URLs')
    parser.add_argument('--out-hits', type=Path, required=True,
                       help='Output file for regex pattern matches')
    
    # Optional arguments
    parser.add_argument('--block-hosts', type=Path,
                       help='Text file with hostnames to filter from URLs')
    parser.add_argument('--scan-size-limit', type=int, default=10485760,
                       help='Max file size to scan in bytes (default: 10MB)')
    parser.add_argument('--concurrency', type=int, default=4,
                       help='Max concurrent file processing (default: 4, max: 8)')
    parser.add_argument('--file-timeout-seconds', type=int, default=10,
                       help='Max time to spend scanning each file (default: 10s)')
    
    args = parser.parse_args()
    
    # Validate inputs
    if not args.mirror.exists():
        print(f"Error: Mirror directory does not exist: {args.mirror}")
        sys.exit(4)
    
    if not args.rules.exists():
        print(f"Error: Rules file does not exist: {args.rules}")
        sys.exit(4)
    
    # Create output directories
    args.out_urls.parent.mkdir(parents=True, exist_ok=True)
    args.out_hits.parent.mkdir(parents=True, exist_ok=True)
    
    start_time = time.time()
    
    # Load rules
    print(f"Intel Scan: Loading rules... ", end='', flush=True)
    try:
        rules = load_and_compile_rules(args.rules)
        print(f"({len(rules)} rules loaded)")
    except Exception as e:
        print(f"\nError: Failed to load rules: {e}")
        sys.exit(4)
    
    # Load blocklist
    blocked_hosts = load_blocklist(args.block_hosts)
    
    # Collect files to scan
    print("Intel Scan: Collecting files to scan...")
    files_to_scan = collect_files_to_scan(args.mirror, args.scan_size_limit)
    total_files = sum(1 for _ in args.mirror.rglob('*') if _.is_file())
    files_skipped = total_files - len(files_to_scan)
    
    if not files_to_scan:
        print("Intel Scan: No files to scan")
        sys.exit(0)
    
    # Process files
    scanner = IntelScanner(args.concurrency, args.file_timeout_seconds)
    all_urls, all_matches = scanner.scan_files_parallel(files_to_scan, rules, 
                                                       args.scan_size_limit, blocked_hosts)
    
    print()  # New line after progress bar
    
    if scanner.files_timed_out > 0:
        print(f"Intel Scan: Processing timeouts... {scanner.files_timed_out} files timed out")
    
    # Deduplicate and sort URLs
    print(f"Intel Scan: Deduplicating URLs... ", end='', flush=True)
    url_list = []
    urls_blocked = 0
    
    for url, data in all_urls.items():
        url_list.append({
            'final_url': url,
            'first_seen_local_path': data['first_seen'],
            'count': data['count']
        })
    
    # Count blocked URLs
    raw_urls_count = sum(len(r.urls) for r in [ProcessResult(urls=r.urls) for r in [scanner]])
    
    # Sort by count descending, then URL ascending
    url_list.sort(key=lambda x: (-x['count'], x['final_url']))
    
    bar = '█' * 16
    print(f"{bar} 100% ({len(url_list)} unique URLs)")
    
    if args.block_hosts and blocked_hosts:
        print(f"Intel Scan: Applying blocklist... ({urls_blocked} URLs blocked)")
    
    # Calculate statistics
    processing_time = time.time() - start_time
    
    # Count matches by category
    matches_by_category = defaultdict(int)
    for match in all_matches:
        matches_by_category[match['category']] += 1
    
    # Count files with matches
    files_with_matches = len(set(m['local_path'] for m in all_matches))
    
    # Prepare output data
    timestamp = datetime.now(timezone.utc).isoformat()
    
    urls_output = {
        'module': 'intel_scan',
        'timestamp': timestamp,
        'config': {
            'mirror_dir': str(args.mirror),
            'rules_file': str(args.rules),
            'block_hosts_file': str(args.block_hosts) if args.block_hosts else None,
            'scan_size_limit': args.scan_size_limit,
            'file_timeout_seconds': args.file_timeout_seconds
        },
        'data': url_list,
        'stats': {
            'files_scanned': len(files_to_scan),
            'files_skipped': files_skipped,
            'files_timed_out': scanner.files_timed_out,
            'raw_urls_found': sum(data['count'] for data in all_urls.values()),
            'unique_urls_after_dedup': len(url_list),
            'urls_blocked': urls_blocked,
            'processing_time_seconds': round(processing_time, 1)
        },
        'errors': scanner.errors
    }
    
    hits_output = {
        'module': 'intel_scan',
        'timestamp': timestamp,
        'config': {
            'total_rules_loaded': len(rules),
            'categories': sorted(set(r.category for r in rules))
        },
        'data': all_matches,
        'stats': {
            'total_matches': len(all_matches),
            'matches_by_category': dict(matches_by_category),
            'files_with_matches': files_with_matches
        },
        'errors': []
    }
    
    # Write outputs
    try:
        with open(args.out_urls, 'w', encoding='utf-8') as f:
            json.dump(urls_output, f, indent=2, ensure_ascii=False)
        
        with open(args.out_hits, 'w', encoding='utf-8') as f:
            json.dump(hits_output, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"Error: Failed to write output files: {e}")
        sys.exit(4)
    
    # Final progress
    bar = '█' * 16
    print(f"Intel Scan: {bar} 100% Complete - {len(url_list)} URLs, {len(all_matches)} regex matches")

if __name__ == '__main__':
    main()
