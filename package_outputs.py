#!/usr/bin/env python3
"""
package_outputs.py - Domain rollup analysis and pipeline validation
"""

import argparse
import json
import sys
import time
import urllib.parse
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any

try:
    import publicsuffix2
except ImportError:
    print("ERROR: publicsuffix2 not installed. Run: pip install publicsuffix2")
    sys.exit(1)

# Global PSL instance for performance
_PSL_INSTANCE = None

def get_psl():
    """Get cached PublicSuffixList instance"""
    global _PSL_INSTANCE
    if _PSL_INSTANCE is None:
        _PSL_INSTANCE = publicsuffix2.PublicSuffixList()
    return _PSL_INSTANCE

def extract_registrable_domain(url: str) -> str:
    """Extract registrable domain from URL"""
    try:
        parsed = urllib.parse.urlparse(url)
        hostname = parsed.netloc.lower()
        
        if not hostname:
            return ""
            
        # Handle port numbers
        if ':' in hostname and not hostname.startswith('['):
            hostname = hostname.split(':')[0]
        elif hostname.startswith('[') and ']:' in hostname:
            # IPv6 with port
            hostname = hostname.split(']:')[0] + ']'
            
        # Check if it's an IP address
        import ipaddress
        try:
            # Remove brackets for IPv6 validation
            test_host = hostname.strip('[]')
            ipaddress.ip_address(test_host)
            return hostname  # Return IP as-is
        except ValueError:
            pass  # Not an IP
            
        # Extract registrable domain using PSL
        psl = get_psl()
        registrable = psl.get_public_suffix(hostname)
        
        return registrable if registrable else hostname
    except Exception:
        return ""

def normalize_path_for_json(path: Path) -> str:
    """Convert path to forward slashes for JSON output"""
    return str(path).replace('\\', '/')

def load_json_file(filepath: Path) -> Dict[str, Any]:
    """Load and validate JSON file"""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"ERROR: File not found: {filepath}")
        sys.exit(3)
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON in {filepath}: {e}")
        sys.exit(3)
    except Exception as e:
        print(f"ERROR: Cannot read {filepath}: {e}")
        sys.exit(4)

def validate_urls_data(data: Dict[str, Any]) -> None:
    """Validate URLs JSON structure"""
    if 'data' not in data:
        print("ERROR: URLs JSON missing 'data' field")
        sys.exit(3)
    if not isinstance(data['data'], list):
        print("ERROR: URLs 'data' field must be a list")
        sys.exit(3)

def validate_hits_data(data: Dict[str, Any]) -> None:
    """Validate hits JSON structure"""
    if 'data' not in data:
        print("ERROR: Hits JSON missing 'data' field")
        sys.exit(3)
    if not isinstance(data['data'], list):
        print("ERROR: Hits 'data' field must be a list")
        sys.exit(3)

def process_domains(urls_data: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Process URLs and aggregate by domain"""
    domain_stats = defaultdict(lambda: {
        'count': 0,
        'urls': set(),
        'first_seen': None,
        'last_seen': None
    })
    
    print("Package Outputs: Extracting domains...", end='', flush=True)
    
    for entry in urls_data['data']:
        if 'final_url' not in entry:
            continue
            
        domain = extract_registrable_domain(entry['final_url'])
        if not domain:
            continue
            
        stats = domain_stats[domain]
        stats['urls'].add(entry['final_url'])
        stats['count'] = len(stats['urls'])
        
        # Track first/last seen
        local_path = entry.get('local_path', '')
        if local_path:
            if stats['first_seen'] is None:
                stats['first_seen'] = local_path
            stats['last_seen'] = local_path
    
    print(f" ({len(domain_stats)} unique domains found)")
    
    # Convert to sorted list
    domain_list = []
    for domain, stats in domain_stats.items():
        domain_list.append({
            'domain': domain,
            'total_urls': stats['count'],
            'first_seen_local_path': stats['first_seen'] or '',
            'last_seen_local_path': stats['last_seen'] or ''
        })
    
    # Sort by URL count (desc), then domain name (asc)
    domain_list.sort(key=lambda x: (-x['total_urls'], x['domain'].lower()))
    
    # Calculate statistics
    total_urls = sum(d['total_urls'] for d in domain_list)
    single_url_domains = sum(1 for d in domain_list if d['total_urls'] == 1)
    multi_url_domains = len(domain_list) - single_url_domains
    
    stats = {
        'unique_domains': len(domain_list),
        'total_urls_processed': total_urls,
        'domains_with_single_url': single_url_domains,
        'domains_with_multiple_urls': multi_url_domains,
        'top_domain': domain_list[0]['domain'] if domain_list else '',
        'top_domain_url_count': domain_list[0]['total_urls'] if domain_list else 0
    }
    
    return domain_list, stats

def validate_pipeline_outputs(base_dir: Path) -> Tuple[bool, List[str]]:
    """Check for required pipeline output files"""
    required_files = [
        "cdx/cdx_data.json",
        "cdx/plans.json",
        "mirror/downloads.json",
        "analysis/assets.json",
        "urls/urls.json",
        "findings/regex_hits.json",
        "findings/domains.json",
        "errors.json",
        "run.log"
    ]
    
    missing = []
    for rel_path in required_files:
        full_path = base_dir / rel_path
        if not full_path.exists() or not full_path.is_file():
            missing.append(rel_path)
            
    return len(missing) == 0, missing

def write_error_log(error_msg: str, context: Dict[str, Any]) -> None:
    """Write error to errors.json"""
    error_entry = {
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "level": "ERROR",
        "stage": "package_outputs",
        "message": error_msg,
        "context": context,
        "recoverable": False
    }
    
    errors_path = Path("errors.json")
    errors = []
    
    if errors_path.exists():
        try:
            with open(errors_path, 'r', encoding='utf-8') as f:
                errors = json.load(f)
        except:
            pass
    
    errors.append(error_entry)
    
    try:
        with open(errors_path, 'w', encoding='utf-8') as f:
            json.dump(errors, f, indent=2)
    except:
        pass

def main():
    parser = argparse.ArgumentParser(description='Generate domain rollup analysis')
    parser.add_argument('--urls', required=True, help='Input URLs JSON file')
    parser.add_argument('--hits', required=True, help='Input regex hits JSON file')
    parser.add_argument('--out-domains', required=True, help='Output domains JSON file')
    
    args = parser.parse_args()
    
    # Convert to Path objects
    urls_path = Path(args.urls)
    hits_path = Path(args.hits)
    out_path = Path(args.out_domains)
    
    # Check input files exist
    if not urls_path.exists():
        print(f"ERROR: URLs file not found: {urls_path}")
        sys.exit(3)
    if not hits_path.exists():
        print(f"ERROR: Hits file not found: {hits_path}")
        sys.exit(3)
    
    # Load input files
    print(f"Package Outputs: Loading URLs...", end='', flush=True)
    urls_data = load_json_file(urls_path)
    validate_urls_data(urls_data)
    total_urls = len(urls_data.get('data', []))
    print(f" ({total_urls} URLs loaded)")
    
    hits_data = load_json_file(hits_path)
    validate_hits_data(hits_data)
    total_hits = len(hits_data.get('data', []))
    
    # Process domains
    start_time = time.time()
    domain_list, stats = process_domains(urls_data)
    
    print("Package Outputs: Aggregating statistics...")
    
    # Create output structure
    output = {
        "module": "package_outputs",
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "config": {
            "urls_file": normalize_path_for_json(urls_path),
            "hits_file": normalize_path_for_json(hits_path),
            "total_input_urls": total_urls,
            "total_input_hits": total_hits
        },
        "data": domain_list,
        "stats": {
            **stats,
            "processing_time_seconds": round(time.time() - start_time, 2)
        },
        "errors": []
    }
    
    # Create output directory if needed
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        print(f"ERROR: Cannot create output directory: {e}")
        sys.exit(4)
    
    # Write output
    try:
        with open(out_path, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2)
    except Exception as e:
        print(f"ERROR: Cannot write output file: {e}")
        write_error_log(f"Cannot write output file: {e}", {"file": str(out_path)})
        sys.exit(4)
    
    # Validate pipeline outputs
    print("Package Outputs: Validating pipeline outputs...", end='', flush=True)
    
    # Determine base directory (parent of findings dir)
    base_dir = out_path.parent.parent
    all_present, missing = validate_pipeline_outputs(base_dir)
    
    if all_present:
        print(" ✓ All files present")
    else:
        print(f" ✗ Missing {len(missing)} files")
        for missing_file in missing:
            write_error_log(
                "Required pipeline output file missing",
                {
                    "missing_file": missing_file,
                    "expected_location": str(base_dir / missing_file)
                }
            )
        sys.exit(8)
    
    # Progress complete
    print("Package Outputs: ████████████████ 100% Complete")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
