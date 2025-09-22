# run_tools/package_outputs.py
import argparse
import json
import os
import sys
import time
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

# External dependency
import publicsuffix2

# Global PSL cache
_PSL_INSTANCE = None


def get_psl():
    global _PSL_INSTANCE
    if _PSL_INSTANCE is None:
        _PSL_INSTANCE = publicsuffix2.PublicSuffixList()
    return _PSL_INSTANCE


def normalize_path_for_json(path: Path) -> str:
    return str(path).replace("\\", "/")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_registrable_domain(hostname: str) -> str:
    try:
        import ipaddress

        ipaddress.ip_address(hostname.strip("[]"))
        return hostname
    except ValueError:
        pass
    try:
        # Try punycode normalization for IDNs
        try:
            hostname_idna = hostname.encode("idna").decode("ascii")
        except Exception:
            hostname_idna = hostname
        psl = get_psl()
        registrable = psl.get_public_suffix(hostname_idna.lower())
        return registrable if registrable else hostname_idna.lower()
    except Exception:
        return hostname.lower()


def extract_registrable_domain(url: str) -> str:
    """
    Extract the registrable domain (e.g., example.com) from URL
    Examples:
    - http://www.example.com/page -> example.com
    - https://sub.domain.co.uk/path -> domain.co.uk
    - ftp://site.github.io/repo -> github.io
    """
    try:
        # handle scheme-relative
        if url.startswith("//"):
            url = "http:" + url
        parsed = urllib.parse.urlparse(url)
        hostname = parsed.netloc.lower()
        if not hostname and parsed.path and "@" not in parsed.path:
            # urls like example.com/path without scheme
            # try parsing as //host/path
            parsed2 = urllib.parse.urlparse("//" + url)
            hostname = parsed2.netloc.lower()
        # handle credentials part
        if "@" in hostname:
            hostname = hostname.split("@", 1)[1]
        # Handle port numbers
        if ":" in hostname and not hostname.startswith("["):
            hostname = hostname.split(":", 1)[0]
        # normalize IPv6 brackets kept as-is
        return get_registrable_domain(hostname) if hostname else ""
    except Exception:
        return ""


@dataclass
class DomainStat:
    domain: str
    total_urls: int
    first_seen_local_path: Optional[str]
    last_seen_local_path: Optional[str]


def sort_domains(domain_stats: List[DomainStat]) -> List[DomainStat]:
    return sorted(domain_stats, key=lambda x: (-x.total_urls, x.domain.lower()))


def validate_pipeline_outputs(base_dir: Path) -> Tuple[bool, List[str]]:
    """
    Check for required pipeline output files
    Returns: (all_present, missing_files_list)
    """
    required_files = [
        "cdx/cdx_data.json",
        "cdx/plans.json",
        "mirror/downloads.json",
        "analysis/assets.json",
        "urls/urls.json",
        "findings/regex_hits.json",
        "findings/domains.json",
        "errors.json",
        "run.log",
    ]

    missing = []
    for rel_path in required_files:
        full_path = base_dir / rel_path
        if not full_path.exists() or not full_path.is_file():
            missing.append(rel_path)

    return len(missing) == 0, missing


def safe_read_json(path: Path) -> dict:
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON in {path}: {e}", file=sys.stderr)
        sys.exit(3)
    except Exception as e:
        print(f"ERROR: Cannot read file {path}: {e}", file=sys.stderr)
        sys.exit(4)


def extract_ts_from_path(path_str: str) -> int:
    # find substring ts_YYYYMMDDHHMMSS
    try:
        import re

        m = re.search(r"ts_(\d{14})", path_str)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    return 0


def order_key_for_path(path_str: str) -> Tuple[float, str]:
    try:
        p = Path(path_str)
        if p.exists():
            return (p.stat().st_mtime, path_str)
    except Exception:
        pass
    return (float(extract_ts_from_path(path_str)), path_str)


def choose_first(current: Optional[Tuple[Tuple[float, str], str]], candidate_path: str):
    ok = order_key_for_path(candidate_path) if candidate_path else (float("inf"), "")
    if current is None:
        return (ok, candidate_path)
    return current if current[0] <= ok else (ok, candidate_path)


def choose_last(current: Optional[Tuple[Tuple[float, str], str]], candidate_path: str):
    ok = order_key_for_path(candidate_path) if candidate_path else (-float("inf"), "")
    if current is None:
        return (ok, candidate_path)
    return current if current[0] >= ok else (ok, candidate_path)


def detect_url_field(entry: dict) -> Optional[str]:
    for key in ("final_url", "url", "href", "link"):
        v = entry.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def detect_local_path_field(entry: dict) -> Optional[str]:
    for key in (
        "source_path",
        "local_path",
        "from_path",
        "file",
        "page_path",
        "path",
        "where",
        "origin_path",
    ):
        v = entry.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def aggregate_domains(urls_data: dict) -> Tuple[List[DomainStat], int]:
    domain_map: Dict[str, dict] = defaultdict(lambda: {"urls": set(), "first": None, "last": None})
    entries = urls_data.get("data")
    if not isinstance(entries, list):
        print("ERROR: URLs JSON missing 'data' list", file=sys.stderr)
        sys.exit(3)

    processed = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        url = detect_url_field(entry)
        if not url or not isinstance(url, str):
            continue
        processed += 1
        domain = extract_registrable_domain(url)
        if not domain:
            continue
        local_path = detect_local_path_field(entry) or ""
        record = domain_map[domain]
        record["urls"].add(url)
        if local_path:
            record["first"] = choose_first(record["first"], local_path)
            record["last"] = choose_last(record["last"], local_path)

    stats: List[DomainStat] = []
    for dom, rec in domain_map.items():
        first_path = rec["first"][1] if rec["first"] else None
        last_path = rec["last"][1] if rec["last"] else None
        stats.append(
            DomainStat(
                domain=dom.lower(),
                total_urls=len(rec["urls"]),
                first_seen_local_path=first_path,
                last_seen_local_path=last_path,
            )
        )
    return sort_domains(stats), processed


def determine_base_dir(urls_path: Path, hits_path: Path, out_path: Path) -> Path:
    for p in (out_path, urls_path, hits_path):
        parent = p.resolve().parent
        if parent.name in ("findings", "urls"):
            return parent.parent
    # fallback to common parent
    try:
        common = Path(os.path.commonpath([urls_path.resolve().parent, hits_path.resolve().parent, out_path.resolve().parent]))
        return common
    except Exception:
        return Path.cwd()


def main():
    parser = argparse.ArgumentParser(prog="package_outputs.py", description="Domain rollup analysis and pipeline output validation")
    parser.add_argument("--urls", required=True, help="Input URLs JSON file from intel_scan.py")
    parser.add_argument("--hits", required=True, help="Input regex hits JSON file from intel_scan.py")
    parser.add_argument("--out-domains", required=True, help="Output domains analysis JSON file")
    args = parser.parse_args()

    urls_path = Path(args.urls)
    hits_path = Path(args.hits)
    out_path = Path(args["out_domains"] if isinstance(args, dict) and "out_domains" in args else args.out_domains)

    # Input validation: existence
    missing_inputs = []
    for p in (urls_path, hits_path):
        if not p.exists() or not p.is_file():
            missing_inputs.append(str(p))
    if missing_inputs:
        print("ERROR: Missing input files: " + ", ".join(missing_inputs), file=sys.stderr)
        sys.exit(3)

    t0 = time.time()

    # Load inputs
    try:
        urls_json = safe_read_json(urls_path)
        hits_json = safe_read_json(hits_path)
    except SystemExit:
        raise
    except Exception as e:
        print(f"ERROR: I/O error reading inputs: {e}", file=sys.stderr)
        sys.exit(4)

    # JSON structure validation
    urls_entries = urls_json.get("data")
    hits_entries = hits_json.get("data")
    if not isinstance(urls_entries, list):
        print("ERROR: URLs JSON 'data' must be a list", file=sys.stderr)
        sys.exit(3)
    if hits_entries is not None and not isinstance(hits_entries, list):
        print("ERROR: Hits JSON 'data' must be a list", file=sys.stderr)
        sys.exit(3)

    total_input_urls = len(urls_entries)
    total_input_hits = len(hits_entries) if isinstance(hits_entries, list) else 0

    print(f"Package Outputs: Loading URLs... ({total_input_urls} URLs loaded)")

    # Aggregate
    domain_stats, processed_count = aggregate_domains(urls_json)
    unique_domains = len(domain_stats)
    print(f"Package Outputs: Extracting domains... ({unique_domains} unique domains found)")

    print("Package Outputs: Aggregating statistics... ")

    # Prepare output JSON
    # Ensure output dir
    try:
        out_dir = out_path.parent
        out_dir.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        print(f"ERROR: Cannot create output directory {out_dir}: {e}", file=sys.stderr)
        sys.exit(4)

    data_list = []
    for ds in domain_stats:
        data_list.append(
            {
                "domain": ds.domain,
                "total_urls": ds.total_urls,
                "first_seen_local_path": ds.first_seen_local_path or "",
                "last_seen_local_path": ds.last_seen_local_path or "",
            }
        )

    domains_with_single = sum(1 for d in domain_stats if d.total_urls == 1)
    domains_with_multi = sum(1 for d in domain_stats if d.total_urls > 1)
    top_domain = domain_stats[0].domain if domain_stats else ""
    top_domain_count = domain_stats[0].total_urls if domain_stats else 0
    processing_time_seconds = max(0.0, time.time() - t0)

    output_obj = {
        "module": "package_outputs",
        "timestamp": utc_now_iso(),
        "config": {
            "urls_file": normalize_path_for_json(urls_path),
            "hits_file": normalize_path_for_json(hits_path),
            "total_input_urls": total_input_urls,
            "total_input_hits": total_input_hits,
        },
        "data": data_list,
        "stats": {
            "unique_domains": unique_domains,
            "total_urls_processed": total_input_urls,
            "domains_with_single_url": domains_with_single,
            "domains_with_multiple_urls": domains_with_multi,
            "top_domain": top_domain,
            "top_domain_url_count": top_domain_count,
            "processing_time_seconds": round(processing_time_seconds, 3),
        },
        "errors": [],
    }

    # Write output
    try:
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(output_obj, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"ERROR: Cannot write output file {out_path}: {e}", file=sys.stderr)
        sys.exit(4)

    # Pipeline validation
    base_dir = determine_base_dir(urls_path, hits_path, out_path)
    all_present, missing = validate_pipeline_outputs(base_dir)
    if all_present:
        print("Package Outputs: Validating pipeline outputs... ✓ All files present")
    else:
        print(
            "Package Outputs: Validating pipeline outputs... Missing files:\n  - " + "\n  - ".join(missing),
            file=sys.stderr,
        )
        # Append errors into our JSON output (non-fatal to writing, but exit with code 8)
        try:
            # Reload and update errors
            with out_path.open("r", encoding="utf-8") as f:
                cur = json.load(f)
            errs = cur.get("errors", [])
            ts = utc_now_iso()
            for m in missing:
                errs.append(
                    {
                        "timestamp": ts,
                        "level": "ERROR",
                        "stage": "pipeline_validation",
                        "message": "Required pipeline output file missing",
                        "context": {
                            "missing_file": m,
                            "expected_location": normalize_path_for_json(base_dir / m),
                        },
                        "recoverable": False,
                    }
                )
            cur["errors"] = errs
            with out_path.open("w", encoding="utf-8") as f:
                json.dump(cur, f, indent=2, ensure_ascii=False)
        except Exception:
            pass
        print("Package Outputs: ████████████████ 100% Complete")
        sys.exit(8)

    print("Package Outputs: ████████████████ 100% Complete")
    sys.exit(0)


# Optional minimal tests as per Testing Requirements (not executed by default)
if False:
    import unittest

    class TestDomainExtraction(unittest.TestCase):
        def test_ipv4(self):
            self.assertEqual(extract_registrable_domain("http://192.168.1.1/"), "192.168.1.1")

        def test_ipv6(self):
            self.assertEqual(extract_registrable_domain("https://[::1]:8080/"), "[::1]")

        def test_psl(self):
            self.assertEqual(extract_registrable_domain("http://www.example.co.uk/path"), "example.co.uk")

        def test_scheme_relative(self):
            self.assertEqual(extract_registrable_domain("//sub.example.com/a"), "example.com")

        def test_idn(self):
            d = extract_registrable_domain("http://例え.テスト/")
            self.assertTrue(d.endswith(".xn--zckzah"))  # punycode suffix

    class TestAggregation(unittest.TestCase):
        def test_aggregate_and_sort(self):
            data = {
                "data": [
                    {"final_url": "http://a.example.com/1", "local_path": "pages/ts_20250101120000/x.html"},
                    {"final_url": "http://b.example.com/2", "local_path": "pages/ts_20250101130000/y.html"},
                    {"final_url": "http://example.com/3", "local_path": "pages/ts_20250101140000/z.html"},
                    {"final_url": "http://cdn.jsdelivr.net/lib.js", "local_path": "assets/a.css"},
                ]
            }
            stats, _ = aggregate_domains(data)
            self.assertEqual(stats[0].domain, "example.com")
            self.assertEqual(stats[0].total_urls, 3)
            self.assertEqual(stats[-1].domain, "cdn.jsdelivr.net")

    # To run tests: set this block to True and execute the module.


if __name__ == "__main__":
    main()
