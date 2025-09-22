#!/usr/bin/env python3
import argparse
import sys
import os
import json
import time
import shutil
import logging
import subprocess
import platform
import urllib.parse
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Tuple, Optional, Dict, Any

MODULE_TIMEOUTS = {
    "cdx_enumerate": 600,
    "plan_builder": 60,
    "fetch_unique": 7200,
    "analyze_assets": 1800,
    "intel_scan": 1800,
    "package_outputs": 60
}

def get_module_timeout(module_name: str, estimated_items: int = 0) -> int:
    base_timeout = MODULE_TIMEOUTS.get(module_name, 600)
    if module_name == "fetch_unique" and estimated_items > 1000:
        return base_timeout * 2
    elif module_name == "intel_scan" and estimated_items > 5000:
        return base_timeout * 2
    return base_timeout

def setup_pipeline_logging(run_dir: Path) -> logging.Logger:
    log_file = run_dir / "run.log"
    logger = logging.getLogger("wayback_pipeline")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    file_handler = logging.FileHandler(log_file, encoding='utf-8')
    file_formatter = logging.Formatter("%(asctime)sZ %(levelname)s [%(name)s] %(message)s", datefmt="%Y-%m-%dT%H:%M:%S")
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)
    console_handler = logging.StreamHandler()
    console_formatter = logging.Formatter("%(message)s")
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)
    return logger

def validate_environment() -> Tuple[bool, List[str]]:
    errors = []
    if sys.version_info < (3, 11):
        errors.append(f"Python 3.11+ required, found {sys.version}")
    required_dirs = ["run_tools", "lists"]
    for dir_name in required_dirs:
        if not Path(dir_name).exists():
            errors.append(f"Required directory missing: {dir_name}")
    required_files = [
        "lists/block_hosts.txt",
        "lists/osint_rules.json",
        "run_tools/cdx_enumerate.py",
        "run_tools/plan_builder.py",
        "run_tools/fetch_unique.py",
        "run_tools/analyze_assets.py",
        "run_tools/intel_scan.py",
        "run_tools/package_outputs.py"
    ]
    for file_path in required_files:
        if not Path(file_path).exists():
            errors.append(f"Required file missing: {file_path}")
    try:
        import requests  # noqa: F401
        import publicsuffix2  # noqa: F401
        from PIL import Image  # noqa: F401
    except ImportError as e:
        errors.append(f"Missing Python dependency: {e}")
    try:
        result = subprocess.run(["wget", "--version"], capture_output=True, timeout=5)
        if result.returncode != 0:
            errors.append("wget not available or not working properly")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        errors.append("wget command not found - required for page downloads")
    return len(errors) == 0, errors

def validate_arguments(args) -> Tuple[bool, List[str]]:
    errors = []
    if not args.domain or args.domain.strip() in [".", "*", "*."]:
        errors.append("--domain must be valid domain name")
    try:
        from_date = datetime.strptime(args.date_from, "%Y-%m-%d")
        to_date = datetime.strptime(args.date_to, "%Y-%m-%d")
        if from_date > to_date:
            errors.append("--from date must be <= --to date")
        if (to_date - from_date).days > 14:
            errors.append("Date range cannot exceed 14 days")
        if to_date > datetime.now():
            errors.append("--to date cannot be in the future")
    except ValueError:
        errors.append("Dates must be in YYYY-MM-DD format")
    if args.concurrency < 1 or args.concurrency > 8:
        errors.append("--concurrency must be 1-8")
    if args.wait < 0.1 or args.wait > 10.0:
        errors.append("--wait must be 0.1-10.0 seconds")
    if args.only_page:
        try:
            parsed = urllib.parse.urlparse(args.only_page)
            if not parsed.scheme or not parsed.netloc:
                errors.append("--only-page must be valid HTTP/HTTPS URL")
        except Exception:
            errors.append("--only-page URL is malformed")
    return len(errors) == 0, errors

class ModuleRunner:
    def __init__(self, work_dir: Path, python_exe: str = None):
        self.work_dir = work_dir
        self.python_exe = python_exe or sys.executable
    def run_module(self, module_name: str, args: List[str], timeout: Optional[int] = None) -> Tuple[bool, int, str, str]:
        cmd = [self.python_exe, f"run_tools{os.sep}{module_name}.py"] + args
        try:
            result = subprocess.run(cmd, cwd=self.work_dir, capture_output=True, text=True, timeout=timeout, check=False)
            success = result.returncode == 0
            return success, result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return False, 124, "", f"Module timeout after {timeout} seconds"
        except Exception as e:
            return False, 1, "", f"Failed to execute module: {e}"
    def run_module_popen(self, module_name: str, args: List[str]) -> subprocess.Popen:
        cmd = [self.python_exe, f"run_tools{os.sep}{module_name}.py"] + args
        return subprocess.Popen(cmd, cwd=self.work_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def get_module_output_file(run_dir: Path, module_name: str) -> Path:
    m = {
        "cdx_enumerate": run_dir / "cdx" / "cdx_data.json",
        "plan_builder": run_dir / "cdx" / "plans.json",
        "fetch_unique": run_dir / "mirror" / "downloads.json",
        "analyze_assets": run_dir / "analysis" / "assets.json",
        "intel_scan": run_dir / "findings" / "regex_hits.json",
        "package_outputs": run_dir / "findings" / "domains.json"
    }
    return m.get(module_name, run_dir / "unknown.out")

def assess_module_failure(run_dir: Path, module_name: str, exit_code: int, stderr: str) -> Tuple[bool, str]:
    if exit_code == 0:
        return True, "Success"
    if exit_code in [2, 3]:
        return False, f"Critical configuration error: {stderr}"
    if exit_code in [5, 6]:
        output_file = get_module_output_file(run_dir, module_name)
        if output_file.exists() and output_file.stat().st_size > 100:
            return True, f"Partial success despite {exit_code} exit code"
        return False, f"Module produced no usable outputs: {stderr}"
    return True, f"Unexpected error but attempting to continue: {stderr}"

def cleanup_run_directory(run_dir: Path, keep_successful: bool = True) -> None:
    if not run_dir.exists():
        return
    temp_patterns = ["*.tmp", "*.temp", "*~"]
    for pattern in temp_patterns:
        for temp_file in run_dir.rglob(pattern):
            try:
                temp_file.unlink()
            except OSError:
                pass
    run_log = run_dir / "run.log"
    if run_log.exists() and run_log.stat().st_size > 10_000_000:
        try:
            import gzip
            with open(run_log, 'rb') as f_in:
                with gzip.open(run_log.with_suffix('.log.gz'), 'wb') as f_out:
                    f_out.writelines(f_in)
            run_log.unlink()
        except Exception:
            pass

def iso_now() -> str:
    return datetime.utcnow().replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def ensure_dirs(run_dir: Path) -> None:
    (run_dir / "cdx").mkdir(parents=True, exist_ok=True)
    (run_dir / "mirror" / "assets").mkdir(parents=True, exist_ok=True)
    (run_dir / "mirror" / "pages").mkdir(parents=True, exist_ok=True)
    (run_dir / "analysis").mkdir(parents=True, exist_ok=True)
    (run_dir / "urls").mkdir(parents=True, exist_ok=True)
    (run_dir / "findings").mkdir(parents=True, exist_ok=True)
    (run_dir / "lists").mkdir(parents=True, exist_ok=True)

def copy_lists(run_dir: Path) -> None:
    for name in ["block_hosts.txt", "osint_rules.json"]:
        src = Path("lists") / name
        dst = run_dir / "lists" / name
        if src.exists():
            shutil.copy2(src, dst)

def write_run_config(run_dir: Path, params: Dict[str, Any]) -> None:
    cfg = {
        "run_id": run_dir.name,
        "created_timestamp": iso_now(),
        "parameters": {
            "domain": params["domain"],
            "date_from": params["date_from"],
            "date_to": params["date_to"],
            "include_subdomains": True,
            "only_page": params.get("only_page"),
            "concurrency": params["concurrency"],
            "wait_seconds": params["wait"]
        },
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "working_directory": str(run_dir.resolve())
        },
        "module_versions": {
            "cdx_enumerate": "1.0.0",
            "plan_builder": "1.0.0",
            "fetch_unique": "1.0.0",
            "analyze_assets": "1.0.0",
            "intel_scan": "1.0.0",
            "package_outputs": "1.0.0"
        }
    }
    with open(run_dir / "run_config.json", "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)

def size_bytes(p: Path) -> int:
    try:
        return p.stat().st_size if p.exists() else 0
    except Exception:
        return 0

def read_json_safe(p: Path) -> Any:
    try:
        if p.exists():
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        return None
    return None

def count_captures(cdx_json: Any) -> int:
    if cdx_json is None:
        return 0
    if isinstance(cdx_json, dict):
        if "results" in cdx_json and isinstance(cdx_json["results"], list):
            return len(cdx_json["results"])
        if "captures" in cdx_json and isinstance(cdx_json["captures"], list):
            return len(cdx_json["captures"])
        if "total" in cdx_json and isinstance(cdx_json["total"], int):
            return cdx_json["total"]
    if isinstance(cdx_json, list):
        return len(cdx_json)
    return 0

def plans_metrics(plans_json: Any) -> Tuple[int, int]:
    if isinstance(plans_json, dict):
        pages = plans_json.get("pages") or plans_json.get("page_plans") or []
        assets = plans_json.get("assets") or plans_json.get("asset_plans") or []
        return (len(pages) if isinstance(pages, list) else (pages.get("count", 0) if isinstance(pages, dict) else 0),
                len(assets) if isinstance(assets, list) else (assets.get("count", 0) if isinstance(assets, dict) else 0))
    return (0, 0)

def downloads_metrics(downloads_json: Any) -> Tuple[int, int, int]:
    if isinstance(downloads_json, dict):
        ok = downloads_json.get("success_count")
        fail = downloads_json.get("failure_count")
        pages = downloads_json.get("pages_downloaded") or 0
        if isinstance(ok, int) and isinstance(fail, int):
            return ok, fail, pages
        if "items" in downloads_json and isinstance(downloads_json["items"], list):
            items = downloads_json["items"]
            ok = sum(1 for i in items if str(i.get("status", "")).lower() in ("ok", "success", "200"))
            fail = sum(1 for i in items if str(i.get("status", "")).lower() in ("fail", "error"))
            return ok, fail, pages
    if isinstance(downloads_json, list):
        ok = sum(1 for i in downloads_json if isinstance(i, dict) and str(i.get("status", "")).lower() in ("ok", "success", "200"))
        fail = sum(1 for i in downloads_json if isinstance(i, dict) and str(i.get("status", "")).lower() in ("fail", "error"))
        return ok, fail, 0
    return (0, 0, 0)

def assets_metrics(assets_json: Any) -> Tuple[int, int]:
    if isinstance(assets_json, dict):
        files = assets_json.get("files_analyzed")
        images = assets_json.get("images_found")
        if isinstance(files, int) and isinstance(images, int):
            return files, images
        if "files" in assets_json and isinstance(assets_json["files"], list):
            return len(assets_json["files"]), 0
    if isinstance(assets_json, list):
        return len(assets_json), 0
    return (0, 0)

def intel_metrics(urls_json: Any, hits_json: Any) -> Tuple[int, int, int]:
    urls_found = 0
    unique_urls = 0
    regex_matches = 0
    if isinstance(urls_json, dict):
        if "urls" in urls_json and isinstance(urls_json["urls"], list):
            urls_found = len(urls_json["urls"])
            unique_urls = len(set(urls_json["urls"]))
        elif "unique_urls" in urls_json:
            unique_urls = int(urls_json.get("unique_urls") or 0)
    elif isinstance(urls_json, list):
        urls_found = len(urls_json)
        unique_urls = len(set(urls_json))
    if isinstance(hits_json, dict):
        if "matches" in hits_json and isinstance(hits_json["matches"], list):
            regex_matches = len(hits_json["matches"])
        elif "total_matches" in hits_json:
            regex_matches = int(hits_json.get("total_matches") or 0)
    elif isinstance(hits_json, list):
        regex_matches = len(hits_json)
    if unique_urls == 0 and urls_found:
        unique_urls = urls_found
    return urls_found, unique_urls, regex_matches

def package_metrics(domains_json: Any) -> Tuple[int, int]:
    unique_domains = 0
    verified = 0
    if isinstance(domains_json, dict):
        if "domains" in domains_json and isinstance(domains_json["domains"], list):
            unique_domains = len(set(domains_json["domains"]))
        if "pipeline_files_verified" in domains_json:
            verified = int(domains_json["pipeline_files_verified"] or 0)
    elif isinstance(domains_json, list):
        unique_domains = len(set(domains_json))
    return unique_domains, verified

def format_bar(pct: float) -> str:
    total = 16
    filled = int(round(pct * total))
    return "█" * filled + "░" * (total - filled)

def fmt_eta(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"

def print_progress(domain: str, date_from: str, date_to: str, run_dir: Path, stages: List[Dict[str, Any]], eta_seconds: float) -> None:
    header = []
    header.append("=== WAYBACK OSINT PIPELINE ===")
    header.append(f"Domain: {domain} | Date Range: {date_from} to {date_to}")
    header.append(f"Run Directory: .\\{run_dir.as_posix() if os.name != 'nt' else str(run_dir)}")
    header.append("")
    for idx, st in enumerate(stages, 1):
        name = st["label"]
        pct = max(0.0, min(1.0, st.get("pct", 0.0)))
        status = st.get("status", "Waiting")
        extra = st.get("extra", "")
        bar = format_bar(pct)
        perc_txt = f"{int(pct*100):3d}%"
        if status == "completed":
            line = f"[{idx}/6] {name:<20} {bar} 100% Complete {extra}".rstrip()
        elif status == "in_progress":
            line = f"[{idx}/6] {name:<20} {bar} {perc_txt} In Progress {extra}".rstrip()
        elif status == "failed":
            line = f"[{idx}/6] {name:<20} {bar} {perc_txt} Failed {extra}".rstrip()
        else:
            line = f"[{idx}/6] {name:<20} {bar} {perc_txt} Waiting"
        header.append(line)
    header.append("")
    header.append(f"Estimated Total Time Remaining: {fmt_eta(eta_seconds)}")
    print("\n".join(header))

def main():
    parser = argparse.ArgumentParser(prog="wrap_run.py")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--from", dest="date_from", required=True)
    parser.add_argument("--to", dest="date_to", required=True)
    parser.add_argument("--run-root", dest="run_root", default=".\runs\\")
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--wait", type=float, default=0.5)
    parser.add_argument("--only-page", dest="only_page")
    args = parser.parse_args()

    ok_env, env_errors = validate_environment()
    if not ok_env:
        print("Environment validation failed:")
        for e in env_errors:
            print(f"- {e}")
        sys.exit(2)

    ok_args, arg_errors = validate_arguments(args)
    if not ok_args:
        print("Argument validation failed:")
        for e in arg_errors:
            print(f"- {e}")
        sys.exit(2)

    run_root = Path(args.run_root).resolve()
    run_root.mkdir(parents=True, exist_ok=True)
    run_id = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    run_dir = run_root / run_id
    ensure_dirs(run_dir)
    copy_lists(run_dir)
    write_run_config(run_dir, {
        "domain": args.domain,
        "date_from": args.date_from,
        "date_to": args.date_to,
        "only_page": args.only_page,
        "concurrency": args.concurrency,
        "wait": args.wait
    })
    logger = setup_pipeline_logging(run_dir)
    project_root = Path.cwd()
    runner = ModuleRunner(project_root)

    stages = [
        {"key": "cdx_enumerate", "label": "CDX Enumeration", "pct": 0.0, "status": "waiting", "extra": ""},
        {"key": "plan_builder", "label": "Plan Building", "pct": 0.0, "status": "waiting", "extra": ""},
        {"key": "fetch_unique", "label": "Download Execution", "pct": 0.0, "status": "waiting", "extra": ""},
        {"key": "analyze_assets", "label": "Asset Analysis", "pct": 0.0, "status": "waiting", "extra": ""},
        {"key": "intel_scan", "label": "Intelligence Scan", "pct": 0.0, "status": "waiting", "extra": ""},
        {"key": "package_outputs", "label": "Output Packaging", "pct": 0.0, "status": "waiting", "extra": ""}
    ]

    pipeline_start = time.perf_counter()
    started_at = iso_now()
    errors: List[Dict[str, Any]] = []
    module_results: Dict[str, Any] = {}
    critical_stop = False

    def update_and_print(eta: float = 0.0):
        print_progress(args.domain, args.date_from, args.date_to, run_dir, stages, eta)

    def record_error(module: str, level: str, message: str, context: Dict[str, Any] = None):
        errors.append({
            "module": module,
            "timestamp": iso_now(),
            "level": level,
            "message": message[:2000],
            "context": context or {}
        })

    update_and_print(0)

    # 1. CDX Enumeration
    stages[0]["status"] = "in_progress"
    update_and_print(0)
    cdx_out = run_dir / "cdx" / "cdx_data.json"
    t0 = time.perf_counter()
    ok, code, out, err = runner.run_module("cdx_enumerate", [
        "--domain", args.domain,
        "--from", args.date_from,
        "--to", args.date_to,
        "--include-subdomains",
        "--out-json", str(cdx_out),
        "--timeout", "30",
        "--max-retries", "3",
        "--user-agent", "WaybackOSINT/1.0 (+win)"
    ], timeout=get_module_timeout("cdx_enumerate"))
    runtime = time.perf_counter() - t0
    captures = count_captures(read_json_safe(cdx_out))
    stages[0]["pct"] = 1.0 if ok else 0.0
    stages[0]["status"] = "completed" if ok else "failed"
    stages[0]["extra"] = f"({captures} captures)" if ok else ""
    module_results["cdx_enumerate"] = {
        "status": "success" if ok else "failed",
        "exit_code": code,
        "runtime_seconds": round(runtime, 1),
        "output_size_bytes": size_bytes(cdx_out),
        "key_metrics": {"total_captures": captures}
    }
    if not ok:
        cont, reason = assess_module_failure(run_dir, "cdx_enumerate", code, err)
        level = "ERROR" if not cont else "WARNING"
        record_error("cdx_enumerate", level, reason)
        logger.error(f"cdx_enumerate failed: {reason}")
        if not cont:
            critical_stop = True
    update_and_print(0)

    # 2. Plan Building
    if not critical_stop:
        stages[1]["status"] = "in_progress"
        update_and_print(0)
        plans_out = run_dir / "cdx" / "plans.json"
        args_list = [
            "--cdx", str(cdx_out),
            "--out-json", str(plans_out),
            "--block-hosts", str(run_dir / "lists" / "block_hosts.txt")
        ]
        if args.only_page:
            args_list.append("--only-page")
            args_list.append(args.only_page)
        t0 = time.perf_counter()
        ok2, code2, out2, err2 = runner.run_module("plan_builder", args_list, timeout=get_module_timeout("plan_builder"))
        runtime2 = time.perf_counter() - t0
        pages, assets = plans_metrics(read_json_safe(plans_out))
        stages[1]["pct"] = 1.0 if ok2 else 0.0
        stages[1]["status"] = "completed" if ok2 else "failed"
        stages[1]["extra"] = f"({pages} pages, {assets} assets)" if ok2 else ""
        module_results["plan_builder"] = {
            "status": "success" if ok2 else "failed",
            "exit_code": code2,
            "runtime_seconds": round(runtime2, 1),
            "output_size_bytes": size_bytes(plans_out),
            "key_metrics": {"pages": pages, "assets": assets}
        }
        if not ok2:
            cont, reason = assess_module_failure(run_dir, "plan_builder", code2, err2)
            level = "ERROR" if not cont else "WARNING"
            record_error("plan_builder", level, reason)
            logger.error(f"plan_builder failed: {reason}")
            if not cont:
                critical_stop = True
        update_and_print(0)

    # 3. Download Execution
    downloads_out = run_dir / "mirror" / "downloads.json"
    assets_est = 0
    try:
        assets_est = module_results.get("plan_builder", {}).get("key_metrics", {}).get("assets", 0)
    except Exception:
        assets_est = 0
    if not critical_stop:
        stages[2]["status"] = "in_progress"
        update_and_print(0)
        args3 = [
            "--plans", str(run_dir / "cdx" / "plans.json"),
            "--mirror", str(run_dir / "mirror"),
            "--out-json", str(downloads_out),
            "--concurrency", str(args.concurrency),
            "--wait", str(args.wait),
            "--tries", "2",
            "--timeout", "45",
            "--user-agent", "WaybackOSINT/1.0 (+win)"
        ]
        proc = runner.run_module_popen("fetch_unique", args3)
        t0 = time.perf_counter()
        last_print = 0.0
        dl_ok = dl_fail = dl_pages = 0
        while True:
            ret = proc.poll()
            now = time.perf_counter()
            if now - last_print >= 10.0:
                dj = read_json_safe(downloads_out)
                if dj is not None:
                    dl_ok, dl_fail, dl_pages = downloads_metrics(dj)
                total = max(assets_est, dl_ok + dl_fail)
                pct = (dl_ok + dl_fail) / total if total > 0 else 0.0
                stages[2]["pct"] = min(1.0, pct)
                stages[2]["extra"] = f"({dl_ok}/{total} assets)"
                elapsed_current = now - t0
                eta_cur = (elapsed_current / max(pct, 0.01)) * (1 - pct) if pct < 1 else 0
                update_and_print(eta_cur)
                last_print = now
            if ret is not None:
                break
            if now - t0 > get_module_timeout("fetch_unique", assets_est):
                try:
                    proc.kill()
                except Exception:
                    pass
                record_error("fetch_unique", "ERROR", f"Module timeout after {get_module_timeout('fetch_unique', assets_est)} seconds")
                logger.error("fetch_unique timed out")
                break
            time.sleep(0.5)
        stdout, stderr = proc.communicate(timeout=5) if proc.stdout else ("", "")
        code3 = proc.returncode if proc.returncode is not None else 124
        ok3 = code3 == 0
        runtime3 = time.perf_counter() - t0
        stages[2]["pct"] = 1.0 if ok3 else stages[2]["pct"]
        stages[2]["status"] = "completed" if ok3 else "failed"
        dj = read_json_safe(downloads_out)
        dl_ok, dl_fail, dl_pages = downloads_metrics(dj)
        module_results["fetch_unique"] = {
            "status": "success" if ok3 else ("partial_success" if (downloads_out.exists() and size_bytes(downloads_out) > 100) else "failed"),
            "exit_code": code3,
            "runtime_seconds": round(runtime3, 1),
            "output_size_bytes": size_bytes(downloads_out),
            "key_metrics": {"assets_downloaded": dl_ok, "assets_failed": dl_fail, "pages_downloaded": dl_pages}
        }
        if not ok3:
            cont, reason = assess_module_failure(run_dir, "fetch_unique", code3, stderr)
            level = "ERROR" if not cont else "WARNING"
            record_error("fetch_unique", level, reason, {"success_count": dl_ok, "failure_count": dl_fail})
            logger.error(f"fetch_unique failed: {reason}")
            if not cont:
                critical_stop = True
        elif dl_fail > 0:
            record_error("fetch_unique", "WARNING", f"{dl_fail} asset downloads failed", {"success_count": dl_ok, "failure_count": dl_fail})
        update_and_print(0)

    # 4. Asset Analysis
    analysis_out = run_dir / "analysis" / "assets.json"
    if not critical_stop:
        stages[3]["status"] = "in_progress"
        update_and_print(0)
        t0 = time.perf_counter()
        ok4, code4, out4, err4 = runner.run_module("analyze_assets", [
            "--mirror", str(run_dir / "mirror"),
            "--out-json", str(analysis_out)
        ], timeout=get_module_timeout("analyze_assets"))
        runtime4 = time.perf_counter() - t0
        files_an, images_found = assets_metrics(read_json_safe(analysis_out))
        stages[3]["pct"] = 1.0 if ok4 else 0.0
        stages[3]["status"] = "completed" if ok4 else "failed"
        module_results["analyze_assets"] = {
            "status": "success" if ok4 else "failed",
            "exit_code": code4,
            "runtime_seconds": round(runtime4, 1),
            "output_size_bytes": size_bytes(analysis_out),
            "key_metrics": {"files_analyzed": files_an, "images_found": images_found}
        }
        if not ok4:
            cont, reason = assess_module_failure(run_dir, "analyze_assets", code4, err4)
            record_error("analyze_assets", "ERROR" if not cont else "WARNING", reason)
            logger.error(f"analyze_assets failed: {reason}")
            if not cont:
                critical_stop = True
        update_and_print(0)

    # 5. Intelligence Scanning
    urls_out = run_dir / "urls" / "urls.json"
    hits_out = run_dir / "findings" / "regex_hits.json"
    if not critical_stop:
        stages[4]["status"] = "in_progress"
        update_and_print(0)
        args5 = [
            "--mirror", str(run_dir / "mirror"),
            "--rules", str(run_dir / "lists" / "osint_rules.json"),
            "--block-hosts", str(run_dir / "lists" / "block_hosts.txt"),
            "--out-urls", str(urls_out),
            "--out-hits", str(hits_out),
            "--scan-size-limit", "10485760",
            "--concurrency", str(args.concurrency),
            "--file-timeout-seconds", "10"
        ]
        proc5 = runner.run_module_popen("intel_scan", args5)
        t0 = time.perf_counter()
        last_print = 0.0
        pct5 = 0.0
        while True:
            ret = proc5.poll()
            now = time.perf_counter()
            if now - last_print >= 10.0:
                pct5 = min(1.0, pct5 + 0.05)
                stages[4]["pct"] = pct5
                elapsed_current = now - t0
                eta_cur = (elapsed_current / max(pct5, 0.01)) * (1 - pct5) if pct5 < 1 else 0
                update_and_print(eta_cur)
                last_print = now
            if ret is not None:
                break
            if now - t0 > get_module_timeout("intel_scan", 0):
                try:
                    proc5.kill()
                except Exception:
                    pass
                record_error("intel_scan", "ERROR", f"Module timeout after {get_module_timeout('intel_scan', 0)} seconds")
                logger.error("intel_scan timed out")
                break
            time.sleep(0.5)
        stdout5, stderr5 = proc5.communicate(timeout=5) if proc5.stdout else ("", "")
        code5 = proc5.returncode if proc5.returncode is not None else 124
        ok5 = code5 == 0
        runtime5 = time.perf_counter() - t0
        urls_found, unique_urls, regex_matches = intel_metrics(read_json_safe(urls_out), read_json_safe(hits_out))
        stages[4]["pct"] = 1.0 if ok5 else stages[4]["pct"]
        stages[4]["status"] = "completed" if ok5 else "failed"
        module_results["intel_scan"] = {
            "status": "success" if ok5 else "failed",
            "exit_code": code5,
            "runtime_seconds": round(runtime5, 1),
            "output_size_bytes": size_bytes(hits_out),
            "key_metrics": {"urls_found": urls_found, "unique_urls": unique_urls, "regex_matches": regex_matches}
        }
        if not ok5:
            cont, reason = assess_module_failure(run_dir, "intel_scan", code5, stderr5)
            record_error("intel_scan", "ERROR" if not cont else "WARNING", reason)
            logger.error(f"intel_scan failed: {reason}")
            if not cont:
                critical_stop = True
        update_and_print(0)

    # 6. Output Packaging
    domains_out = run_dir / "findings" / "domains.json"
    if not critical_stop:
        stages[5]["status"] = "in_progress"
        update_and_print(0)
        t0 = time.perf_counter()
        ok6, code6, out6, err6 = runner.run_module("package_outputs", [
            "--urls", str(urls_out),
            "--hits", str(hits_out),
            "--out-domains", str(domains_out)
        ], timeout=get_module_timeout("package_outputs"))
        runtime6 = time.perf_counter() - t0
        uniq_domains, verified = package_metrics(read_json_safe(domains_out))
        stages[5]["pct"] = 1.0 if ok6 else 0.0
        stages[5]["status"] = "completed" if ok6 else "failed"
        module_results["package_outputs"] = {
            "status": "success" if ok6 else "failed",
            "exit_code": code6,
            "runtime_seconds": round(runtime6, 1),
            "output_size_bytes": size_bytes(domains_out),
            "key_metrics": {"unique_domains": uniq_domains, "pipeline_files_verified": verified}
        }
        if not ok6:
            cont, reason = assess_module_failure(run_dir, "package_outputs", code6, err6)
            record_error("package_outputs", "ERROR" if not cont else "WARNING", reason)
            logger.error(f"package_outputs failed: {reason}")
            if not cont:
                critical_stop = True
        update_and_print(0)

    total_runtime = time.perf_counter() - pipeline_start
    completed_at = iso_now()
    cleanup_run_directory(run_dir, keep_successful=not critical_stop)

    statuses = [module_results.get(k, {}).get("status") for k in ["cdx_enumerate","plan_builder","fetch_unique","analyze_assets","intel_scan","package_outputs"]]
    has_failed = any(s in (None, "failed") for s in statuses)
    partial = any(s == "partial_success" for s in statuses)
    warnings_count = len([e for e in errors if e["level"] == "WARNING"])
    critical_errors = len([e for e in errors if e["level"] == "ERROR"])

    overall_status = "completed"
    exit_code = 0
    if has_failed:
        overall_status = "failed"
        exit_code = 9
    elif partial or warnings_count > 0 or critical_errors > 0:
        overall_status = "completed_with_warnings"
        exit_code = 1

    errors_json = {
        "module": "wrap_run",
        "timestamp": iso_now(),
        "pipeline_errors": errors,
        "stats": {
            "total_errors": len(errors),
            "modules_with_errors": len(set([e["module"] for e in errors])),
            "critical_errors": critical_errors,
            "warnings": warnings_count
        }
    }
    with open(run_dir / "errors.json", "w", encoding="utf-8") as f:
        json.dump(errors_json, f, indent=2)

    captures_processed = module_results.get("cdx_enumerate", {}).get("key_metrics", {}).get("total_captures", 0)
    pages_downloaded = module_results.get("fetch_unique", {}).get("key_metrics", {}).get("pages_downloaded", 0)
    assets_downloaded = module_results.get("fetch_unique", {}).get("key_metrics", {}).get("assets_downloaded", 0)
    files_analyzed = module_results.get("analyze_assets", {}).get("key_metrics", {}).get("files_analyzed", 0)
    urls_extracted = module_results.get("intel_scan", {}).get("key_metrics", {}).get("unique_urls", 0)
    domains_identified = module_results.get("package_outputs", {}).get("key_metrics", {}).get("unique_domains", 0)
    total_data_downloaded_mb = round(module_results.get("fetch_unique", {}).get("output_size_bytes", 0) / (1024*1024), 1) if module_results.get("fetch_unique") else 0.0
    success_rate_percent = round(100.0 * (assets_downloaded / max(1, assets_downloaded + module_results.get("fetch_unique", {}).get("key_metrics", {}).get("assets_failed", 0))), 1) if module_results.get("fetch_unique") else 0.0

    pipeline_summary = {
        "pipeline_summary": {
            "status": "completed" if exit_code == 0 else ("completed_with_warnings" if exit_code == 1 else "failed"),
            "failed_stage": None if exit_code != 9 else next((k for k, v in module_results.items() if v.get("status") == "failed"), None),
            "run_id": run_dir.name,
            "domain": args.domain,
            "date_range": f"{args.date_from} to {args.date_to}",
            "total_runtime_seconds": round(total_runtime, 1),
            "started_at": started_at,
            "completed_at": completed_at
        },
        "module_results": module_results,
        "overall_stats": {
            "captures_processed": captures_processed,
            "pages_downloaded": pages_downloaded,
            "assets_downloaded": assets_downloaded,
            "files_analyzed": files_analyzed,
            "urls_extracted": urls_extracted,
            "domains_identified": domains_identified,
            "total_data_downloaded_mb": total_data_downloaded_mb,
            "success_rate_percent": success_rate_percent
        }
    }
    with open(run_dir / "pipeline_summary.json", "w", encoding="utf-8") as f:
        json.dump(pipeline_summary, f, indent=2)

    if exit_code == 9:
        logger.error("Pipeline failed. Review errors.json and run.log. Try reducing concurrency or narrowing date range.")
    elif exit_code == 1:
        logger.warning("Pipeline completed with warnings. Some data may be missing or partial.")
    else:
        logger.info("Pipeline completed successfully.")

    sys.exit(exit_code)

if __name__ == "__main__":
    main()
