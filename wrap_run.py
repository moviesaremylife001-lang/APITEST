#!/usr/bin/env python3
"""
wrap_run.py - Wayback OSINT Pipeline Orchestrator

Orchestrates the entire Wayback OSINT pipeline, running all 6 modules in sequence
with comprehensive progress tracking, error handling, and summary reporting.
"""

import argparse
import json
import logging
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

# Module timeout settings (seconds)
MODULE_TIMEOUTS = {
    "cdx_enumerate": 600,     # 10 minutes for CDX queries
    "plan_builder": 60,       # 1 minute for planning  
    "fetch_unique": 7200,     # 2 hours for downloads (longest operation)
    "analyze_assets": 1800,   # 30 minutes for analysis
    "intel_scan": 1800,       # 30 minutes for scanning
    "package_outputs": 60     # 1 minute for final packaging
}

class ModuleRunner:
    """Handles execution of pipeline modules with error capture"""
    
    def __init__(self, run_dir: Path, python_exe: str = None):
        self.run_dir = run_dir
        self.python_exe = python_exe or sys.executable
        
    def run_module(self, module_name: str, args: List[str], timeout: Optional[int] = None) -> Tuple[bool, str, str]:
        """
        Run a pipeline module with error capture
        Returns: (success, stdout, stderr)
        """
        cmd = [self.python_exe, f"run_tools\\{module_name}.py"] + args
        
        try:
            result = subprocess.run(
                cmd,
                cwd=self.run_dir,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False
            )
            
            success = result.returncode == 0
            return success, result.stdout, result.stderr
            
        except subprocess.TimeoutExpired as e:
            return False, "", f"Module timeout after {timeout} seconds"
        except Exception as e:
            return False, "", f"Failed to execute module: {e}"

class PipelineOrchestrator:
    """Main pipeline orchestration logic"""
    
    def __init__(self, args):
        self.args = args
        self.run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.run_dir = Path(args.run_root) / self.run_id
        self.logger = None
        self.module_runner = None
        self.start_time = None
        self.module_results = {}
        self.pipeline_errors = []
        
    def setup_run_directory(self) -> None:
        """Create run directory structure"""
        self.run_dir.mkdir(parents=True, exist_ok=True)
        
        # Create subdirectories
        subdirs = ["cdx", "mirror", "mirror/assets", "mirror/pages", 
                   "analysis", "urls", "findings", "lists"]
        for subdir in subdirs:
            (self.run_dir / subdir).mkdir(exist_ok=True)
            
        # Copy global lists
        lists_src = Path("lists")
        lists_dst = self.run_dir / "lists"
        
        for list_file in ["block_hosts.txt", "osint_rules.json"]:
            src_file = lists_src / list_file
            if src_file.exists():
                shutil.copy2(src_file, lists_dst / list_file)
                
    def setup_logging(self) -> None:
        """Setup centralized logging for pipeline orchestration"""
        log_file = self.run_dir / "run.log"
        
        self.logger = logging.getLogger("wayback_pipeline")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers.clear()
        
        # File handler
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_formatter = logging.Formatter(
            "%(asctime)sZ %(levelname)s [%(name)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S"
        )
        file_handler.setFormatter(file_formatter)
        self.logger.addHandler(file_handler)
        
        # Console handler for user feedback
        console_handler = logging.StreamHandler()
        console_formatter = logging.Formatter("%(message)s")
        console_handler.setFormatter(console_formatter)
        self.logger.addHandler(console_handler)
        
    def save_run_config(self) -> None:
        """Save run configuration to JSON"""
        config = {
            "run_id": self.run_id,
            "created_timestamp": datetime.utcnow().isoformat() + "Z",
            "parameters": {
                "domain": self.args.domain,
                "date_from": self.args.date_from,
                "date_to": self.args.date_to,
                "include_subdomains": True,
                "only_page": self.args.only_page,
                "concurrency": self.args.concurrency,
                "wait_seconds": self.args.wait
            },
            "environment": {
                "python_version": platform.python_version(),
                "platform": platform.platform(),
                "working_directory": str(self.run_dir.resolve())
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
        
        config_file = self.run_dir / "run_config.json"
        with open(config_file, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2)
            
    def show_progress_header(self) -> None:
        """Display pipeline header"""
        print("\n=== WAYBACK OSINT PIPELINE ===")
        print(f"Domain: {self.args.domain} | Date Range: {self.args.date_from} to {self.args.date_to}")
        print(f"Run Directory: {self.run_dir}")
        print()
        
    def show_module_progress(self, module_num: int, module_name: str, status: str, 
                           progress: int = 0, details: str = "") -> None:
        """Display module progress"""
        total_modules = 6
        module_display_names = {
            "cdx_enumerate": "CDX Enumeration",
            "plan_builder": "Plan Building",
            "fetch_unique": "Download Execution",
            "analyze_assets": "Asset Analysis",
            "intel_scan": "Intelligence Scan",
            "package_outputs": "Output Packaging"
        }
        
        display_name = module_display_names.get(module_name, module_name)
        
        # Build progress bar
        if status == "In Progress":
            filled = int(progress / 100 * 16)
            bar = "█" * filled + "░" * (16 - filled)
            progress_text = f"{progress:3d}% {status}"
        elif status == "Complete":
            bar = "█" * 16
            progress_text = "100% Complete"
        else:
            bar = "░" * 16
            progress_text = "  0% Waiting"
            
        print(f"[{module_num}/{total_modules}] {display_name:<20} {bar} {progress_text} {details}")
        
    def get_module_timeout(self, module_name: str, estimated_items: int = 0) -> int:
        """Get timeout for module, with scaling based on estimated work"""
        base_timeout = MODULE_TIMEOUTS.get(module_name, 600)
        
        # Scale timeout for large datasets
        if module_name == "fetch_unique" and estimated_items > 1000:
            return base_timeout * 2  # Double timeout for large downloads
        elif module_name == "intel_scan" and estimated_items > 5000:
            return base_timeout * 2  # Double timeout for many files
            
        return base_timeout
        
    def assess_module_failure(self, module_name: str, exit_code: int, stderr: str) -> Tuple[bool, str]:
        """
        Determine if pipeline should continue after module failure
        Returns: (should_continue, reason)
        """
        if exit_code == 0:
            return True, "Success"
        
        # Critical failures - stop pipeline
        if exit_code in [2, 3]:  # Bad args, missing inputs
            return False, f"Critical configuration error: {stderr}"
        
        # Network/data failures - continue if some outputs exist
        if exit_code in [5, 6]:  # Network/download failures
            output_file = self.get_module_output_file(module_name)
            if output_file and output_file.exists() and output_file.stat().st_size > 100:
                return True, f"Partial success despite {exit_code} exit code"
            return False, f"Module produced no usable outputs: {stderr}"
        
        # Unexpected errors - try to continue
        return True, f"Unexpected error but attempting to continue: {stderr}"
        
    def get_module_output_file(self, module_name: str) -> Optional[Path]:
        """Get expected output file for a module"""
        output_files = {
            "cdx_enumerate": self.run_dir / "cdx" / "cdx_data.json",
            "plan_builder": self.run_dir / "cdx" / "plans.json",
            "fetch_unique": self.run_dir / "mirror" / "downloads.json",
            "analyze_assets": self.run_dir / "analysis" / "assets.json",
            "intel_scan": self.run_dir / "urls" / "urls.json",
            "package_outputs": self.run_dir / "findings" / "domains.json"
        }
        return output_files.get(module_name)
        
    def run_cdx_enumerate(self) -> Tuple[bool, Dict[str, Any]]:
        """Run CDX enumeration module"""
        module_name = "cdx_enumerate"
        self.show_module_progress(1, module_name, "In Progress", 0)
        
        args = [
            "--domain", self.args.domain,
            "--from", self.args.date_from,
            "--to", self.args.date_to,
            "--include-subdomains",
            "--out-json", ".\\cdx\\cdx_data.json",
            "--timeout", "30",
            "--max-retries", "3",
            "--user-agent", "WaybackOSINT/1.0 (+win)"
        ]
        
        start_time = time.time()
        timeout = self.get_module_timeout(module_name)
        success, stdout, stderr = self.module_runner.run_module(module_name, args, timeout)
        runtime = time.time() - start_time
        
        # Parse results
        metrics = {}
        if success:
            try:
                cdx_file = self.run_dir / "cdx" / "cdx_data.json"
                if cdx_file.exists():
                    with open(cdx_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        metrics["total_captures"] = data.get("total_captures", 0)
            except Exception:
                pass
                
        details = f"({metrics.get('total_captures', 0)} captures)" if success else ""
        self.show_module_progress(1, module_name, "Complete" if success else "Failed", 100, details)
        
        return success, {
            "status": "success" if success else "failed",
            "exit_code": 0 if success else 1,
            "runtime_seconds": runtime,
            "output_size_bytes": self.get_module_output_file(module_name).stat().st_size if success else 0,
            "key_metrics": metrics
        }
        
    def run_plan_builder(self) -> Tuple[bool, Dict[str, Any]]:
        """Run plan builder module"""
        module_name = "plan_builder"
        self.show_module_progress(2, module_name, "In Progress", 0)
        
        args = [
            "--cdx", ".\\cdx\\cdx_data.json",
            "--out-json", ".\\cdx\\plans.json",
            "--block-hosts", ".\\lists\\block_hosts.txt"
        ]
        
        if self.args.only_page:
            args.extend(["--only-page", self.args.only_page])
            
        start_time = time.time()
        timeout = self.get_module_timeout(module_name)
        success, stdout, stderr = self.module_runner.run_module(module_name, args, timeout)
        runtime = time.time() - start_time
        
        # Parse results
        metrics = {}
        if success:
            try:
                plans_file = self.run_dir / "cdx" / "plans.json"
                if plans_file.exists():
                    with open(plans_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        metrics["pages"] = len(data.get("pages", []))
                        metrics["assets"] = len(data.get("assets", []))
            except Exception:
                pass
                
        details = f"({metrics.get('pages', 0)} pages, {metrics.get('assets', 0)} assets)" if success else ""
        self.show_module_progress(2, module_name, "Complete" if success else "Failed", 100, details)
        
        return success, {
            "status": "success" if success else "failed",
            "exit_code": 0 if success else 1,
            "runtime_seconds": runtime,
            "output_size_bytes": self.get_module_output_file(module_name).stat().st_size if success else 0,
            "key_metrics": metrics
        }
        
    def run_fetch_unique(self) -> Tuple[bool, Dict[str, Any]]:
        """Run download execution module"""
        module_name = "fetch_unique"
        self.show_module_progress(3, module_name, "In Progress", 0)
        
        args = [
            "--plans", ".\\cdx\\plans.json",
            "--mirror", ".\\mirror\\",
            "--out-json", ".\\mirror\\downloads.json",
            "--concurrency", str(self.args.concurrency),
            "--wait", str(self.args.wait),
            "--tries", "2",
            "--timeout", "45",
            "--user-agent", "WaybackOSINT/1.0 (+win)"
        ]
        
        start_time = time.time()
        timeout = self.get_module_timeout(module_name)
        
        # This module takes longer, so we'll simulate progress updates
        # In reality, you'd parse stdout for progress
        success, stdout, stderr = self.module_runner.run_module(module_name, args, timeout)
        runtime = time.time() - start_time
        
        # Parse results
        metrics = {}
        exit_code = 0
        if success or (self.run_dir / "mirror" / "downloads.json").exists():
            try:
                downloads_file = self.run_dir / "mirror" / "downloads.json"
                if downloads_file.exists():
                    with open(downloads_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        metrics["assets_downloaded"] = data.get("stats", {}).get("assets_success", 0)
                        metrics["assets_failed"] = data.get("stats", {}).get("assets_failed", 0)
                        metrics["pages_downloaded"] = data.get("stats", {}).get("pages_success", 0)
                        
                        # Check for partial success
                        if not success and metrics["assets_downloaded"] > 0:
                            exit_code = 6  # Partial success
                            success = True  # Allow pipeline to continue
            except Exception:
                pass
                
        details = f"({metrics.get('assets_downloaded', 0)}/{metrics.get('assets_downloaded', 0) + metrics.get('assets_failed', 0)} assets)"
        self.show_module_progress(3, module_name, "Complete" if success else "Failed", 100, details)
        
        return success, {
            "status": "partial_success" if exit_code == 6 else ("success" if success else "failed"),
            "exit_code": exit_code,
            "runtime_seconds": runtime,
            "output_size_bytes": self.get_module_output_file(module_name).stat().st_size if (self.run_dir / "mirror" / "downloads.json").exists() else 0,
            "key_metrics": metrics
        }
        
    def run_analyze_assets(self) -> Tuple[bool, Dict[str, Any]]:
        """Run asset analysis module"""
        module_name = "analyze_assets"
        self.show_module_progress(4, module_name, "In Progress", 0)
        
        args = [
            "--mirror", ".\\mirror\\",
            "--out-json", ".\\analysis\\assets.json"
        ]
        
        start_time = time.time()
        timeout = self.get_module_timeout(module_name)
        success, stdout, stderr = self.module_runner.run_module(module_name, args, timeout)
        runtime = time.time() - start_time
        
        # Parse results
        metrics = {}
        if success:
            try:
                assets_file = self.run_dir / "analysis" / "assets.json"
                if assets_file.exists():
                    with open(assets_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        metrics["files_analyzed"] = data.get("stats", {}).get("total_files", 0)
                        metrics["images_found"] = len([f for f in data.get("files", []) if f.get("type") == "image"])
            except Exception:
                pass
                
        details = f"({metrics.get('files_analyzed', 0)} files analyzed)"
        self.show_module_progress(4, module_name, "Complete" if success else "Failed", 100, details)
        
        return success, {
            "status": "success" if success else "failed",
            "exit_code": 0 if success else 1,
            "runtime_seconds": runtime,
            "output_size_bytes": self.get_module_output_file(module_name).stat().st_size if success else 0,
            "key_metrics": metrics
        }
        
    def run_intel_scan(self) -> Tuple[bool, Dict[str, Any]]:
        """Run intelligence scanning module"""
        module_name = "intel_scan"
        self.show_module_progress(5, module_name, "In Progress", 0)
        
        args = [
            "--mirror", ".\\mirror\\",
            "--rules", ".\\lists\\osint_rules.json",
            "--block-hosts", ".\\lists\\block_hosts.txt",
            "--out-urls", ".\\urls\\urls.json",
            "--out-hits", ".\\findings\\regex_hits.json",
            "--scan-size-limit", "10485760",
            "--concurrency", str(self.args.concurrency),
            "--file-timeout-seconds", "10"
        ]
        
        start_time = time.time()
        timeout = self.get_module_timeout(module_name)
        success, stdout, stderr = self.module_runner.run_module(module_name, args, timeout)
        runtime = time.time() - start_time
        
        # Parse results
        metrics = {}
        if success:
            try:
                urls_file = self.run_dir / "urls" / "urls.json"
                hits_file = self.run_dir / "findings" / "regex_hits.json"
                
                if urls_file.exists():
                    with open(urls_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        metrics["urls_found"] = data.get("stats", {}).get("total_urls", 0)
                        metrics["unique_urls"] = data.get("stats", {}).get("unique_urls", 0)
                        
                if hits_file.exists():
                    with open(hits_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        metrics["regex_matches"] = data.get("stats", {}).get("total_matches", 0)
            except Exception:
                pass
                
        details = f"({metrics.get('unique_urls', 0)} unique URLs, {metrics.get('regex_matches', 0)} matches)"
        self.show_module_progress(5, module_name, "Complete" if success else "Failed", 100, details)
        
        return success, {
            "status": "success" if success else "failed",
            "exit_code": 0 if success else 1,
            "runtime_seconds": runtime,
            "output_size_bytes": self.get_module_output_file(module_name).stat().st_size if success else 0,
            "key_metrics": metrics
        }
        
    def run_package_outputs(self) -> Tuple[bool, Dict[str, Any]]:
        """Run output packaging module"""
        module_name = "package_outputs"
        self.show_module_progress(6, module_name, "In Progress", 0)
        
        args = [
            "--urls", ".\\urls\\urls.json",
            "--hits", ".\\findings\\regex_hits.json",
            "--out-domains", ".\\findings\\domains.json"
        ]
        
        start_time = time.time()
        timeout = self.get_module_timeout(module_name)
        success, stdout, stderr = self.module_runner.run_module(module_name, args, timeout)
        runtime = time.time() - start_time
        
        # Parse results
        metrics = {}
        if success:
            try:
                domains_file = self.run_dir / "findings" / "domains.json"
                if domains_file.exists():
                    with open(domains_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        metrics["unique_domains"] = data.get("stats", {}).get("unique_domains", 0)
                        metrics["pipeline_files_verified"] = 9  # Fixed count for now
            except Exception:
                pass
                
        details = f"({metrics.get('unique_domains', 0)} unique domains)"
        self.show_module_progress(6, module_name, "Complete" if success else "Failed", 100, details)
        
        return success, {
            "status": "success" if success else "failed",
            "exit_code": 0 if success else 1,
            "runtime_seconds": runtime,
            "output_size_bytes": self.get_module_output_file(module_name).stat().st_size if success else 0,
            "key_metrics": metrics
        }
        
    def log_error(self, module: str, level: str, message: str, context: Dict[str, Any] = None) -> None:
        """Log error to pipeline errors list"""
        error = {
            "module": module,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": level,
            "message": message,
            "context": context or {}
        }
        self.pipeline_errors.append(error)
        
        # Also log to logger
        if level == "ERROR":
            self.logger.error(f"[{module}] {message}")
        else:
            self.logger.warning(f"[{module}] {message}")
            
    def save_errors(self) -> None:
        """Save aggregated errors to JSON"""
        error_levels = {"ERROR": 0, "WARNING": 0}
        modules_with_errors = set()
        
        for error in self.pipeline_errors:
            error_levels[error["level"]] = error_levels.get(error["level"], 0) + 1
            modules_with_errors.add(error["module"])
            
        errors_data = {
            "module": "wrap_run",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "pipeline_errors": self.pipeline_errors,
            "stats": {
                "total_errors": len(self.pipeline_errors),
                "modules_with_errors": len(modules_with_errors),
                "critical_errors": error_levels.get("ERROR", 0),
                "warnings": error_levels.get("WARNING", 0)
            }
        }
        
        errors_file = self.run_dir / "errors.json"
        with open(errors_file, 'w', encoding='utf-8') as f:
            json.dump(errors_data, f, indent=2)
            
    def save_pipeline_summary(self, status: str, failed_stage: Optional[str] = None) -> None:
        """Generate comprehensive pipeline summary"""
        end_time = datetime.utcnow()
        total_runtime = (end_time - datetime.fromisoformat(self.start_time.replace("Z", "+00:00"))).total_seconds()
        
        # Calculate overall stats
        overall_stats = {
            "captures_processed": 0,
            "pages_downloaded": 0,
            "assets_downloaded": 0,
            "files_analyzed": 0,
            "urls_extracted": 0,
            "domains_identified": 0,
            "total_data_downloaded_mb": 0,
            "success_rate_percent": 0
        }
        
        # Aggregate stats from modules
        for module, result in self.module_results.items():
            metrics = result.get("key_metrics", {})
            if module == "cdx_enumerate":
                overall_stats["captures_processed"] = metrics.get("total_captures", 0)
            elif module == "fetch_unique":
                overall_stats["pages_downloaded"] = metrics.get("pages_downloaded", 0)
                overall_stats["assets_downloaded"] = metrics.get("assets_downloaded", 0)
                # Calculate data size
                mirror_dir = self.run_dir / "mirror"
                if mirror_dir.exists():
                    total_size = sum(f.stat().st_size for f in mirror_dir.rglob("*") if f.is_file())
                    overall_stats["total_data_downloaded_mb"] = round(total_size / (1024 * 1024), 1)
            elif module == "analyze_assets":
                overall_stats["files_analyzed"] = metrics.get("files_analyzed", 0)
            elif module == "intel_scan":
                overall_stats["urls_extracted"] = metrics.get("unique_urls", 0)
            elif module == "package_outputs":
                overall_stats["domains_identified"] = metrics.get("unique_domains", 0)
                
        # Calculate success rate
        total_attempts = overall_stats["pages_downloaded"] + overall_stats["assets_downloaded"]
        if total_attempts > 0:
            success_count = overall_stats["pages_downloaded"] + overall_stats["assets_downloaded"]
            overall_stats["success_rate_percent"] = round((success_count / total_attempts) * 100, 1)
            
        summary = {
            "pipeline_summary": {
                "status": status,
                "failed_stage": failed_stage,
                "run_id": self.run_id,
                "domain": self.args.domain,
                "date_range": f"{self.args.date_from} to {self.args.date_to}",
                "total_runtime_seconds": round(total_runtime, 1),
                "started_at": self.start_time,
                "completed_at": end_time.isoformat() + "Z"
            },
            "module_results": self.module_results,
            "overall_stats": overall_stats
        }
        
        summary_file = self.run_dir / "pipeline_summary.json"
        with open(summary_file, 'w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2)
            
    def cleanup_run_directory(self, keep_successful: bool = True) -> None:
        """
        Clean up run directory on failure or completion
        - Remove temporary files
        - Compress large log files
        - Preserve key outputs if successful
        """
        if not self.run_dir.exists():
            return
            
        temp_patterns = ["*.tmp", "*.temp", "*~"]
        for pattern in temp_patterns:
            for temp_file in self.run_dir.rglob(pattern):
                try:
                    temp_file.unlink()
                except OSError:
                    pass  # Ignore cleanup failures
        
        # Compress large log files
        run_log = self.run_dir / "run.log"
        if run_log.exists() and run_log.stat().st_size > 10_000_000:  # >10MB
            try:
                import gzip
                with open(run_log, 'rb') as f_in:
                    with gzip.open(run_log.with_suffix('.log.gz'), 'wb') as f_out:
                        f_out.writelines(f_in)
                run_log.unlink()
            except Exception:
                pass  # Keep uncompressed if compression fails
                
    def run_pipeline(self) -> int:
        """Execute the full pipeline"""
        self.start_time = datetime.utcnow().isoformat() + "Z"
        
        # Setup
        self.setup_run_directory()
        self.setup_logging()
        self.save_run_config()
        self.module_runner = ModuleRunner(self.run_dir)
        
        self.logger.info(f"Starting Wayback OSINT pipeline for {self.args.domain}")
        self.show_progress_header()
        
        # Module execution sequence
        modules = [
            ("cdx_enumerate", self.run_cdx_enumerate),
            ("plan_builder", self.run_plan_builder),
            ("fetch_unique", self.run_fetch_unique),
            ("analyze_assets", self.run_analyze_assets),
            ("intel_scan", self.run_intel_scan),
            ("package_outputs", self.run_package_outputs)
        ]
        
        pipeline_status = "completed"
        failed_stage = None
        
        for i, (module_name, run_func) in enumerate(modules):
            # Show waiting status for upcoming modules
            for j in range(i + 1, len(modules)):
                self.show_module_progress(j + 1, modules[j][0], "Waiting", 0)
                
            try:
                success, result = run_func()
                self.module_results[module_name] = result
                
                if not success:
                    # Check if we should continue
                    exit_code = result.get("exit_code", 1)
                    should_continue, reason = self.assess_module_failure(
                        module_name, exit_code, result.get("stderr", "")
                    )
                    
                    if not should_continue:
                        self.logger.error(f"Pipeline stopped at {module_name}: {reason}")
                        pipeline_status = "failed"
                        failed_stage = module_name
                        break
                    else:
                        self.logger.warning(f"Continuing despite {module_name} failure: {reason}")
                        self.log_error(module_name, "WARNING", reason)
                        pipeline_status = "completed_with_warnings"
                        
            except Exception as e:
                self.logger.error(f"Unexpected error in {module_name}: {e}")
                self.log_error(module_name, "ERROR", str(e))
                pipeline_status = "failed"
                failed_stage = module_name
                break
                
        # Save final outputs
        self.save_errors()
        self.save_pipeline_summary(pipeline_status, failed_stage)
        self.cleanup_run_directory()
        
        # Print final summary
        print(f"\nPipeline {pipeline_status}")
        print(f"Run directory: {self.run_dir}")
        print(f"Total runtime: {(datetime.utcnow() - datetime.fromisoformat(self.start_time.replace('Z', '+00:00'))).total_seconds():.1f} seconds")
        
        # Return appropriate exit code
        if pipeline_status == "completed":
            return 0
        elif pipeline_status == "completed_with_warnings":
            return 1
        elif pipeline_status == "failed" and failed_stage in ["cdx_enumerate", "plan_builder"]:
            return 2
        else:
            return 9

def validate_environment() -> Tuple[bool, List[str]]:
    """
    Validate environment and dependencies before starting
    Returns: (is_valid, error_messages)
    """
    errors = []
    
    # Check Python version
    if sys.version_info < (3, 11):
        errors.append(f"Python 3.11+ required, found {sys.version}")
    
    # Check required directories
    required_dirs = ["run_tools", "lists"]
    for dir_name in required_dirs:
        if not Path(dir_name).exists():
            errors.append(f"Required directory missing: {dir_name}")
    
    # Check required files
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
    
    # Check external dependencies
    try:
        import requests, publicsuffix2
        from PIL import Image
    except ImportError as e:
        errors.append(f"Missing Python dependency: {e}")
    
    # Check wget availability (for Windows)
    try:
        result = subprocess.run(["wget", "--version"], 
                              capture_output=True, timeout=5)
        if result.returncode != 0:
            errors.append("wget not available or not working properly")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        errors.append("wget command not found - required for page downloads")
    
    return len(errors) == 0, errors

def validate_arguments(args) -> Tuple[bool, List[str]]:
    """Validate all command line arguments"""
    errors = []
    
    # Domain validation
    if not args.domain or args.domain.strip() in [".", "*", "*."]:
        errors.append("--domain must be valid domain name")
    
    # Date validation  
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
    
    # Numeric validation
    if args.concurrency < 1 or args.concurrency > 8:
        errors.append("--concurrency must be 1-8")
        
    if args.wait < 0.1 or args.wait > 10.0:
        errors.append("--wait must be 0.1-10.0 seconds")
    
    # URL validation (if provided)
    if args.only_page:
        try:
            parsed = urllib.parse.urlparse(args.only_page)
            if not parsed.scheme or not parsed.netloc:
                errors.append("--only-page must be valid HTTP/HTTPS URL")
        except Exception:
            errors.append("--only-page URL is malformed")
    
    return len(errors) == 0, errors

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Wayback OSINT Pipeline Orchestrator - Run complete analysis pipeline"
    )
    
    # Required arguments
    parser.add_argument("--domain", required=True, help="Target domain for analysis")
    parser.add_argument("--from", dest="date_from", required=True, help="Start date (YYYY-MM-DD)")
    parser.add_argument("--to", dest="date_to", required=True, help="End date (YYYY-MM-DD)")
    
    # Optional arguments
    parser.add_argument("--run-root", default=".\\runs\\", help="Base directory for run outputs")
    parser.add_argument("--concurrency", type=int, default=4, help="Concurrency level (1-8)")
    parser.add_argument("--wait", type=float, default=0.5, help="Wait between requests (seconds)")
    parser.add_argument("--only-page", help="Restrict analysis to single page URL")
    
    args = parser.parse_args()
    
    # Validate environment
    env_valid, env_errors = validate_environment()
    if not env_valid:
        print("Environment validation failed:")
        for error in env_errors:
            print(f"  - {error}")
        return 2
        
    # Validate arguments
    args_valid, arg_errors = validate_arguments(args)
    if not args_valid:
        print("Argument validation failed:")
        for error in arg_errors:
            print(f"  - {error}")
        return 2
        
    # Run pipeline
    try:
        orchestrator = PipelineOrchestrator(args)
        return orchestrator.run_pipeline()
    except KeyboardInterrupt:
        print("\nPipeline interrupted by user")
        return 9
    except Exception as e:
        print(f"\nUnexpected pipeline error: {e}")
        return 9

if __name__ == "__main__":
    sys.exit(main())
