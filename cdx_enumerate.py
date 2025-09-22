# run_tools/cdx_enumerate.py
import argparse
import json
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

import requests


ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"
CDX_ENDPOINT = "https://web.archive.org/cdx/search/cdx"


def iso_now() -> str:
    return datetime.utcnow().strftime(ISO_FMT)


def log_line(log_path: Path, level: str, event: str, kv: dict | None = None) -> None:
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8", newline="\n") as f:
            parts = [iso_now(), level.upper(), event]
            if kv:
                for k, v in kv.items():
                    parts.append(f"{k}={v}")
            f.write(" ".join(parts) + "\n")
    except Exception:
        # Logging must never crash the tool
        pass


def valid_domain(domain: str) -> bool:
    if not domain:
        return False
    if domain in (".", "*"):
        return False
    # Basic DNS hostname regex (ASCII)
    import re

    pat = re.compile(
        r"^(?!-)(?:[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$"
    )
    return bool(pat.match(domain))


def parse_date(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%Y-%m-%d")
    except Exception:
        return None


def ensure_output_dir(path: Path) -> bool:
    try:
        if path.parent:
            path.parent.mkdir(parents=True, exist_ok=True)
        return True
    except Exception:
        return False


def add_error(errors: list, message: str, context: dict, recoverable: bool) -> None:
    errors.append(
        {
            "timestamp": iso_now(),
            "level": "ERROR",
            "stage": "cdx_fetch",
            "message": message,
            "context": context,
            "recoverable": recoverable,
        }
    )


def build_params(domain: str, include_subdomains: bool, date_from: datetime, date_to: datetime, resume_key: str | None):
    url_param = f"*.{domain}" if include_subdomains else domain
    match_type = "domain" if include_subdomains else "host"
    return {
        "url": url_param,
        "matchType": match_type,
        "from": date_from.strftime("%Y%m%d") + "000000",
        "to": date_to.strftime("%Y%m%d") + "235959",
        "output": "json",
        "fl": "timestamp,original,urlkey,status,mime,digest,length",
        "showResumeKey": "true",
        "limit": "5000",
        **({"resumeKey": resume_key} if resume_key else {}),
    }


def prepare_request_url(params: dict) -> str:
    req = requests.Request("GET", CDX_ENDPOINT, params=params)
    prepped = req.prepare()
    return prepped.url


def extract_host(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def main() -> int:
    parser = argparse.ArgumentParser(prog="cdx_enumerate.py", add_help=True)
    parser.add_argument("--domain", required=True, type=str, help='Base domain (e.g., "example.com")')
    parser.add_argument("--from", dest="date_from", required=True, type=str, help="Start date YYYY-MM-DD")
    parser.add_argument("--to", dest="date_to", required=True, type=str, help="End date YYYY-MM-DD")
    parser.add_argument("--include-subdomains", action="store_true", help="Include *.domain.com captures")
    parser.add_argument("--out-json", required=True, type=str, help="Output JSON file path")
    parser.add_argument("--timeout", required=False, type=int, default=30, help="HTTP timeout seconds")
    parser.add_argument("--max-retries", required=False, type=int, default=3, help="Max retries per API call")
    parser.add_argument("--user-agent", required=False, type=str, default="WaybackOSINT/1.0 (+cdx_enumerate)", help="HTTP User-Agent header")
    args = parser.parse_args()

    # Validation
    if not valid_domain(args.domain):
        sys.stderr.write("Validation error: --domain must be a valid domain (e.g., example.com)\n")
        return 2
    df = parse_date(args.date_from)
    dt = parse_date(args.date_to)
    if not df or not dt:
        sys.stderr.write("Validation error: --from and --to must be in YYYY-MM-DD format\n")
        return 2
    if df > dt:
        sys.stderr.write("Validation error: --from must be earlier than or equal to --to\n")
        return 2
    if (dt - df).days > 14:
        sys.stderr.write("Validation error: Date range must be at most 14 days\n")
        return 2
    if args.timeout is None or args.timeout < 1:
        sys.stderr.write("Validation error: --timeout must be >= 1\n")
        return 2
    if args.max_retries is None or args.max_retries < 0:
        sys.stderr.write("Validation error: --max-retries must be >= 0\n")
        return 2
    out_path = Path(args.out_json)
    if not ensure_output_dir(out_path):
        sys.stderr.write("Validation error: Output directory is not creatable\n")
        return 2

    # Initialize logging
    log_path = Path("run.log")
    log_line(
        log_path,
        "INFO",
        "cdx_start",
        {
            "domain": args.domain,
            "from": args.date_from,
            "to": args.date_to,
            "subdomains": str(args.include_subdomains).lower(),
        },
    )

    # Prepare output JSON streaming
    total_captures = 0
    pages_processed = 0
    api_calls_made = 0
    errors: list = []
    first_capture = True
    start_time = time.monotonic()

    # Pre-write JSON header
    try:
        f = out_path.open("w", encoding="utf-8", newline="\n")
    except Exception:
        sys.stderr.write("Unexpected error: Cannot open output file for writing\n")
        return 7

    config_obj = {
        "domain": args.domain,
        "date_from": args.date_from,
        "date_to": args.date_to,
        "include_subdomains": bool(args.include_subdomains),
    }
    try:
        f.write("{")
        f.write('"module":"cdx_enumerate",')
        f.write(f'"timestamp":"{iso_now()}",')
        f.write('"config":')
        f.write(json.dumps(config_obj, ensure_ascii=False))
        f.write(',"data":[')
        f.flush()
    except Exception:
        try:
            f.close()
        except Exception:
            pass
        sys.stderr.write("Unexpected error: Failed to write output header\n")
        return 7

    # CDX pagination
    resume_key: str | None = None
    page_index = 0
    headers = {"User-Agent": args.user_agent}
    fatal_exit_code: int | None = None
    fatal_message: str | None = None

    try:
        while True:
            params = build_params(args.domain, args.include_subdomains, df, dt, resume_key)
            req_url = prepare_request_url(params)
            log_line(
                log_path,
                "INFO",
                "cdx_page_start",
                {"page": str(page_index), "resume_key": str(bool(resume_key)).lower()},
            )
            print(f"CDX Enumeration: Processing page {page_index}... ({format(total_captures, ',')} captures so far)")
            sys.stdout.flush()

            # Request with retry
            attempt = 0
            response = None
            while True:
                attempt += 1
                try:
                    response = requests.get(CDX_ENDPOINT, params=params, headers=headers, timeout=args.timeout, stream=True)
                    api_calls_made += 1
                    status = response.status_code
                    if status == 429 or (500 <= status <= 599):
                        recoverable = True
                        message = f"HTTP {status} error from CDX API"
                        add_error(errors, message, {"url": req_url, "attempt": attempt, "page": page_index}, recoverable)
                        log_line(log_path, "WARN", "cdx_retry", {"attempt": str(attempt), "page": str(page_index), "status": str(status)})
                        if attempt <= args.max_retries:
                            backoff = min(10, 2 ** (attempt - 1))
                            time.sleep(backoff)
                            continue
                        else:
                            fatal_exit_code = 5
                            fatal_message = message
                            break
                    elif 400 <= status <= 499:
                        # Non-retryable client error (except 429 handled above)
                        message = f"HTTP {status} error from CDX API"
                        add_error(errors, message, {"url": req_url, "attempt": attempt, "page": page_index}, False)
                        fatal_exit_code = 5
                        fatal_message = message
                        break
                    else:
                        # OK
                        break
                except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
                    recoverable = True
                    message = f"Network error: {type(e).__name__}"
                    add_error(errors, message, {"url": req_url, "attempt": attempt, "page": page_index}, recoverable)
                    log_line(log_path, "WARN", "cdx_retry", {"attempt": str(attempt), "page": str(page_index), "reason": type(e).__name__})
                    if attempt <= args.max_retries:
                        backoff = min(10, 2 ** (attempt - 1))
                        time.sleep(backoff)
                        continue
                    else:
                        fatal_exit_code = 5
                        fatal_message = message
                        break
                except Exception as e:
                    add_error(errors, f"Unexpected request error: {type(e).__name__}", {"url": req_url, "attempt": attempt, "page": page_index}, False)
                    fatal_exit_code = 7
                    fatal_message = f"Unexpected request error: {type(e).__name__}"
                    break

            if fatal_exit_code:
                break
            if response is None:
                fatal_exit_code = 5
                fatal_message = "No response from CDX API"
                break

            # Parse response stream
            page_captures = 0
            this_resume: str | None = None
            header_seen = False
            try:
                for raw_line in response.iter_lines(decode_unicode=True):
                    if raw_line is None:
                        continue
                    line = raw_line.strip()
                    if not line:
                        continue
                    if not header_seen:
                        # Expect header JSON array
                        if line.startswith("["):
                            try:
                                _hdr = json.loads(line)
                            except Exception:
                                add_error(errors, "Malformed JSON header from CDX API", {"url": req_url, "page": page_index}, False)
                                fatal_exit_code = 5
                                fatal_message = "Malformed JSON header from CDX API"
                                break
                            header_seen = True
                            continue
                        else:
                            # Unexpected, but treat as resume key (rare)
                            this_resume = line
                            header_seen = True
                            continue
                    # After header
                    if line.startswith("["):
                        try:
                            arr = json.loads(line)
                        except Exception:
                            add_error(errors, "Malformed JSON line from CDX API", {"url": req_url, "page": page_index}, False)
                            fatal_exit_code = 5
                            fatal_message = "Malformed JSON line from CDX API"
                            break
                        if not isinstance(arr, list) or len(arr) < 7:
                            add_error(errors, "Unexpected CDX record format", {"url": req_url, "page": page_index}, False)
                            fatal_exit_code = 5
                            fatal_message = "Unexpected CDX record format"
                            break
                        cap = {
                            "timestamp": str(arr[0]),
                            "original": str(arr[1]),
                            "urlkey": str(arr[2]),
                            "status": str(arr[3]),
                            "mime": str(arr[4]),
                            "digest": str(arr[5]),
                            "length": str(arr[6]),
                        }
                        cap["original_host"] = extract_host(cap["original"])
                        try:
                            if not first_capture:
                                f.write(",")
                            f.write(json.dumps(cap, ensure_ascii=False))
                            first_capture = False
                        except Exception:
                            add_error(errors, "File write error during streaming", {"page": page_index}, False)
                            fatal_exit_code = 7
                            fatal_message = "File write error during streaming"
                            break
                        total_captures += 1
                        page_captures += 1
                    else:
                        # resume key
                        this_resume = line
                # end for
            finally:
                try:
                    response.close()
                except Exception:
                    pass

            if fatal_exit_code:
                break

            pages_processed += 1
            more = bool(this_resume)
            log_line(
                log_path,
                "INFO",
                "cdx_page_complete",
                {
                    "page": str(page_index),
                    "captures": str(page_captures),
                    "total": str(total_captures),
                    "more": str(more).lower(),
                },
            )
            resume_key = this_resume
            if not resume_key:
                break
            page_index += 1

        # End pagination loop
        duration = time.monotonic() - start_time
        print(f"CDX Enumeration: ████████████████ 100% ({format(total_captures, ',')} total captures)")
        sys.stdout.flush()

        # Close JSON
        try:
            f.write('],')
            stats = {
                "total_captures": total_captures,
                "pages_processed": pages_processed if pages_processed > 0 else (0 if fatal_exit_code else 1 if total_captures == 0 else pages_processed),
                "processing_time_seconds": round(duration, 2),
                "api_calls_made": api_calls_made,
            }
            f.write('"stats":')
            f.write(json.dumps(stats, ensure_ascii=False))
            f.write(',"errors":')
            f.write(json.dumps(errors, ensure_ascii=False))
            f.write("}")
            f.flush()
        except Exception:
            try:
                f.close()
            except Exception:
                pass
            sys.stderr.write("Unexpected error: Failed to finalize output JSON\n")
            return 7

        try:
            f.close()
        except Exception:
            pass

        if fatal_exit_code:
            if fatal_message:
                sys.stderr.write(fatal_message + "\n")
            return fatal_exit_code

        log_line(
            log_path,
            "INFO",
            "cdx_complete",
            {
                "total_captures": str(total_captures),
                "pages": str(pages_processed if pages_processed else 1),
                "api_calls": str(api_calls_made),
                "duration": f"{round(duration, 2)}s",
            },
        )

        return 0

    except Exception as e:
        # Attempt to close JSON gracefully on unexpected errors
        try:
            f.write('],')
            stats = {
                "total_captures": total_captures,
                "pages_processed": pages_processed,
                "processing_time_seconds": round(time.monotonic() - start_time, 2),
                "api_calls_made": api_calls_made,
            }
            f.write('"stats":')
            f.write(json.dumps(stats, ensure_ascii=False))
            add_error(errors, f"Unexpected error: {type(e).__name__}", {"page": page_index}, False)
            f.write(',"errors":')
            f.write(json.dumps(errors, ensure_ascii=False))
            f.write("}")
            f.flush()
        except Exception:
            pass
        try:
            f.close()
        except Exception:
            pass
        log_line(log_path, "ERROR", "cdx_exception", {"type": type(e).__name__})
        return 7


if __name__ == "__main__":
    sys.exit(main())
