# run_tools/analyze_assets.py
#!/usr/bin/env python3
import argparse
import hashlib
import json
import mimetypes
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple, Dict, Any

# ---------- Utilities ----------

def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

def format_bytes(n: int) -> str:
    # Human-readable bytes with MB/GB as appropriate
    gb = 1024 ** 3
    mb = 1024 ** 2
    if n >= gb:
        return f"{n / gb:.1f} GB"
    else:
        return f"{n / mb:.1f} MB"

def progress_bar(percent: float, width: int = 16) -> str:
    percent = max(0.0, min(1.0, percent))
    filled = int(round(percent * width))
    filled = min(filled, width)
    bar = "█" * filled + "░" * (width - filled)
    return bar

def is_hidden_rel(path: Path, base: Path) -> bool:
    try:
        rel = path.relative_to(base)
    except Exception:
        return False
    for part in rel.parts:
        if part.startswith('.'):
            return True
    return False

# ---------- File discovery ----------

def find_all_files(mirror_dir: Path) -> List[Path]:
    """
    Recursively find all files in assets/ and pages/ subdirectories
    Skip hidden files/directories (starting with .)
    Sort results for deterministic output
    """
    all_files: List[Path] = []

    assets_dir = mirror_dir / "assets"
    if assets_dir.exists():
        all_files.extend(assets_dir.rglob("*"))

    pages_dir = mirror_dir / "pages"
    if pages_dir.exists():
        all_files.extend(pages_dir.rglob("*"))

    files = [
        f for f in all_files
        if f.is_file() and not f.name.startswith('.') and not is_hidden_rel(f, mirror_dir)
    ]
    return sorted(files, key=lambda p: str(p).lower())

# ---------- Content type detection ----------

def detect_content_type(file_path: Path) -> str:
    """
    1. Try mimetypes.guess_type() based on file extension
    2. If unknown, read first few bytes for magic number detection
    3. Common magic numbers:
       - JPEG: FF D8 FF
       - PNG: 89 50 4E 47 0D 0A 1A 0A
       - GIF: 47 49 46 38 (GIF8)
       - PDF: 25 50 44 46 (%PDF)
       - HTML: 3C 21 44 4F 43 54 59 50 45 (<!DOCTYPE) or 3C 68 74 6D 6C (<html)
    4. Default to "application/octet-stream" if undetectable
    """
    guessed, _enc = mimetypes.guess_type(str(file_path))
    if guessed:
        return guessed

    try:
        with open(file_path, "rb") as f:
            header = f.read(512)
    except Exception:
        return "application/octet-stream"

    if header.startswith(b"\xFF\xD8\xFF"):
        return "image/jpeg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if header.startswith(b"GIF8"):
        return "image/gif"
    if header.startswith(b"%PDF"):
        return "application/pdf"

    # HTML detection (case-insensitive), allow leading whitespace/BOM
    sample = header.lstrip()
    low = sample.lower()
    if low.startswith(b"<!doctype") or low.startswith(b"<html"):
        return "text/html"

    return "application/octet-stream"

# ---------- MD5 and image classification ----------

def compute_md5_stream(file_path: Path) -> str:
    """
    Read file in 8KB chunks to avoid loading large files into memory
    Return 32-character lowercase hex string
    """
    md5_hash = hashlib.md5()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b""):
            md5_hash.update(chunk)
    return md5_hash.hexdigest().lower()

def compute_md5_and_size(file_path: Path) -> Tuple[str, int]:
    md5_hash = hashlib.md5()
    total = 0
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            total += len(chunk)
            md5_hash.update(chunk)
    return md5_hash.hexdigest().lower(), total

def is_image_file(file_path: Path, content_type: str) -> bool:
    """
    Determine if file is an image based on content type and extension
    No external libraries required
    """
    # Check content type first
    if content_type.startswith('image/'):
        return True

    # Check file extension as fallback
    image_extensions = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.svg', '.ico'}
    return file_path.suffix.lower() in image_extensions

# ---------- Analysis ----------

def analyze_files(files: List[Path], mirror_dir: Path, progress_update_interval: float = 2.0) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[Dict[str, Any]]]:
    data: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    start_time = time.time()
    last_update = start_time
    processed_bytes_total = 0
    image_count = 0
    non_image_count = 0

    total_files = len(files)
    print(f"Asset Analysis: Scanning files... ({format(total_files, ',')} files found)")

    for idx, file_path in enumerate(files, start=1):
        rel_path = ""
        try:
            rel_path = file_path.relative_to(mirror_dir).as_posix()
        except Exception:
            rel_path = file_path.as_posix()

        try:
            md5_hex, size_bytes = compute_md5_and_size(file_path)
            processed_bytes_total += size_bytes

            ctype = detect_content_type(file_path)
            if ctype == "application/octet-stream":
                # Log recoverable error: unknown content type
                errors.append({
                    "timestamp": utc_now_iso(),
                    "level": "WARNING",
                    "stage": "file_analysis",
                    "message": "Cannot determine content type",
                    "context": {
                        "file_path": rel_path,
                        "file_size_bytes": size_bytes
                    },
                    "recoverable": True
                })

            img = is_image_file(file_path, ctype)

            data.append({
                "local_path": rel_path,
                "bytes": size_bytes,
                "md5": md5_hex,
                "content_type": ctype,
                "is_image": img
            })

            if img:
                image_count += 1
            else:
                non_image_count += 1

        except Exception as e:
            # Attempt to stat for size info, but ignore errors
            file_size_bytes = None
            try:
                file_size_bytes = file_path.stat().st_size
            except Exception:
                pass

            errors.append({
                "timestamp": utc_now_iso(),
                "level": "WARNING",
                "stage": "file_analysis",
                "message": "Cannot read file - possibly locked or corrupted",
                "context": {
                    "file_path": rel_path,
                    "file_size_bytes": file_size_bytes,
                    "exception": f"{type(e).__name__}: {e}"
                },
                "recoverable": True
            })

        # Progress update
        now = time.time()
        if (now - last_update) >= progress_update_interval or idx == total_files:
            elapsed = max(1e-6, now - start_time)
            rate = idx / elapsed
            percent = idx / total_files if total_files else 1.0
            bar = progress_bar(percent)
            processed_str = format_bytes(processed_bytes_total)
            print(f"Asset Analysis: {bar} {int(percent*100)}% ({format(idx, ',')}/{format(total_files, ',')}) - {processed_str} processed - {rate:.1f} files/s")
            last_update = now

    end_time = time.time()
    stats = {
        "total_files": total_files,
        "total_bytes": sum(item["bytes"] for item in data),
        "image_files": image_count,
        "non_image_files": non_image_count,
        "processing_time_seconds": round(end_time - start_time, 1)
    }
    # Final completion line
    print(f"Asset Analysis: {progress_bar(1.0)} 100% Complete - {format(total_files, ',')} files analyzed")

    return data, stats, errors

# ---------- CLI and main ----------

def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze assets to compute MD5, sizes, and content types.")
    parser.add_argument("--mirror", required=True, help="Mirror directory containing downloaded files")
    parser.add_argument("--out-json", required=True, dest="out_json", help="Output analysis JSON file")
    args = parser.parse_args()

    mirror_arg = args.mirror
    out_json_arg = args.out_json

    mirror_dir = Path(mirror_arg)
    if not mirror_dir.exists() or not mirror_dir.is_dir():
        print("FATAL: Mirror directory doesn't exist or isn't readable", file=sys.stderr)
        return 4

    try:
        files = find_all_files(mirror_dir)
    except Exception as e:
        print(f"FATAL: Failed to scan mirror directory: {e}", file=sys.stderr)
        return 4

    # Ensure output directory exists
    out_path = Path(out_json_arg)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        print(f"FATAL: Cannot create output directory: {e}", file=sys.stderr)
        return 4

    data, stats, errors = analyze_files(files, mirror_dir)

    output: Dict[str, Any] = {
        "module": "analyze_assets",
        "timestamp": utc_now_iso(),
        "config": {
            "mirror_dir": mirror_arg,
            "total_files_found": len(files)
        },
        "data": data,
        "stats": stats,
        "errors": errors
    }

    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(output, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"FATAL: Cannot write output JSON file: {e}", file=sys.stderr)
        return 4

    return 0

if __name__ == "__main__":
    sys.exit(main())
