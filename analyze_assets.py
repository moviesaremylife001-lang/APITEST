#!/usr/bin/env python3
"""
analyze_assets.py - Analyze downloaded files to compute MD5 hashes, file sizes, and content types
"""

import argparse
import hashlib
import json
import mimetypes
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(description='Analyze downloaded assets')
    parser.add_argument('--mirror', type=Path, required=True, help='Mirror directory containing downloaded files')
    parser.add_argument('--out-json', type=Path, required=True, help='Output analysis JSON file')
    return parser.parse_args()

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

def detect_content_type(file_path: Path) -> str:
    """
    1. Try mimetypes.guess_type() based on file extension
    2. If unknown, read first few bytes for magic number detection  
    3. Default to "application/octet-stream" if undetectable
    """
    # Try mimetypes first
    mime_type, _ = mimetypes.guess_type(str(file_path))
    if mime_type:
        return mime_type
    
    # Magic number detection
    try:
        with open(file_path, 'rb') as f:
            header = f.read(16)
            
        if len(header) >= 3:
            # JPEG
            if header[:3] == b'\xFF\xD8\xFF':
                return 'image/jpeg'
            # PNG
            elif header[:8] == b'\x89PNG\r\n\x1a\n':
                return 'image/png'
            # GIF
            elif header[:4] == b'GIF8':
                return 'image/gif'
            # PDF
            elif header[:4] == b'%PDF':
                return 'application/pdf'
            # HTML
            elif header[:9].upper() == b'<!DOCTYPE' or header[:5].lower() == b'<html':
                return 'text/html'
    except:
        pass
    
    return 'application/octet-stream'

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

def find_all_files(mirror_dir: Path) -> List[Path]:
    """
    Recursively find all files in assets/ and pages/ subdirectories
    Skip hidden files/directories (starting with .)
    Sort results for deterministic output
    """
    all_files = []
    
    # Scan assets directory
    assets_dir = mirror_dir / "assets"
    if assets_dir.exists():
        all_files.extend(assets_dir.rglob("*"))
        
    # Scan pages directory  
    pages_dir = mirror_dir / "pages"
    if pages_dir.exists():
        all_files.extend(pages_dir.rglob("*"))
    
    # Filter to files only, skip hidden
    files = [f for f in all_files if f.is_file() and not f.name.startswith('.')]
    return sorted(files)  # Deterministic order

def format_bytes(num_bytes: int) -> str:
    """Format bytes to human readable format"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if num_bytes < 1024.0:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} TB"

def show_progress(current: int, total: int, bytes_processed: int, start_time: float):
    """Display progress bar"""
    if total == 0:
        return
    
    percent = (current / total) * 100
    filled = int((current / total) * 16)
    bar = '█' * filled + '░' * (16 - filled)
    
    elapsed = time.time() - start_time
    rate = current / elapsed if elapsed > 0 else 0
    
    sys.stdout.write(f'\rAsset Analysis: {bar} {percent:.0f}% ({current}/{total}) - {format_bytes(bytes_processed)} processed - {rate:.1f} files/s')
    sys.stdout.flush()

def analyze_file(file_path: Path, mirror_dir: Path) -> Optional[Dict]:
    """Analyze a single file and return its metadata"""
    try:
        # Get file size
        file_size = file_path.stat().st_size
        
        # Compute MD5 hash
        md5_hash = compute_md5_stream(file_path)
        
        # Detect content type
        content_type = detect_content_type(file_path)
        
        # Check if image
        is_image = is_image_file(file_path, content_type)
        
        # Get relative path with forward slashes
        relative_path = file_path.relative_to(mirror_dir).as_posix()
        
        return {
            "local_path": relative_path,
            "bytes": file_size,
            "md5": md5_hash,
            "content_type": content_type,
            "is_image": is_image
        }
    except Exception as e:
        return None, str(e), file_path

def main():
    args = parse_arguments()
    
    # Validate mirror directory
    if not args.mirror.exists() or not args.mirror.is_dir():
        print(f"Error: Mirror directory does not exist: {args.mirror}", file=sys.stderr)
        sys.exit(4)
    
    # Create output directory if needed
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    
    # Find all files
    print("Asset Analysis: Scanning files...", end='', flush=True)
    files = find_all_files(args.mirror)
    total_files = len(files)
    print(f" ({total_files} files found)")
    
    # Initialize results
    results = []
    errors = []
    total_bytes = 0
    image_files = 0
    non_image_files = 0
    start_time = time.time()
    
    # Process each file
    for i, file_path in enumerate(files):
        result = analyze_file(file_path, args.mirror)
        
        if isinstance(result, dict):
            results.append(result)
            total_bytes += result["bytes"]
            if result["is_image"]:
                image_files += 1
            else:
                non_image_files += 1
        else:
            _, error_msg, error_path = result
            errors.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "level": "WARNING",
                "stage": "file_analysis",
                "message": "Cannot read file - possibly locked or corrupted",
                "context": {
                    "file_path": str(error_path.relative_to(args.mirror)),
                    "exception": error_msg
                },
                "recoverable": True
            })
        
        # Update progress every 50 files or at end
        if (i + 1) % 50 == 0 or i == total_files - 1:
            show_progress(i + 1, total_files, total_bytes, start_time)
    
    print()  # New line after progress
    
    # Calculate processing time
    processing_time = time.time() - start_time
    
    # Prepare output
    output = {
        "module": "analyze_assets",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "config": {
            "mirror_dir": str(args.mirror) + ("/" if not str(args.mirror).endswith(('/', '\\')) else ""),
            "total_files_found": total_files
        },
        "data": results,
        "stats": {
            "total_files": len(results),
            "total_bytes": total_bytes,
            "image_files": image_files,
            "non_image_files": non_image_files,
            "processing_time_seconds": round(processing_time, 1)
        },
        "errors": errors
    }
    
    # Write output
    try:
        with open(args.out_json, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
        print(f"Asset Analysis: ████████████████ 100% Complete - {len(results)} files analyzed")
        print(f"Results written to: {args.out_json}")
    except Exception as e:
        print(f"Error: Cannot write output file: {e}", file=sys.stderr)
        sys.exit(4)

if __name__ == "__main__":
    main()
