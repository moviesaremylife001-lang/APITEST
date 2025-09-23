#!/usr/bin/env python3
import argparse
import json
import logging
import re
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse, quote
import requests

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s',
    datefmt='%Y-%m-%dT%H:%M:%SZ',
    handlers=[
        logging.FileHandler('run.log', encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

def validate_domain(domain):
    """Validate domain format"""
    if not domain or domain in ['.', '*']:
        return False
    # Basic domain validation
    pattern = r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    return bool(re.match(pattern, domain))

def validate_date(date_str):
    """Validate date format YYYY-MM-DD"""
    try:
        datetime.strptime(date_str, '%Y-%m-%d')
        return True
    except ValueError:
        return False

def parse_arguments():
    """Parse and validate command line arguments"""
    parser = argparse.ArgumentParser(description='Query Internet Archive CDX API')
    parser.add_argument('--domain', required=True, help='Base domain')
    parser.add_argument('--from', dest='date_from', required=True, help='Start date (YYYY-MM-DD)')
    parser.add_argument('--to', dest='date_to', required=True, help='End date (YYYY-MM-DD)')
    parser.add_argument('--include-subdomains', action='store_true', help='Include subdomains')
    parser.add_argument('--out-json', required=True, help='Output JSON file path')
    parser.add_argument('--timeout', type=int, default=30, help='HTTP timeout in seconds')
    parser.add_argument('--max-retries', type=int, default=3, help='Max retries per API call')
    parser.add_argument('--user-agent', default='WaybackOSINT/1.0 (+win)', help='User-Agent header')
    
    args = parser.parse_args()
    
    # Validate domain
    if not validate_domain(args.domain):
        print(f"Error: Invalid domain format: {args.domain}")
        sys.exit(2)
    
    # Validate dates
    if not validate_date(args.date_from):
        print(f"Error: Invalid date format for --from: {args.date_from}")
        sys.exit(2)
    if not validate_date(args.date_to):
        print(f"Error: Invalid date format for --to: {args.date_to}")
        sys.exit(2)
    
    # Check date range
    from_date = datetime.strptime(args.date_from, '%Y-%m-%d')
    to_date = datetime.strptime(args.date_to, '%Y-%m-%d')
    
    if from_date > to_date:
        print("Error: --from date must be <= --to date")
        sys.exit(2)
    
    if (to_date - from_date).days > 14:
        print("Error: Date range cannot exceed 14 days")
        sys.exit(2)
    
    # Validate output path
    out_path = Path(args.out_json)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        print(f"Error: Cannot create output directory: {e}")
        sys.exit(2)
    
    # Validate numeric arguments
    if args.timeout < 1:
        print("Error: --timeout must be >= 1")
        sys.exit(2)
    if args.max_retries < 0:
        print("Error: --max-retries must be >= 0")
        sys.exit(2)
    
    return args

def make_cdx_request(url, params, headers, timeout, max_retries):
    """Make CDX API request with retry logic"""
    backoff_times = [1, 2, 4, 8, 10]
    
    for attempt in range(max_retries + 1):
        try:
            response = requests.get(url, params=params, headers=headers, timeout=timeout)
            
            if response.status_code == 200:
                return response
            elif response.status_code == 429:  # Rate limit
                if attempt < max_retries:
                    wait_time = min(backoff_times[attempt], 10)
                    logger.info(f"cdx_retry attempt={attempt+1} reason=rate_limit wait={wait_time}s")
                    time.sleep(wait_time)
                    continue
            elif 400 <= response.status_code < 500:
                # Don't retry on 4xx errors (except 429)
                logger.error(f"cdx_error status={response.status_code} message={response.text}")
                sys.exit(5)
            elif response.status_code >= 500:
                if attempt < max_retries:
                    wait_time = min(backoff_times[attempt], 10)
                    logger.info(f"cdx_retry attempt={attempt+1} reason=server_error wait={wait_time}s")
                    time.sleep(wait_time)
                    continue
                    
        except (requests.Timeout, requests.ConnectionError) as e:
            if attempt < max_retries:
                wait_time = min(backoff_times[attempt], 10)
                logger.info(f"cdx_retry attempt={attempt+1} reason={type(e).__name__} wait={wait_time}s")
                time.sleep(wait_time)
                continue
            else:
                logger.error(f"cdx_error type=network message={str(e)}")
                sys.exit(5)
    
    logger.error("cdx_error message=max_retries_exceeded")
    sys.exit(5)

def query_cdx_api(args):
    """Query CDX API and stream results"""
    start_time = time.time()
    
    # Convert dates to CDX format
    from_timestamp = args.date_from.replace('-', '') + '000000'
    to_timestamp = args.date_to.replace('-', '') + '235959'
    
    # Build URL pattern
    if args.include_subdomains:
        url_pattern = f"*.{args.domain}"
        match_type = "domain"
    else:
        url_pattern = args.domain
        match_type = "host"
    
    logger.info(f"cdx_start domain={args.domain} from={args.date_from} to={args.date_to} subdomains={args.include_subdomains}")
    
    # CDX API endpoint
    cdx_url = "https://web.archive.org/cdx/search/cdx"
    
    # Base parameters
    params = {
        'url': url_pattern,
        'matchType': match_type,
        'from': from_timestamp,
        'to': to_timestamp,
        'output': 'json',
        'fl': 'timestamp,original,urlkey,status,mime,digest,length',
        'showResumeKey': 'true',
        'limit': '5000'
    }
    
    headers = {
        'User-Agent': args.user_agent
    }
    
    # Open output file for streaming
    output_path = Path(args.out_json)
    total_captures = 0
    page_count = 0
    api_calls = 0
    errors = []
    
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            # Write JSON header
            f.write('{"module":"cdx_enumerate",')
            f.write(f'"timestamp":"{datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}",')
            f.write('"config":{')
            f.write(f'"domain":"{args.domain}",')
            f.write(f'"date_from":"{args.date_from}",')
            f.write(f'"date_to":"{args.date_to}",')
            f.write(f'"include_subdomains":{str(args.include_subdomains).lower()}')
            f.write('},"data":[')
            
            first_capture = True
            resume_key = None
            
            while True:
                # Update params with resume key if available
                if resume_key:
                    params['resumeKey'] = resume_key
                
                logger.info(f"cdx_page_start page={page_count} resume_key={bool(resume_key)}")
                
                # Make API request
                api_calls += 1
                response = make_cdx_request(cdx_url, params, headers, args.timeout, args.max_retries)
                
                # Parse response
                lines = response.text.strip().split('\n')
                if not lines:
                    break
                
                # First line is header (skip it)
                data_lines = lines[1:] if page_count == 0 else lines
                
                # Check if last line is resume key (not JSON)
                resume_key = None
                if data_lines and not data_lines[-1].startswith('['):
                    resume_key = data_lines[-1]
                    data_lines = data_lines[:-1]
                
                # Process captures
                page_captures = 0
                for line in data_lines:
                    if not line.strip():
                        continue
                    
                    try:
                        capture = json.loads(line)
                        if len(capture) >= 7:
                            # Extract hostname from original URL
                            try:
                                parsed_url = urlparse(capture[1])
                                original_host = parsed_url.netloc
                            except:
                                original_host = ""
                            
                            # Build capture object
                            capture_obj = {
                                "timestamp": capture[0],
                                "original": capture[1],
                                "urlkey": capture[2],
                                "status": capture[3],
                                "mime": capture[4],
                                "digest": capture[5],
                                "length": capture[6],
                                "original_host": original_host
                            }
                            
                            # Write capture
                            if not first_capture:
                                f.write(',')
                            f.write(json.dumps(capture_obj))
                            first_capture = False
                            
                            page_captures += 1
                            total_captures += 1
                            
                    except json.JSONDecodeError:
                        logger.warning(f"cdx_parse_error line={line[:50]}...")
                        continue
                
                logger.info(f"cdx_page_complete page={page_count} captures={page_captures} total={total_captures} more={bool(resume_key)}")
                
                # Progress indication
                print(f"CDX Enumeration: Processing page {page_count + 1}... ({total_captures:,} captures so far)")
                
                page_count += 1
                
                if not resume_key:
                    break
            
            # Close data array and add stats
            duration = time.time() - start_time
            f.write('],"stats":{')
            f.write(f'"total_captures":{total_captures},')
            f.write(f'"pages_processed":{page_count},')
            f.write(f'"processing_time_seconds":{duration:.1f},')
            f.write(f'"api_calls_made":{api_calls}')
            f.write('},"errors":')
            f.write(json.dumps(errors))
            f.write('}')
            
        # Final progress
        print(f"CDX Enumeration: {'█' * 16} 100% ({total_captures:,} total captures)")
        
        logger.info(f"cdx_complete total_captures={total_captures} pages={page_count} api_calls={api_calls} duration={duration:.1f}s")
        
    except Exception as e:
        logger.error(f"cdx_error type=unexpected message={str(e)}")
        sys.exit(7)

def main():
    """Main entry point"""
    try:
        args = parse_arguments()
        query_cdx_api(args)
        sys.exit(0)
    except KeyboardInterrupt:
        logger.info("cdx_interrupted")
        sys.exit(7)
    except Exception as e:
        logger.error(f"cdx_error type=unexpected message={str(e)}")
        sys.exit(7)

if __name__ == "__main__":
    main()
