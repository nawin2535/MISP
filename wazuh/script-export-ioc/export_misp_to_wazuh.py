import os
import argparse
import urllib3
import concurrent.futures
from typing import Optional, List, Dict
from pymisp import PyMISP
from dotenv import load_dotenv
from cidr_keys import wazuh_keys

load_dotenv()

# Disable warnings for insecure requests
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configuration defaults (can be overridden by environment variables)
MISP_URL = os.environ.get("MISP_URL")
API_KEY = os.environ.get("MISP_API_KEY")
# Read-only key of org MDO-MOPH (51). ThreatFox events since Aug 2026 are owned by org 51 with
# distribution 0, invisible to the org-1 sync key kept in .env. Remove the file to fall back to .env.
KEY_FILE = os.environ.get("MISP_API_KEY_FILE", "/etc/misp-export/wazuh-export.SECRET")
if os.path.isfile(KEY_FILE):
    with open(KEY_FILE, encoding="utf-8") as fh:
        API_KEY = fh.read().strip()
VERIFY_SSL = os.environ.get("MISP_VERIFY_SSL", "False").lower() in ("true", "1", "t")

# Batch size for pagination. Recommended: 1000.
BATCH_SIZE = 1000
MAX_WORKERS = 5
MAX_RETRIES = 3

# Attribute types that should be time-filtered with --days.
# Other types (sha256, domain, hostname, ...) are exported in full regardless of age.
TIME_FILTERED_TYPES = {"ip-src", "ip-dst", "ip-src|port", "ip-dst|port"}

# MISP REST parameter used for --days. We use attribute_timestamp (NOT
# publish_timestamp) because publish_timestamp filters on when the parent
# event was last published — operators re-publish events to refresh tags,
# which lets stale IoCs (added many months ago) leak through. Switched
# 2026-06-01 after observing 2025-07 IoCs returned by a 300d filter.
TIME_FILTER_PARAM = "attribute_timestamp"


def _age_filter_value(type_attribute, days: int):
    """Return '<days>d' if any type should be time-filtered, else None.
    Accepts string or list type_attribute (e.g. ['ip-dst','ip-dst|port'])."""
    if days <= 0:
        return None
    types = [type_attribute] if isinstance(type_attribute, str) else list(type_attribute)
    if any(t in TIME_FILTERED_TYPES for t in types):
        return f"{days}d"
    return None

def format_wazuh_entry(attr: Dict) -> List[str]:
    """Formats a MISP attribute into Wazuh CDB lines, properly quoting colons.
    Composite ip-*|port types stored as 'IP|PORT' — strip port so Wazuh matches by IP only.
    ip-* CIDR values become prefix keys (cidr_keys.py) — address_match_key never matches 'a.b.c.0/24'."""
    value = attr.get("value")
    event_id = attr.get("event_id")
    attr_type = attr.get("type", "")

    if not value:
        return []

    if attr_type in ("ip-dst|port", "ip-src|port") and "|" in value:
        value = value.split("|", 1)[0]
    elif attr_type.endswith("|sha256") and "|" in value:
        # filename|sha256 (ThaiCERT events) -> hash only, same key form as plain sha256
        value = value.rsplit("|", 1)[1]

    keys = wazuh_keys(value) if attr_type.startswith("ip-") else [value]
    if not keys:
        print(f"skip CIDR without a Wazuh key form: {value} (Event_{event_id})")
    return [f'"{k}":Event_{event_id}' if ":" in k else f"{k}:Event_{event_id}" for k in keys]

def fetch_page_attributes(misp_instance: PyMISP, page: int, limit: int, type_attribute,
                          age_filter: Optional[str] = None) -> Optional[List[Dict]]:
    """Fetches a single page of attributes with retry logic.
    If age_filter is given (e.g. '300d'), restricts results via TIME_FILTER_PARAM
    (default attribute_timestamp)."""
    print(f"[{type_attribute}] Fetching page {page}...")

    search_kwargs = dict(
        controller='attributes',
        type_attribute=type_attribute,
        to_ids=1,
        return_format='json',
        limit=limit,
        page=page,
    )
    if age_filter:
        search_kwargs[TIME_FILTER_PARAM] = age_filter

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = misp_instance.search(**search_kwargs)
            
            if isinstance(response, dict) and 'response' in response:
                return response['response'].get('Attribute', [])
            elif isinstance(response, list):
                return response
            elif isinstance(response, dict):
                return response.get('Attribute', [])
            return []
            
        except Exception as e:
            print(f"[{type_attribute}] Error fetching page {page} (Attempt {attempt}/{MAX_RETRIES}): {e}")
            if attempt == MAX_RETRIES:
                print(f"[{type_attribute}] Failed to fetch page {page} after {MAX_RETRIES} attempts.")
                return None
            
    return None

def fetch_and_export_attributes(misp: PyMISP, output_file: str, type_attribute, days: int = 0):
    age_filter = _age_filter_value(type_attribute, days)
    window_note = f" ({TIME_FILTER_PARAM}={age_filter})" if age_filter else " (no time filter)"
    print(f"Connecting to MISP for {type_attribute} -> {output_file} with {MAX_WORKERS} workers{window_note}...")
    total_entries = 0

    with open(output_file, 'w', encoding='utf-8') as f:
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            # Initial batch of tasks
            future_to_page = {
                executor.submit(fetch_page_attributes, misp, page, BATCH_SIZE, type_attribute, age_filter): page
                for page in range(1, MAX_WORKERS + 1)
            }

            next_page_to_submit = MAX_WORKERS + 1
            stop_submission = False

            while future_to_page:
                # Wait for at least one future to complete
                done, _ = concurrent.futures.wait(
                    future_to_page, return_when=concurrent.futures.FIRST_COMPLETED
                )

                for future in done:
                    page = future_to_page.pop(future)
                    try:
                        attributes = future.result()

                        if attributes is None:
                            # A page failed completely after all retries.
                            # Stop submission to prevent infinite looping on a disconnected server.
                            print(f"Stopping further submission due to repeated failures on page {page}.")
                            stop_submission = True
                        else:
                            count = 0
                            for attr in attributes:
                                for entry in format_wazuh_entry(attr):
                                    f.write(f"{entry}\n")
                                    count += 1
                            total_entries += count

                            # If we fetched successfully and got fewer attributes than the limit,
                            # we have reached the end of the data stream.
                            if len(attributes) < BATCH_SIZE:
                                stop_submission = True

                        if not stop_submission:
                            new_future = executor.submit(
                                fetch_page_attributes, misp, next_page_to_submit, BATCH_SIZE,
                                type_attribute, age_filter
                            )
                            future_to_page[new_future] = next_page_to_submit
                            next_page_to_submit += 1

                    except Exception as exc:
                        print(f"Page {page} generated an unexpected exception: {exc}")
                        stop_submission = True

    print(f"Done. Successfully wrote {total_entries} entries to {output_file}")

def main():
    parser = argparse.ArgumentParser(description="Export MISP attributes to Wazuh CDB format.")
    parser.add_argument("output_file", nargs="?", default="misp_sha256", help="Output file name or 'all' to export predefined sets.")
    parser.add_argument("--type", dest="type_attribute", default="sha256",
                        help="MISP attribute type, comma-separated for several into one file "
                             "(e.g. sha256 or 'ip-dst,ip-dst|port')")
    parser.add_argument("--output-dir", dest="output_dir", default=".", help="Directory to save the exported files")
    parser.add_argument("--days", type=int, default=300,
                        help=f"{TIME_FILTER_PARAM} window in days, applied ONLY to {sorted(TIME_FILTERED_TYPES)} "
                             f"(other types pull all). Set 0 to disable. Default: 300")

    args = parser.parse_args()

    # Create output directory if it doesn't exist
    if args.output_dir != ".":
        os.makedirs(args.output_dir, exist_ok=True)

    # Initialize PyMISP connection once, to be reused across all thread pools
    print(f"Initializing PyMISP connection to {MISP_URL}...")
    try:
        misp = PyMISP(MISP_URL, API_KEY, ssl=VERIFY_SSL)
    except Exception as e:
        print(f"Failed to connect to MISP: {e}")
        return

    if args.output_file == "all":
        # Predefined mapping: output_file -> type_attribute
        tasks = [
            ("misp_ip-src", ["ip-src", "ip-src|port"]),
            ("misp_ip-dst", ["ip-dst", "ip-dst|port"]),
            ("misp_sha256", ["sha256", "filename|sha256"]),
            ("misp_domain", ["domain", "hostname"])
        ]
        
        print(f"Starting batch export for ALL types (days={args.days} for {sorted(TIME_FILTERED_TYPES)})...")
        for out_file, attr_type in tasks:
            full_path = os.path.join(args.output_dir, out_file)
            print(f"\n--- Starting export: {attr_type} -> {full_path} ---")
            fetch_and_export_attributes(misp, full_path, attr_type, days=args.days)
            print(f"--- Finished export: {attr_type} ---")
    else:
        # Single file export. Callers (cron, misp-webhook/refresh.sh) must list composite types
        # explicitly - '--type ip-dst' alone silently drops ThreatFox ip-dst|port.
        full_path = os.path.join(args.output_dir, args.output_file)
        types = [t.strip() for t in args.type_attribute.split(",") if t.strip()]
        type_attribute = types[0] if len(types) == 1 else types
        fetch_and_export_attributes(misp, full_path, type_attribute, days=args.days)

if __name__ == "__main__":
    main()