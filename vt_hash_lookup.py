#!/usr/bin/env python3
"""
VirusTotal Hash Lookup Tool
Reads SHA256 hashes from a CSV, queries VT API v3, and writes enriched results.
"""

import argparse
import csv
import json
import sys
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

VT_API_BASE = "https://www.virustotal.com/api/v3/files"
VT_GUI_BASE = "https://www.virustotal.com/gui/file"

# Fields we extract per hash
OUTPUT_FIELDS = [
    "SHA256",
    "Malware_Name",
    "Filename",
    "CVEs",
    "Detection_Ratio",
    "File_Type",
    "VT_Link",
    "Status",
]


def query_vt(sha256: str, api_key: str) -> dict:
    """Query VT v3 /files/{id} endpoint. Returns parsed JSON or None."""
    url = f"{VT_API_BASE}/{sha256}"
    req = Request(url, headers={"x-apikey": api_key, "Accept": "application/json"})
    try:
        with urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except HTTPError as e:
        if e.code == 404:
            return None
        if e.code == 429:
            print(f"  [!] Rate-limited. Sleeping 60s...", file=sys.stderr)
            time.sleep(60)
            return query_vt(sha256, api_key)  # single retry
        print(f"  [!] HTTP {e.code} for {sha256}: {e.reason}", file=sys.stderr)
        return None
    except URLError as e:
        print(f"  [!] Network error for {sha256}: {e.reason}", file=sys.stderr)
        return None


def extract_malware_name(attrs: dict) -> str:
    """Best-effort malware name from popular_threat_classification or top AV engines."""
    # 1. Try the suggested_threat_label (VT's own aggregation)
    ptc = attrs.get("popular_threat_classification", {})
    label = ptc.get("suggested_threat_label")
    if label:
        return label

    # 2. Fallback: first non-null detection from well-known engines
    results = attrs.get("last_analysis_results", {})
    preferred_engines = [
        "Microsoft", "Kaspersky", "Sophos", "ESET-NOD32",
        "CrowdStrike", "Symantec", "McAfee", "TrendMicro",
    ]
    for engine in preferred_engines:
        det = results.get(engine, {})
        if det.get("category") == "malicious" and det.get("result"):
            return f"{engine}: {det['result']}"

    return "N/A"


def extract_cves(attrs: dict) -> str:
    """Pull CVE IDs from Sigma/IDS results, tags, and sandbox verdicts."""
    cves = set()

    # Tags often contain CVE references
    for tag in attrs.get("tags", []):
        if tag.upper().startswith("CVE-"):
            cves.add(tag.upper())

    # Sigma analysis results
    sigma = attrs.get("sigma_analysis_results", [])
    for rule in sigma:
        for ref in rule.get("rule_references", []):
            if "CVE-" in ref.upper():
                # Extract CVE-YYYY-NNNNN pattern
                parts = ref.upper().split("CVE-")
                for part in parts[1:]:
                    cve_id = "CVE-" + part.split("/")[0].split(")")[0].split(" ")[0].rstrip(",;.")
                    cves.add(cve_id)

    # Sandbox verdicts sometimes carry CVE info in tags
    sandbox = attrs.get("sandbox_verdicts", {})
    for vendor, verdict in sandbox.items():
        for cat in verdict.get("malware_names", []):
            if "CVE-" in cat.upper():
                cves.add(cat.upper())

    # Crowdsourced IDS results
    ids_results = attrs.get("crowdsourced_ids_results", [])
    for ids_hit in ids_results:
        alert_msg = ids_hit.get("alert_msg", "")
        if "CVE-" in alert_msg.upper():
            parts = alert_msg.upper().split("CVE-")
            for part in parts[1:]:
                cve_id = "CVE-" + part.split("/")[0].split(")")[0].split(" ")[0].rstrip(",;.")
                cves.add(cve_id)

    return ", ".join(sorted(cves)) if cves else "N/A"


def extract_filenames(attrs: dict) -> str:
    """Return the meaningful_name or first known name."""
    name = attrs.get("meaningful_name")
    if name:
        return name
    names = attrs.get("names", [])
    return names[0] if names else "N/A"


def extract_detection_ratio(attrs: dict) -> str:
    """e.g. '45/72'"""
    stats = attrs.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    total = sum(stats.values())
    return f"{malicious}/{total}" if total else "N/A"


def extract_file_type(attrs: dict) -> str:
    """Return type_description or type_tag."""
    return attrs.get("type_description") or attrs.get("type_tag") or "N/A"


def process_hash(sha256: str, api_key: str) -> dict:
    """Query VT and return a flat dict of extracted fields."""
    sha256 = sha256.strip().lower()
    row = {"SHA256": sha256}

    data = query_vt(sha256, api_key)
    if data is None:
        row.update({
            "Malware_Name": "Hash not found",
            "Filename": "Hash not found",
            "CVEs": "Hash not found",
            "Detection_Ratio": "Hash not found",
            "File_Type": "Hash not found",
            "VT_Link": "N/A",
            "Status": "Not Found",
        })
        return row

    attrs = data.get("data", {}).get("attributes", {})
    row["Malware_Name"] = extract_malware_name(attrs)
    row["Filename"] = extract_filenames(attrs)
    row["CVEs"] = extract_cves(attrs)
    row["Detection_Ratio"] = extract_detection_ratio(attrs)
    row["File_Type"] = extract_file_type(attrs)
    row["VT_Link"] = f"{VT_GUI_BASE}/{sha256}"
    row["Status"] = "Found"
    return row


def main():
    parser = argparse.ArgumentParser(description="VirusTotal SHA256 hash enrichment tool")
    parser.add_argument("input_csv", help="Path to input CSV with a 'SHA256' column")
    parser.add_argument("--api-key", required=True, help="VirusTotal API key (premium)")
    parser.add_argument("--output", "-o", default=None,
                        help="Output CSV path (default: <input>_enriched.csv)")
    parser.add_argument("--delay", type=float, default=0.25,
                        help="Delay in seconds between API calls (default: 0.25)")
    args = parser.parse_args()

    output_path = args.output or args.input_csv.replace(".csv", "_enriched.csv")

    # Read input hashes
    with open(args.input_csv, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if "SHA256" not in reader.fieldnames:
            print("[ERROR] Input CSV must have a 'SHA256' column.", file=sys.stderr)
            sys.exit(1)
        hashes = [row["SHA256"] for row in reader if row["SHA256"].strip()]

    print(f"[*] Loaded {len(hashes)} hashes from {args.input_csv}")
    print(f"[*] Output will be written to {output_path}")

    results = []
    for i, h in enumerate(hashes, 1):
        print(f"[{i}/{len(hashes)}] Querying {h[:16]}...")
        row = process_hash(h, args.api_key)
        results.append(row)
        print(f"  -> {row['Status']} | {row['Detection_Ratio']} | {row['Malware_Name']}")
        if i < len(hashes):
            time.sleep(args.delay)

    # Write output
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(results)

    found = sum(1 for r in results if r["Status"] == "Found")
    print(f"\n[*] Done. {found}/{len(results)} hashes found. Results in {output_path}")


if __name__ == "__main__":
    main()
