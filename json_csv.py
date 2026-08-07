"""
json_to_csv.py
--------------
Converts a large JSON array of vulnerability records to CSV.

Usage:
    python json_to_csv.py input.json output.csv

Dependencies:
    pip install ijson
"""

import csv
import json
import sys
import ijson
import logging
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# Number of records to scan upfront to discover all column headers.
# Increase if your data has high schema variance across records.
HEADER_DISCOVERY_RECORDS = 500


def serialize_value(value) -> str:
    """
    Stringify complex types (list, dict) as JSON text.
    Scalars are returned as plain strings.
    None becomes an empty string.
    """
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def discover_headers(filepath: Path, max_records: int = HEADER_DISCOVERY_RECORDS) -> list[str]:
    """
    Stream through up to `max_records` records to collect all unique field names,
    preserving insertion order (first seen = first column).
    """
    log.info(f"Scanning up to {max_records} records to discover column headers...")
    seen: dict[str, None] = {}  # ordered set via dict keys

    with open(filepath, "rb") as f:
        records = ijson.items(f, "item")
        for i, record in enumerate(records):
            if i >= max_records:
                break
            for key in record.keys():
                seen[key] = None

    headers = list(seen.keys())
    log.info(f"Discovered {len(headers)} columns: {headers}")
    return headers


def convert(input_path: Path, output_path: Path) -> None:
    headers = discover_headers(input_path)

    if not headers:
        log.error("No records found or file is empty. Aborting.")
        sys.exit(1)

    total = 0
    skipped = 0

    with (
        open(input_path, "rb") as infile,
        open(output_path, "w", newline="", encoding="utf-8") as outfile,
    ):
        writer = csv.DictWriter(
            outfile,
            fieldnames=headers,
            extrasaction="ignore",   # silently drop any column not in headers
            quoting=csv.QUOTE_MINIMAL,
        )
        writer.writeheader()

        records = ijson.items(infile, "item")
        for record in records:
            try:
                row = {key: serialize_value(record.get(key)) for key in headers}
                writer.writerow(row)
                total += 1

                if total % 10_000 == 0:
                    log.info(f"  Processed {total:,} records...")

            except Exception as exc:
                skipped += 1
                log.warning(f"Skipping malformed record #{total + skipped}: {exc}")

    log.info(f"Done. {total:,} records written to {output_path}")
    if skipped:
        log.warning(f"{skipped} record(s) skipped due to errors.")


def main():
    if len(sys.argv) != 3:
        print("Usage: python json_to_csv.py <input.json> <output.csv>")
        sys.exit(1)

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])

    if not input_path.exists():
        log.error(f"Input file not found: {input_path}")
        sys.exit(1)

    if not input_path.suffix.lower() == ".json":
        log.warning(f"Input file does not have a .json extension: {input_path}")

    log.info(f"Converting {input_path} -> {output_path}")
    convert(input_path, output_path)


if __name__ == "__main__":
    main()
