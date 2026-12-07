"""Publish sensor observations and import the live dashboard."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen



INDEX = "nids-csv-events"
ES = os.getenv("ES_URL", "http://elasticsearch:9200").rstrip("/")
KB = os.getenv("KIBANA_URL", "http://kibana:5601").rstrip("/")
FIELDS = {
    "@timestamp": "date", "kind": "keyword", "target_ip": "ip", "client_ip": "ip",
    "run_id": "keyword", "scenario": "keyword", "split": "keyword", "function_code": "keyword",
    "reason_codes": "keyword", "observed_mac": "keyword", "baseline_macs": "keyword",
    "capture_time": "date", "client_role": "keyword", "target_role": "keyword",
    "origin": "keyword", "uid": "keyword", "target_port": "integer", "client_port": "integer",
    "register": "integer", "register_value": "integer",
    "sensor": "keyword", "vlan": "keyword",
    "reason": "keyword", "flagged": "boolean", "scored": "boolean", "requests": "long",
    "baseline_p99": "long", "evidence": "keyword", "note": "keyword",
}


def http(url, method="GET", body=None, mime="application/json"):
    request = Request(url, data=body, method=method,
                      headers={"Content-Type": mime, "kbn-xsrf": "nids-import"})
    try:
        with urlopen(request, timeout=120) as response:
            return json.load(response)
    except HTTPError as exc:
        raise RuntimeError(f"{method} {url}: {exc.code} {exc.read().decode()[:1500]}") from exc


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def ensure_index():
    mapping = {"dynamic": False, "properties": {f: {"type": t} for f, t in FIELDS.items()}}
    try:
        http(f"{ES}/{INDEX}", "PUT", json.dumps({"mappings": mapping}).encode())
    except RuntimeError as exc:
        if "resource_already_exists_exception" not in str(exc):
            raise
        http(f"{ES}/{INDEX}/_mapping", "PUT", json.dumps(mapping).encode())
    current = http(f"{ES}/{INDEX}/_mapping")[INDEX]["mappings"]["properties"]
    for field, typ in FIELDS.items():
        if current.get(field, {}).get("type") != typ:
            raise RuntimeError(f"Unexpected index mapping for {field}")


def bulk(lines):
    result = http(f"{ES}/{INDEX}/_bulk", "POST", ("\n".join(lines)+"\n").encode(),
                  "application/x-ndjson")
    if result["errors"]:
        raise RuntimeError(next(str(item) for item in result["items"] if "error" in item["index"]))


def import_dashboard():
    boundary = "nids_dashboard_3r2"
    data = Path(__file__).with_name("NIDS_dash.ndjson").read_bytes()
    part = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
            'filename="NIDS_dash.ndjson"\r\nContent-Type: application/ndjson\r\n\r\n').encode()
    result = http(f"{KB}/api/saved_objects/_import?overwrite=true", "POST",
                  part + data + f"\r\n--{boundary}--\r\n".encode(),
                  f"multipart/form-data; boundary={boundary}")
    if not result.get("success") or result.get("successCount") != 2:
        raise RuntimeError(f"Kibana import failed: {result}")


def publish(records):
    lines = []
    for key, doc in records:
        lines.extend([json.dumps({"index": {"_id": key}}), json.dumps(doc)])
    bulk(lines)
    http(f"{ES}/{INDEX}/_refresh", "POST")
