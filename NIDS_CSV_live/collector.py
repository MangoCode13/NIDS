"""Ship only sensor-emitted rows. Checkpoint after Elasticsearch acknowledges each batch."""
import hashlib
import json
import sys
import time
from pathlib import Path

from ingest import publish
READY = Path("/tmp/nids-ready")
from ingest import ES, INDEX, ensure_index, http, import_dashboard, timestamp

CAPTURE = Path("/capture")
STATE = Path("/logs/csv-offsets.json")
ROLES = {"172.30.75.20": "HMI", "172.30.75.21": "Historian",
         "172.30.75.10": "Station A", "172.30.75.11": "Station B"}
PATHS = {(s, t) for s, t in [("HMI", "Station A"), ("HMI", "Station B"), ("Historian", "Station B")]}


def document(name, row, sensor):
    if name == "detector.log":
        return {"@timestamp": timestamp(row["ts"]), "kind": "notice", "origin":"live-wire",
                "sensor":sensor, "note":row["note"], "reason":row["msg"], "scenario":row["msg"],
                "client_ip":row["src"], "target_ip":row["target"], "client_port":row["sport"],
                "target_port":row.get("dport",502), "requests":row["requests"], "baseline_p99":row["limit"]}
    notice = name == "notice.log"
    client = row.get("id.orig_h", row.get("src")) if notice else row["client"]
    target = row.get("id.resp_h", row.get("src")) if notice else row["target"]
    doc = {"@timestamp": timestamp(row["ts"]), "sensor": sensor, "origin": "live-wire",
           "kind": "notice" if notice else "request", "client_ip": client, "target_ip": target,
           "client_role": ROLES.get(client,"Other"), "target_role": ROLES.get(target,"Other"),
           "scenario": "ARP observation" if notice else "Modbus request",
           "uid": row.get("uid"), "client_port": row.get("id.orig_p") if notice else row["sport"]}
    if notice:
        if row["note"] == "Heating::Marker_Write":
            doc["register_value"] = int(row["sub"])
        doc.update(note=row["note"], reason=row["msg"], scenario=row["note"].split("::")[-1])
    else:
        doc.update(function_code=str(row["fc"]), register=row["reg"])
        if "value" in row:
            doc["register_value"] = row["value"]
    return doc


def collect(path, offsets, started, active):
    key = str(path)
    batch = []
    with path.open("rb") as stream:
        stream.seek(offsets.get(key, 0))
        end = stream.tell()
        for _ in range(400):
            offset = stream.tell()
            line = stream.readline()
            if not line.endswith(b"\n"):
                break
            row = json.loads(line)
            end = stream.tell()
            if path.name == "detector.log" and row.get("src") == "172.30.75.21" and row.get("target") == "172.30.75.10":
                continue
            if path.name == "notice.log" and row.get("note") not in {
                "ARPSpoofDetect::Duplicate_MAC_Across_IPs", "ARPSpoofDetect::IP_MAC_Binding_Changed", "Heating::Marker_Write"
            }:
                continue
            doc = document(path.name, row, path.parent.parent.name)
            id_ = hashlib.sha256(f"{key}:{offset}".encode()).hexdigest()
            batch.append((id_, doc))
            end = stream.tell()
    if batch:
        publish(batch)
        for _, doc in batch:
            if doc["kind"] == "request" and doc["function_code"] == "3" and doc["@timestamp"] >= started:
                active.add((doc["client_role"], doc["target_role"]))
    if end != offsets.get(key, 0):
        offsets[key] = end
        tmp = STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps(offsets))
        tmp.replace(STATE)


def serve():
    READY.unlink(missing_ok=True)
    started = timestamp(time.time())
    offsets = json.loads(STATE.read_text()) if STATE.exists() else {}
    active = set()
    ensure_index()
    import_dashboard()
    while True:
        try:
            for path in sorted(CAPTURE.glob("*/session-*/*.log")):
                if path.name in {"heating.log", "notice.log", "detector.log"}:
                    collect(path, offsets, started, active)
            if PATHS <= active and not READY.exists():
                READY.touch()
                print("READY: Indexed live FC03 requests on all three expected paths.", flush=True)
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Collector retry: {exc}", file=sys.stderr, flush=True)
        time.sleep(1)


def confirm(receipt):
    filters = [{"term":{"origin":"live-wire"}}, {"term":{"sensor":"a"}},
               {"term":{"client_ip":receipt["src"]}},
               {"range":{"@timestamp":{"gte":timestamp(receipt["started"] - 0.05)}}}]
    if receipt["note"]:
        filters.append({"term":{"note":receipt["note"]}})
    else:
        filters.extend([{"term":{"kind":"request"}},{"term":{"function_code":"3"}}])
    if "port" in receipt:
        filters.extend([{"term":{"client_port":receipt["port"]}},{"term":{"target_ip":"172.30.75.10"}}])
    if "target_port" in receipt:
        filters.append({"term":{"target_port":receipt["target_port"]}})
    if "after" in receipt:
        filters.append({"term":{"register_value":receipt["after"]}})
    query = {"size":1, "query":{"bool":{"filter":filters}}}
    for _ in range(30):
        hits = http(f"{ES}/{INDEX}/_search", "POST", json.dumps(query).encode())["hits"]["hits"]
        if hits:
            print("Matched sensor record:",json.dumps(hits[0]["_source"]))
            return
        time.sleep(1)
    raise SystemExit("Traffic command completed. No matching sensor record was indexed within 30 seconds.")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        confirm(json.loads(sys.argv[1]))
    else:
        serve()
