"""Train on an observed full UTC minute. Report network evidence as it arrives."""
import json
import os
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from parser import RequestProfile, ReadBurst, extract, p99


class Monitor:
    def __init__(self, out):
        self.out = out
        self.counts = Counter()
        self.signals = defaultdict(set)
        self.pairs = defaultdict(set)
        self.train_start = None
        self.limit = {}
        self.known = defaultdict(set)
        self.current = None
        self.rate_reported = set()

    def phase(self, ts):
        minute = int(ts) // 60 * 60
        if self.train_start is None:
            self.train_start = minute + 60
        if minute <= self.train_start:
            return "benign_train"
        if not self.limit:
            for (split, target, m), count in self.counts.items():
                if split == "benign_train" and m == self.train_start:
                    self.limit[target] = p99([count]) + 10
                    self.known[target].update(self.pairs[split, target, m])
            if self.limit:
                Path("/tmp/wire-trained").touch()
                print(f"Observed baseline limits {self.limit}", flush=True)
            else:
                self.train_start = minute + 60
                return "benign_train"
        if minute != self.current:
            for data in (self.counts, self.signals, self.pairs):
                for key in list(data):
                    if key[2] < minute - 60:
                        del data[key]
            self.current = minute
            self.rate_reported.clear()
        return "live"

    def write(self, line):
        r = json.loads(line)
        if r["split"] != "live" or r["target_ip"] not in self.limit:
            return
        target = r["target_ip"]
        key = "live", target, int(r["ts"]) // 60 * 60
        reasons = list(r["evidence"])
        if r["record_kind"].endswith("_request"):
            if (r["client_ip"], r["function_code"]) not in self.known[target]:
                reasons.append("new_client_function")
            # One alert per triggering connection per target-minute, for console correlation.
            rate_key = (key, r["client_port"])
            if self.counts[key] > self.limit[target] and rate_key not in self.rate_reported:
                self.rate_reported.add(rate_key)
                reasons.append("high_request_rate")
        for reason in reasons:
            event = dict(ts=r["ts"], src=r["client_ip"], target=target, sport=r["client_port"], dport=r["target_port"],
                         note="V3R2::"+reason, msg=reason, requests=self.counts[key], limit=self.limit[target])
            self.out.write(json.dumps(event)+"\n")


if __name__ == "__main__":
    Path("/tmp/wire-trained").unlink(missing_ok=True)
    root = Path("/capture") / os.environ["STATION"]
    root.mkdir(exist_ok=True, parents=True)
    session = Path(tempfile.mkdtemp(prefix="session-v3-", dir=root))
    with (session/"detector.log").open("w", buffering=1) as stream:
        monitor = Monitor(stream)
        extract("eth0", monitor.phase, monitor, monitor.counts, monitor.pairs, monitor.signals,
                RequestProfile(), ReadBurst())
