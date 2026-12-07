"""Modbus/TCP parser adapted from network_baseline_v3r2.py for live TShark capture."""
import json
import math
import subprocess


def emit(stream, **fields):
	stream.write(json.dumps(fields, separators=(",", ":")) + "\n")


def p99(values):
	ordered = sorted(values)
	return ordered[math.ceil(0.99 * len(ordered)) - 1]


class RequestProfile:
	"""Learn client/read ranges on benign_train only. Track recent reads per split."""
	def __init__(self):
		self.normal = set()
		self.last_readers = {}
		self.split = None

	def inspect(self, split, ts, target, client, frame):
		if self.split != split:
			self.last_readers.clear()
			self.split = split
		code = frame[7]
		if code not in (1, 2, 3, 4) or len(frame) != 12:
			return [], {}
		address = int.from_bytes(frame[8:10], "big")
		quantity = int.from_bytes(frame[10:12], "big")
		key = target, frame[6], code, address, quantity
		readers = self.last_readers.setdefault(key, {})
		reasons = []
		if split == "benign_train":
			self.normal.add((client, key))
		elif (client, key) not in self.normal:
			reasons.append("unfamiliar_client_read_range")
			if any(peer != client and 0 <= ts - when <= 120
				   for peer, when in readers.items()):
				reasons.append("recent_matching_read_other_client")
		readers[client] = ts
		return reasons, dict(start_address=address, quantity=quantity)


class ReadBurst:
	"""Detect rapid groups of previously seen reads by the same client."""
	def __init__(self):
		self.history = {}
		self.bursts = {}

	def check(self, ts, client, server, adu):
		if len(adu) != 12 or adu[7] not in (1, 2, 3, 4):
			return False
		peer = client, server
		signature = adu[6:]
		tid = adu[:2]
		key = peer, signature
		previous = self.history.get(key)
		self.history[key] = ts, tid
		start, group_id, seen = self.bursts.get(peer, (ts, tid, set()))
		if group_id != tid or not 0 <= ts - start <= 0.100:
			start, group_id, seen = ts, tid, set()
		if previous and previous[1] != tid and 0 <= ts - previous[0] <= 2:
			seen.add(signature)
		self.bursts[peer] = start, group_id, seen
		return len(seen) >= 3


class Stream:
	"""Contiguous client bytes, with TCP overlap removal and bounded gap buffering."""
	def __init__(self, seq):
		self.next = seq
		self.gaps = {}
		self.buf = bytearray()
		self.last_request = None
		self.disabled = False
		self.last_wire = None
		self.last_time = 0
		self.repeat = 0

	def accept(self, seq, data):
		if self.disabled:
			return
		# Relative sequence difference, including the TCP 32-bit wrap.
		delta = ((seq - self.next + 2**31) % 2**32) - 2**31
		seq = self.next + delta
		if seq > self.next:
			if len(self.gaps) >= 128 or delta > 2**20:
				self.disabled = True
				self.gaps.clear()
			elif len(data) > len(self.gaps.get(seq, b"")):
				self.gaps[seq] = data
			return
		while True:
			fresh = data[self.next - seq:]
			self.buf.extend(fresh)
			self.next += len(fresh)
			if not self.gaps or min(self.gaps) > self.next:
				break
			seq = min(self.gaps)
			data = self.gaps.pop(seq)


def extract(interface, phase, output, counts, pairs, signals, profile, burst, capture=None):
	fields = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
			  "tcp.stream", "tcp.seq_raw", "tcp.flags.syn", "tcp.flags.fin",
			  "tcp.flags.reset", "tcp.payload", "mbtcp.trans_id"]
	source = ["-r", str(capture)] if capture else ["-l", "-p", "-i", interface, "-f", "tcp port 502 or tcp port 15020"]
	cmd = ["tshark", "-n", *source, "-Y",
		   "ip && (tcp.port == 502 || tcp.port == 15020) && (tcp.len > 0 || tcp.flags.syn == 1 || tcp.flags.fin == 1 || tcp.flags.reset == 1)",
		   "-T", "fields", "-E", "occurrence=f"]
	for field in fields:
		cmd.extend(["-e", field])
	streams = {}
	with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
		for line in proc.stdout:
			stamp, client, target, sport, dport, sid, seq, syn, fin, rst, payload, decoded_tid = line.rstrip("\r\n").split("\t")
			if not capture and client == "172.30.75.21" and target == "172.30.75.10":
				continue
			syn, fin, rst = (value.strip().lower() in {"1", "true"} for value in (syn, fin, rst))
			if dport not in {"502", "15020"}:
				# A server FIN only closes its sending direction.
				if rst:
					streams.pop(sid, None)
				continue
			ts = float(stamp)
			split = phase(ts)
			seq = int(seq)
			raw = bytes.fromhex(payload.replace(":", ""))
			if syn:
				seq = (seq + 1) % 2**32
				streams.setdefault(sid, Stream(seq))
			if sid not in streams and len(raw) >= 8 and decoded_tid:
				# Capture beginning mid-connection: require a dissected header at offset zero.
				if raw[2:4] == bytes(2) and int.from_bytes(raw[:2], "big") == int(decoded_tid):
					streams[sid] = Stream(seq)
			stream = streams.get(sid)
			if stream is None:
				continue
			stream.accept(seq, raw)
			records = []
			buf = stream.buf
			while not stream.disabled and len(buf) >= 4:
				if buf[2:4] != bytes(2):
					# Already enough bytes to exclude a valid next Modbus/TCP header.
					if stream.last_request:
						last_ts, last_key = stream.last_request
						reason = "unexpected_bytes_after_request"
						signals[last_key].add(reason)
						if records:
							records[-1]["evidence"].append(reason)
						else:
							emit(output, ts=last_ts, record_kind="network_v3r2_evidence",
								 split=split, target_ip=target, client_ip=client, client_port=int(sport), target_port=int(dport), evidence=[reason])
					stream.disabled = True
					buf.clear()
					break
				if len(buf) < 8:
					break
				length = int.from_bytes(buf[4:6], "big")
				code = buf[7]
				fixed_error = 1 <= code <= 6 and length != 6
				if not fixed_error and not 2 <= length <= 254:
					stream.disabled = True
					break
				if not fixed_error and len(buf) < 6 + length:
					break
				# A corrupt fixed-length header is evidence by itself. Stop parsing
				# this flow because the next application boundary is ambiguous.
				size = 8 if fixed_error else 6 + length
				adu = bytes(buf[:size])
				del buf[:size]
				reasons, details = profile.inspect(split, ts, target, client, adu)
				if fixed_error:
					reasons.append("invalid_fixed_request_length")
					details["declared_length"] = length
					stream.disabled = True
				if code == 5 and len(adu) == 12:
					value = int.from_bytes(adu[10:12], "big")
					details.update(coil_address=int.from_bytes(adu[8:10], "big"), coil_value=value)
					if value not in (0, 65280):
						reasons.append("invalid_coil_write_value")
				if adu == stream.last_wire and 0 <= ts - stream.last_time <= 0.100:
					stream.repeat += 1
				else:
					stream.repeat = 1
				stream.last_wire, stream.last_time = adu, ts
				if stream.repeat >= 3:
					reasons.append("rapid_identical_request_stack")
				if burst.check(ts, client, target, adu):
					reasons.append("rapid_same_client_read_replay")
				key = split, target, int(ts) // 60 * 60
				stream.last_request = ts, key
				counts[key] += 1
				pairs[key].add((client, str(code)))
				signals[key].update(reasons)
				records.append(dict(ts=ts, record_kind="network_v3r2_request", split=split,
									capture=interface, client_port=int(sport), target_port=int(dport), target_ip=target, client_ip=client,
									function_code=str(code), transaction_id=str(int.from_bytes(adu[:2], "big")),
									evidence=reasons, **details))
			for record in records:
				emit(output, **record)
			if fin or rst:
				streams.pop(sid, None)
		status = proc.wait()
		if status or not capture:
			raise RuntimeError(f"TShark capture ended (exit {status})")
