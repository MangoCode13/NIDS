"""Two simulated substations plus fixed-role supervisory clients (PyModbus 3.6.9)."""
import json
import struct
import socket
import sys
import subprocess
import time
from pymodbus.client import ModbusTcpClient
from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
from pymodbus.server import StartTcpServer

PORT = 502
STATIONS = ("station-a", "station-b")


def server_context(temperature):
    values = [temperature, 37] + [0] * 30
    device = ModbusSlaveContext(hr=ModbusSequentialDataBlock(0, values), zero_mode=True)
    return ModbusServerContext(slaves={1: device}, single=False)


def checked(result):
    if result.isError():
        raise RuntimeError(str(result))
    return result


def poll(role):
    targets = STATIONS if role == "hmi" else STATIONS[1:]
    while True:
        for station in targets:
            client = ModbusTcpClient(station, port=PORT, timeout=2, retries=0)
            try:
                if client.connect():
                    result = checked(client.read_holding_registers(0, count=2, slave=1))
                    print(role, station, result.registers, flush=True)
            except Exception as exc:
                print(f"{role} polling {station}: {exc}", file=sys.stderr, flush=True)
            finally:
                client.close()
        time.sleep(3 if role == "hmi" else 5)


def read_group(role):
    # Fixed FC03 transactions against the two telemetry registers of our own station.
    # Preserve the original request bodies across replay. No writes or target arguments.
    with socket.create_connection(("station-a", PORT), timeout=3) as sock:
        receipt = dict(port=sock.getsockname()[1], started=time.time(), src="172.30.75.20")
        reads = [struct.pack(">BBHH", 1, 3, addr, qty) for addr, qty in ((0,1),(1,1),(0,2))]
        def frame(tid, body):
            return struct.pack(">HHH", tid, 0, len(body)) + body
        def receive(n):
            data = bytearray()
            while len(data) < n:
                part = sock.recv(n-len(data))
                if not part:
                    raise ConnectionError("Incomplete FC03 response")
                data.extend(part)
            return data
        def exchange(group):
            sock.sendall(b"".join(frame(tid, body) for tid, body in group))
            for tid, body in group:
                got, proto, size = struct.unpack(">HHH", receive(6))
                if (got, proto) != (tid, 0) or size != 3 + 2*int.from_bytes(body[-2:], "big"):
                    raise ValueError("Unexpected response header")
                reply = receive(size)
                if reply[:3] != bytes([1,3,size-3]):
                    raise ValueError("Unexpected response body")
        if role == "replay":
            for tid, body in enumerate(reads, 1):
                exchange([(tid, body)])
            exchange([(4, body) for body in reads])
            receipt["note"] = "V3R2::rapid_same_client_read_replay"
        else:
            exchange([(1, reads[0])] * 3)
            receipt["note"] = "V3R2::rapid_identical_request_stack"
        return receipt


def exercise(role):
    if role in {"payload", "length"}:
        from validation import probe
        return probe(role)
    if role in {"replay", "stack"}:
        return read_group(role)
    if role == "arp":
        started = time.time()
        for suffix in ("11", "12"):
            subprocess.run(["arping", "-I", "eth0", "-c", "1", "-w", "3", "172.30.75."+suffix],
                           check=True, stdout=sys.stderr)
        return {"started": started, "note": "ARPSpoofDetect::Duplicate_MAC_Across_IPs", "src": "172.30.75.12"}
    if role == "rate" and time.time() % 60 > 45:
        print("Waiting for a full rate-test window", file=sys.stderr, flush=True)
        time.sleep(60-time.time()%60+0.2)
    with ModbusTcpClient("station-a", port=PORT, timeout=3, retries=0) as client:
        receipt = dict(port=client.socket.getsockname()[1], started=time.time(),
                       src="172.30.75.20")
        if role == "marker":
            before = checked(client.read_holding_registers(30, count=1, slave=1)).registers[0]
            after = int(before == 0)
            checked(client.write_register(30, after, slave=1))
            actual = checked(client.read_holding_registers(30, count=1, slave=1)).registers[0]
            if actual != after:
                raise RuntimeError("Display marker read-back disagrees with requested value")
            receipt.update(before=before, after=actual, note="Heating::Marker_Write")
        elif role == "range":
            receipt["registers"] = checked(client.read_holding_registers(8, count=2, slave=1)).registers
            receipt["note"] = "V3R2::unfamiliar_client_read_range"
        elif role == "rate":
            for _ in range(40):
                checked(client.read_holding_registers(0, count=2, slave=1))
                time.sleep(0.22)
            receipt.update(note="V3R2::high_request_rate", reads=40)
        elif role == "coil":
            checked(client.write_coil(0, True, slave=1))
            receipt.update(note="V3R2::new_client_function",
                           scratch_coil=bool(checked(client.read_coils(0, count=1, slave=1)).bits[0]))
        else:
            raise ValueError(role)
        return receipt


if __name__ == "__main__":
    role = sys.argv[1]
    if role in STATIONS:
        if role == "station-b":
            subprocess.run(["ip", "address", "replace", "172.30.75.12/32", "dev", "eth0"], check=True)
        StartTcpServer(context=server_context(64 if role == "station-a" else 61), address=("0.0.0.0", PORT))
    elif role in {"hmi", "historian"}:
        poll(role)
    else:
        print(json.dumps(exercise(role)))
