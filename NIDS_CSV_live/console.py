"""Start the lab and confirm every exercise using independently captured traffic."""
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
CHOICES = [
    ("Recon. Range: 2", "hmi", "range"),
    ("Query Flooding", "hmi", "rate"),
    ("Brute force or specific coil. Address: 0", "hmi", "coil"),
    ("Replay", "hmi", "replay"),
    ("Stacked Modbus Frames", "hmi", "stack"),
    ("Payload injection", "hmi", "payload"),
    ("Length manipulation", "hmi", "length"),
    ("Man in the middle (ARP rule)", "station-a", "arp"),
    ("Write to the heating lab display marker", "hmi", "marker"),
]


def compose(*args, capture=False):
    return subprocess.run(["docker","compose",*args], cwd=ROOT, check=True,
                          text=True, stdout=subprocess.PIPE if capture else None)


def main():
    print("Starting wire capture. Training needs one complete UTC minute after the first poll.", flush=True)
    compose("up","-d","--build","--wait")
    while True:
        for i,(label,service,_) in enumerate(CHOICES,1):
            print(f"{i}. {label} [live]")
        try:
            answer=input("Select an exercise or q to quit > ").strip().lower()
            if answer=="q":
                break
            if answer not in {str(i) for i in range(1,len(CHOICES)+1)}:
                continue
            label,service,action=CHOICES[int(answer)-1]
            result=compose("exec","-T",service,"python","/app/device.py",action,capture=True)
            receipt=json.loads(result.stdout)
            print("Endpoint result:",receipt,flush=True)
            compose("exec","-T","lab","python3","collector.py",json.dumps(receipt))
        except (EOFError,KeyboardInterrupt):
            break
        except (ValueError,subprocess.CalledProcessError) as exc:
            print(f"Exercise failed: {exc}")


if __name__ == "__main__":
    main()
