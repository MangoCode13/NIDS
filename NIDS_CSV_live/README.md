# Live CSV-class Modbus NIDS lab

Extract the complete ZIP to a new directory. From that directory run the following in PowerShell with Docker Desktop running:

```powershell
$env:KIBANA_PORT = "15605"
py -3 console.py
```

This updates the previous nids-wire Compose project in place. Use [the dashboard](http://localhost:15605/app/dashboards#/view/nids-v3r2-dashboard). Its data view now targets nids-csv-events. Earlier indexes are preserved. The collector admits Heating::Marker_Write and filters out the retired heating notices. Clear any pinned filters from your previous session. The dashboard opens with origin: "live-wire". It includes v3r2 evidence, the original ARP notices and the restored display-marker notice.

The HMI polls both stations, and the historian polls Station B. The live detector excludes the historian-to-A path from detection and rate counts. Zeek can still record an ordinary request for that path. Sensors at each station observe traffic separately from the clients. Allow one to two minutes for fresh baseline training after startup.

| Key | Console entry | Evidence and scope |
|---|---|---|
| 1 | Recon. Range: 2 | Live read outside the HMI's learned range, quantity two. |
| 2 | Query Flooding | Bounded live polling increase, checked against the observed per-target minute limit. |
| 3 | Brute force or specific coil. Address: 0 | Live valid write to a scratch coil. The baseline reason is new_client_function. This demonstrates specific-coil access. |
| 4 | Replay | Three fixed read-only request bodies are sent and acknowledged, then those same bodies are sent again as a group with a new transaction ID. The original ReadBurst rule must observe rapid_same_client_read_replay. |
| 5 | Stacked Modbus Frames | Three byte-identical read-only requests are sent consecutively in one TCP write. The original parser must observe rapid_identical_request_stack. |
| 6 | Payload injection | HMI transmits a fixed diagnostic sample to Station A on TCP 15020. The live stream parser must find unexpected_bytes_after_request. |
| 7 | Length manipulation | HMI transmits a fixed length-mismatch sample to Station A on TCP 15020. The live stream parser must find invalid_fixed_request_length. |
| 8 | Man in the middle (ARP rule) | Live ARP queries for Station B's two assigned addresses trigger the original Duplicate_MAC_Across_IPs rule. This demonstrates the indicator through legitimate aliasing. |
| 9 | Write to the heating lab display marker | HMI writes register 30 on Station A's PyModbus port 502, verifies the new value by reading it, and waits for the corresponding Heating::Marker_Write notice. |

Station A has a dedicated validation listener in the same network namespace as the PLC and passive sensors. For options 6 and 7 it identifies itself, counts received bytes, and acknowledges the count. The HMI can send only the two built-in samples to this fixed listener. TShark captures actual TCP segments and the original stream parser inspects them. The console matches the sensor's notice type, source port, destination address and validation port. No PCAP is loaded. These scenarios demonstrate live wire detection; they do not exercise the PLC server's handling of malformed messages.

For every option the console waits for an independently indexed sensor event. Multiple original reasons can legitimately fire on one connection. There are no menu-generated live notices. Replay preserves the Modbus request bodies, with a new transaction ID for the replay group as required by the original detector. Stacked requests preserve the full Modbus frame, including the transaction ID. Compare these distinct reasons in Discover.

Use `docker compose ps -a` and `docker compose logs --tail 50 lab analyzer-a sensor-a` to diagnose startup. Press q to close the console or use `docker compose down` to stop this lab.
