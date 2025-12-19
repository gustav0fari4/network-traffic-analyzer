# Network Traffic Analyzer (Python)

Mini project to capture network traffic (PCAPNG), extract packet fields using **tshark**, and generate a structured report (**JSON/CSV**) with key traffic metrics.

## Features
- Reads packet fields exported by tshark (time, src/dst IP, protocol, ports, frame length)
- Computes:
  - Total packets/bytes
  - Protocol breakdown (TCP/UDP/ICMP/Other)
  - Top talkers (src/dst by bytes and packets)
  - Top destination ports
  - Throughput per second + average throughput
- Exports:
  - `output/report.json`
  - `output/report.csv`

## Requirements
- Wireshark / tshark (Windows)
- Python 3.x
- pandas

## Workflow

### 1) Capture (PCAPNG)
Use Wireshark GUI or tshark. Example:
```powershell
& "C:\Program Files\Wireshark\tshark.exe" -D
& "C:\Program Files\Wireshark\tshark.exe" -i <INTERFACE_NUMBER> -a duration:30 -w data\capture.pcapng
