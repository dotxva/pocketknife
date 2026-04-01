# 🔪 pocketknife

A modular, multi-purpose CLI security toolkit built in Python. pocketknife bundles four essential security analysis tools into one clean interface: port scanning, file analysis, PCAP forensics, and log analysis.
---

## Features

| Module | Description |
|---|---|
| `portscan` | Multi-threaded TCP port scanner with banner grabbing |
| `fileanalyze` | File hashing, magic byte detection, and VirusTotal integration |
| `pcapanalyze` | PCAP forensics (detects port scans, DNS queries, HTTP traffic, and cleartext credentials) |
| `loganalyze` | Log analysis for brute force attempts, SQLi, XSS, directory traversal, and scanner detection. Has two options: auth and web access logs. |

---

## Installation

```bash
git clone https://github.com/dotxva/pocketknife.git
cd pocketknife
pip install -r requirements.txt
```

> **Windows users:** Install [Npcap](https://npcap.com/#download) for full PCAP support.

---

## Configuration

pocketknife optionally integrates with the [VirusTotal API](https://www.virustotal.com) for malware hash lookups.

1. Copy the example config:
```bash
cp config.example.json config.json
```

2. Edit `config.json` and add your VirusTotal API key:
```json
{
    "vt_api_key": "YOUR_VIRUSTOTAL_API_KEY_HERE"
}
```


---

## Usage

### Port Scanner
```bash
python main.py portscan <target> [-p PORTS] [-t THREADS]

# Examples:
python main.py portscan scanme.nmap.org
python main.py portscan 192.168.1.1 -p 1-65535 -t 200
python main.py portscan 10.0.0.1 -p 80
```

### File Analyzer
```bash
python main.py fileanalyze <filepath> [--vt] [--api-key KEY]

# Examples:
python main.py fileanalyze suspicious.exe
python main.py fileanalyze malware.pdf --vt
python main.py fileanalyze document.docx --vt --api-key YOUR_KEY
```

### PCAP Analyzer
```bash
python main.py pcapanalyze <filepath>

# Examples:
python main.py pcapanalyze capture.pcap
python main.py pcapanalyze network_traffic.pcap
```

### Log Analyzer
```bash
python main.py loganalyze <filepath> [--type auth|web]

# Examples:
python main.py loganalyze /var/log/auth.log --type auth
python main.py loganalyze access.log --type web
```


## Disclaimer

pocketknife is intended for **educational purposes and authorized security testing only**. Only use this tool against systems you own or have explicit permission to test. I am not responsible for any misuse.

---
