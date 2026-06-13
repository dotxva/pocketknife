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
pip install -e .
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
pocketknife portscan <target> [-p PORTS] [-t THREADS]

# Examples:
pocketknife portscan scanme.nmap.org
pocketknife portscan 192.168.1.1 -p 1-65535 -t 200
pocketknife portscan 10.0.0.1 -p 80
pocketknife portscan scanme.nmap.org --output results.csv --format csv
pocketknife portscan scanme.nmap.org --output results.json
```

### File Analyzer
```bash
pocketknife fileanalyze <filepath> [--vt] [--api-key KEY]

# Examples:
pocketknife fileanalyze suspicious.exe
pocketknife fileanalyze malware.pdf --vt
pocketknife fileanalyze document.docx --vt --api-key YOUR_KEY
pocketknife fileanalyze suspicious.exe --output results.json
```

### PCAP Analyzer
```bash
pocketknife pcapanalyze <filepath>

# Examples:
pocketknife pcapanalyze capture.pcap
pocketknife pcapanalyze network_traffic.pcap
```

### Log Analyzer
```bash
pocketknife loganalyze <filepath> [--type auth|web]

# Examples:
pocketknife loganalyze /var/log/auth.log --type auth
pocketknife loganalyze access.log --type web
```


## Disclaimer

pocketknife is intended for **educational purposes and authorized security testing only**. Only use this tool against systems you own or have explicit permission to test. I am not responsible for any misuse.

---
