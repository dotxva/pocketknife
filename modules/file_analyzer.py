from rich.console import Console
import hashlib
import os
import requests
from rich.table import Table
from pathlib import Path
import json
MAGIC_BYTES = {
        b"\x4d\x5a"        : "Windows Executable (EXE/DLL)",
        b"\x25\x50\x44\x46": "PDF Document",
        b"\x50\x4b\x03\x04": "ZIP Archive",
        b"\x89\x50\x4e\x47": "PNG Image",
        b"\xff\xd8\xff"    : "JPEG Image",
        b"\x7f\x45\x4c\x46": "Linux Executable (ELF)",
    }

config_path = "config.json"

console = Console()

def load_config():
    if not Path(config_path).exists():
        return dict()
    else:
        with open("config.json", "r") as f:
            return json.load(f)

def hash_file(filepath):
    md5_hasher = hashlib.md5()
    sha1_hasher   = hashlib.sha1()
    sha256_hasher = hashlib.sha256()

    with open(filepath, 'rb') as file:
        while True:
            chunk = file.read(8192)
            if not chunk:
                break
            md5_hasher.update(chunk)
            sha1_hasher.update(chunk)
            sha256_hasher.update(chunk)

    hashes = {
            "md5": md5_hasher.hexdigest(),
            "sha1": sha1_hasher.hexdigest(),
            "sha256": sha256_hasher.hexdigest()
        }
    return hashes

def detect_file_type(filepath):
    with open(filepath, 'rb') as f:
        header = f.read(8)

    for magic,label in MAGIC_BYTES.items():
        if header.startswith(magic):
            return label
    return "Unknown file type"

def query_virustotal(sha256_hash, api_key):
    url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    headers = {"x-apikey": api_key}
    response = requests.get(url, headers=headers)

    if response.status_code == 404:
        return "Hash not found in VirusTotal database."
    
    if response.status_code != 200:
        return "VirusTotal API error."
    
    data = response.json()

    stats = data["data"]["attributes"]["last_analysis_stats"]

    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    total = sum(stats.values())

    result = {
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total
        }
    
    return result


def run(args):
    if not Path(args.filepath).exists():
        console.print("[red]⚠ File not found.[/red]")
        return
    
    console.print(f"[yellow]Analyzing {args.filepath}...[/yellow]")
    file_size = os.path.getsize(args.filepath)
    file_type = detect_file_type(args.filepath)
    hashes = hash_file(args.filepath)

    table = Table(title="File information")
    table.add_column("Property", style="red")
    table.add_column("Value", style="red")
    table.add_row("File", args.filepath)
    table.add_row("Size", f"{file_size} bytes")
    table.add_row("Type", file_type)
    table.add_row("MD5 hash", hashes["md5"])
    table.add_row("SHA1 hash", hashes["sha1"])
    table.add_row("SHA256 hash", hashes["sha256"])
    console.print(table)

    config = load_config()
    api_key = args.api_key or config.get("vt_api_key")

    if args.vt:
        if api_key == None:
            console.print("[red]⚠ Please provide a VirusTotal API key with --api-key[/red]")
            return
        console.print(f"[yellow]Querying VirusTotal...[/yellow]"),
        result = query_virustotal(hashes["sha256"], api_key)

        if type(result) == str:
            console.print(f"[red]⚠ {result}[/red]")
            return

        if result["malicious"] > 0:
            console.print(f"[red]⚠ {result['malicious']}/{result['total']} engines flagged this file as malicious.[/red]")
        else:
            console.print(f"[green]0/{result['total']} engines flagged this file as malicious.[/green]")

    if args.output:
        output_data = {
            "file": args.filepath,
            "size": file_size,
            "type": file_type,
            "md5": hashes["md5"],
            "sha1": hashes["sha1"],
            "sha256": hashes["sha256"]
        }
        from modules.output import save_output
        save_output(output_data, args.output, args.format)

