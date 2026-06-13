from pathlib import Path
from rich.console import Console
from scapy.all import rdpcap, IP, TCP, UDP, DNS, Raw
from rich.table import Table
from collections import defaultdict
from rich.rule import Rule

console = Console()

def analyze_packets(packets):
    dns_queries = []
    http_requests = []
    credentials = []
    port_scan_data = defaultdict(set)

    for packet in packets:
        if packet.haslayer(IP) and packet.haslayer(DNS):
            if packet[DNS].qd != None:
                domain = packet[DNS].qd.qname.decode("utf-8")
                src = packet[IP].src
                dns_queries.append((src,domain))

        if packet.haslayer(IP) and packet.haslayer(TCP):
            src = packet[IP].src
            port = packet[TCP].dport
            port_scan_data[src].add(port)

        if packet.haslayer(TCP) and packet.haslayer(Raw):
            payload = packet[Raw].load
            if b"HTTP" in payload or b"GET" in payload or b"POST" in payload:
                try:
                    payload_str = payload.decode("utf-8")
                    http_requests.append(payload_str[:200])
                except:
                    pass
            
            payload_lower = payload.lower()
            keywords = [b"username=", b"password=", b"user=", b"pass=", b"pwd=", b"login=", b"username:", b"password:", b"user:"]
            if any(k in payload_lower for k in keywords):
                credentials.append((packet[IP].src, payload[:300].decode("utf-8", errors="ignore")))
    
    return dns_queries, http_requests, credentials,port_scan_data

def run(args):
    if not Path(args.filepath).exists():
        console.print("[red]⚠ File not found.[/red]")
        return
    console.print(f"[yellow]Loading {args.filepath}...[/yellow]")
    try:
        packets = rdpcap(args.filepath)
    except Exception as e:
        console.print(f"[red]⚠ Failed to load PCAP: {e}[/red]")
        return
    
    console.print(f"[green]Loaded {len(packets)} packets. Analyzing...[/green]")

    dns_queries, http_requests, credentials, port_scan_data = analyze_packets(packets)

    console.print(Rule("[bold red]Port Scan Detection[/bold red]"))

    for src_ip, ports in port_scan_data.items():
        if len(ports) > 10:
            console.print(f"{src_ip} scanned {len(ports)} (>10) ports → SUSPICIOUS")
    
    if dns_queries:
        dns_table = Table(title="DNS Queries")
        dns_table.add_column("Source IP", style="yellow")
        dns_table.add_column("Domain", style="yellow")
        for src,domain in dns_queries:
            dns_table.add_row(src,domain)
        console.print(dns_table)

    if http_requests:
        http_table = Table(title="HTTP Traffic")
        http_table.add_column("Payload Preview", style="yellow")
        for payload in http_requests:
            http_table.add_row(payload)
        console.print(http_table)

    if credentials:
        console.print("[red]⚠ Possible credentials found in cleartext![/red]")
        credential_table = Table(title="Possible Credential Leaks")
        credential_table.add_column("Source IP", style="yellow")
        credential_table.add_column("Payload Preview", style="yellow")
        for src,payload in credentials:
            credential_table.add_row(src, payload)
        console.print(credential_table)
    else:
        console.print("[green]No cleartext credentials detected.[/green]")

    if args.output:
        output_data = {
        "dns_queries": [{"src": src, "domain": domain} for src, domain in dns_queries],
        "http_requests": http_requests,
        "credentials": [{"src": src, "payload": payload} for src, payload in credentials]
        }
        from modules.output import save_output
        save_output(output_data, args.output, args.format)