from pathlib import Path
from rich.console import Console
from rich.table import Table
from collections import defaultdict
import re
import os
from rich.rule import Rule
console = Console()

def parse_auth_log(lines):
    failed_logins = defaultdict(int)
    successful_logins = []

    for line in lines:
        if "Failed password" in line or "Failed login" in line:
            pattern = r"Failed password for (\S+) from (\S+)"
            match = re.search(pattern, line)
            if match:
                username = match.group(1)
                ip = match.group(2)
                failed_logins[ip] += 1
        
        if "Accepted password" in line or "Accepted publickey" in line:
            pattern = r"Accepted \S+ for (\S+) from (\S+)"
            match = re.search(pattern, line)
            if match:
                username = match.group(1)
                ip = match.group(2)
                successful_logins.append((ip,username))
    return failed_logins, successful_logins

def parse_web_log(lines):
    suspicious = []

    traversal_pattern = r"\.\./|\.\.%2f"
    sqli_pattern = r"(union|select|insert|drop|--|\%27|\')"
    xss_pattern = r"(<script|%3cscript|alert\()"
    scanner_agents = ["sqlmap", "nikto", "nmap", "masscan", "zgrab"]

    for line in lines:
        try:
            pattern = r'(\S+) \S+ \S+ \[.*?\] "(.*?)" \d+ \d+ ".*?" "(.*?)"'
            match = re.search(pattern, line)
            if match:
                ip = match.group(1)
                request = match.group(2)
                agent = match.group(3)

            if re.search(traversal_pattern, request, re.IGNORECASE):
                suspicious.append((ip,request,"Directory Traversal"))
            
            if re.search(sqli_pattern, request, re.IGNORECASE):
                suspicious.append((ip,request,"SQL Injection Attempt"))

            if re.search(xss_pattern, request, re.IGNORECASE):
                suspicious.append((ip,request, "XSS Attempt"))

            if any(scanner in agent.lower() for scanner in scanner_agents):
                suspicious.append((ip, request, f"Scanner Detected: {agent}"))
        except:
            pass
    
    return suspicious


def run(args):
    if not Path(args.filepath).exists():
        console.print("[red]⚠ File not found.[/red]")

    with open(args.filepath, 'r') as file:
        lines = file.readlines()
    
    if args.type == "auth":
        failed, success = parse_auth_log(lines)

        console.print(Rule("[bold red]Authentication Log Analysis[/bold red]"))

        console.print(Rule("[bold red]Brute Force Detection[/bold red]"))
        found_bruteforce = False
        for ip, count in sorted(failed.items(), key=lambda x: x[1], reverse=True):
            if count >= 5:
                found_bruteforce = True
                console.print(f"[red]⚠ {ip} had {count} (>= 5) failed login attempts → Possible brute force[/red]")
        if not found_bruteforce:
            console.print(f"[green]No brute force attempts detected.[/green]")

        console.print(Rule("[bold red]Successful Logins[/bold red]"))
        if not success:
            console.print(f"[green]No successful logins found.[/green]")
        else:
            table = Table()
            table.add_column("IP", style="yellow")
            table.add_column("Username", style="yellow")
            for ip, username in success:
                table.add_row(ip,username)
            console.print(table)
        if args.output:
            output_data = {
            "failed_logins": [{"ip": ip, "count": count} for ip, count in failed.items()],
            "successful_logins": [{"ip": ip, "username": username} for ip, username in success]
            }
            from modules.output import save_output
            save_output(output_data, args.output, args.format)

    if args.type == "web":
        suspicious = parse_web_log(lines)

        console.print(Rule("[bold red]Web Log Analysis[/bold red]"))

        if not suspicious:
            console.print(f"[green]No suspicious requests detected.[/green]")
        else:
            web_table = Table()
            web_table.add_column("IP", style="yellow")
            web_table.add_column("Request", style="yellow")
            web_table.add_column("Reason", style="yellow")
            for ip,request,reason in suspicious:
                web_table.add_row(ip,request,reason)
            console.print(web_table)
        if args.output:
            output_data = {
            "suspicious": [{"ip": ip, "request": request, "reason": reason} for ip, request, reason in suspicious]
            }
            from modules.output import save_output
            save_output(output_data, args.output, args.format)

    


