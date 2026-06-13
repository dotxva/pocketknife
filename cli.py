import argparse
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
import os

console = Console()


def print_banner():
    banner = Text()

    banner.append("  ██▓███   ▒█████   ▄████▄   ██ ▄█▀▓█████▄▄▄█████▓ ██ ▄█▀ ███▄    █  ██▓  █████▒▓█████ \n", style="bold rgb(180,0,0)")
    banner.append(" ▓██░  ██▒▒██▒  ██▒▒██▀ ▀█   ██▄█▒ ▓█   ▀▓  ██▒ ▓▒ ██▄█▒  ██ ▀█   █ ▓██▒▓██   ▒ ▓█   ▀ \n", style="bold rgb(200,0,0)")
    banner.append(" ▓██░ ██▓▒▒██░  ██▒▒▓█    ▄ ▓███▄░ ▒███  ▒ ▓██░ ▒░▓███▄░ ▓██  ▀█ ██▒▒██▒▒████ ░ ▒███ \n", style="bold rgb(220,0,0)")
    banner.append(" ▒██▄█▓▒ ▒▒██   ██░▒▓▓▄ ▄██▒▓██ █▄ ▒▓█  ▄░ ▓██▓ ░ ▓██ █▄ ▓██▒  ▐▌██▒░██░░▓█▒  ░ ▒▓█  ▄ \n", style="bold rgb(200,0,0)")
    banner.append(" ▒██▒ ░  ░░ ████▓▒░▒ ▓███▀ ░▒██▒ █▄░▒████▒ ▒██▒ ░ ▒██▒ █▄▒██░   ▓██░░██░░▒█░    ░▒████▒ \n", style="bold rgb(180,0,0)")
    banner.append(" ▒▓▒░ ░  ░░ ▒░▒░▒░ ░ ░▒ ▒  ░▒ ▒▒ ▓▒░░ ░  ░ ▒ ░░   ▒ ▒▒ ▓▒░ ▒░   ▒ ▒ ░▓   ▒ ░    ░░ ░  ░ \n", style="bold rgb(160,0,0)")
    banner.append(" ░▒ ░       ░ ▒ ▒░   ░  ▒   ░ ░▒ ▒░ ░ ░  ░   ░    ░ ░▒ ▒░░ ░░   ░ ▒░ ▒ ░ ░       ░ ░  ░ \n", style="bold rgb(130,0,0)")
    banner.append(" ░░       ░ ░ ░ ▒  ░        ░ ░░ ░    ░    ░      ░ ░░ ░    ░   ░ ░  ▒ ░ ░ ░       ░ \n", style="bold rgb(100,0,0)")
    banner.append("             ░ ░  ░ ░      ░  ░      ░  ░        ░  ░            ░  ░             ░  ░ \n", style="bold rgb(70,0,0)")

    subtitle = Text("\n            [ multi-tool security toolkit ]  //  use responsibly\n", style="italic rgb(120,0,0)")

    console.print(Panel(banner + subtitle, border_style="rgb(180,0,0)", padding=(0, 2)))

def main():
    os.system("cls" if os.name == "nt" else "clear")
    print_banner()

    parser = argparse.ArgumentParser(prog="pocketknife", description="pocketknife - A multi-purpose cybersecurity CLI toolkit", formatter_class=argparse.RawTextHelpFormatter)

    subparsers = parser.add_subparsers(dest="command", help="All available modules")

    portscanner_parser = subparsers.add_parser("portscan", help="Scan ports on a target host.")
    portscanner_parser.add_argument("target", help="Target IP or hostname")
    portscanner_parser.add_argument("-p", "--ports", default="1-1024", help="Range of ports to scan (default = 1-1024)")
    portscanner_parser.add_argument("-t", "--threads", type=int, default=100, help="Number of threads (default = 100)")
    portscanner_parser.add_argument("--output", help="Save results to a file")
    portscanner_parser.add_argument("--format", choices=["json", "csv"], default="json", help="Output format (default: json)")

    fa_parser = subparsers.add_parser("fileanalyze", help="Analyze a file.")
    fa_parser.add_argument("filepath", help="Path to the file to analyze")
    fa_parser.add_argument("--vt", action="store_true",
                           help="Query VirusTotal for the file hash")
    fa_parser.add_argument("--api-key", help="Your VirusTotal API key")
    fa_parser.add_argument("--output", help="Save results to a file")
    fa_parser.add_argument("--format", choices=["json", "csv"], default="json", help="Output format (default: json)")

    pc_parser = subparsers.add_parser("pcapanalyze", help="Analyze a .pcap file for suspicious traffic")
    pc_parser.add_argument("filepath", help="Path to the .pcap file")
    pc_parser.add_argument("--output", help="Save results to a file")
    pc_parser.add_argument("--format", choices=["json", "csv"], default="json", help="Output format (default: json)")

    la_parser = subparsers.add_parser("loganalyze", help="Analyze logs for threats")
    la_parser.add_argument("filepath", help="Path to the log file")
    la_parser.add_argument("--type", choices=["auth", "web"], default="auth",
                           help="Log type: auth (default) or web")
    la_parser.add_argument("--output", help="Save results to a file")
    la_parser.add_argument("--format", choices=["json", "csv"], default="json", help="Output format (default: json)")
    
    args = parser.parse_args()

    if args.command == "portscan":
        from modules.port_scanner import run
        run(args)
    elif args.command == "fileanalyze":
        from modules.file_analyzer import run
        run(args)
    elif args.command == "pcapanalyze":
        from modules.pcap_analyzer import run
        run(args)
    elif args.command == "loganalyze":
        from modules.log_analyzer import run
        run(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()