from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TaskProgressColumn, TimeElapsedColumn
from concurrent.futures import ThreadPoolExecutor
import threading
from socket import socket, AF_INET, SOCK_STREAM

console = Console()

def parse_ports(port_string):
    if "-" in port_string:
        portlist = port_string.split("-")
        portstart = int(portlist[0])
        portend = int(portlist[1])
        return list(range(portstart, portend+1))
    else:
        return [int(port_string)]
    
def grab_banner(sock):
    try:
        sock.settimeout(2)
        data = sock.recv(1024)
        data_string = data.decode("utf-8").strip()
        return data_string
    except:
        return "N/A"
    

def scan_port(host,port,results,lock, progressbar, task_id):
    sock = socket(AF_INET, SOCK_STREAM)
    sock.settimeout(0.5)
    result = sock.connect_ex((host, port))
    if result == 0:
        banner = grab_banner(sock)
        with lock:
            results.append((port, "OPEN", banner))
    sock.close()
    progressbar.advance(task_id)


def run(args):
    console.print(f"[yellow]Starting scan on {args.target}[/yellow]")
    

    host = args.target
    ports = parse_ports(args.ports)
    results = []
    lock = threading.Lock()
    with Progress(SpinnerColumn(), TextColumn("{task.description}"), BarColumn(), TaskProgressColumn(), TimeElapsedColumn()) as progressbar:
        task_id = progressbar.add_task("Scanning...", total=len(ports))

        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            for port in ports:
                executor.submit(scan_port, host, port, results, lock, progressbar, task_id)

    sorted_result = sorted(results)

    if not sorted_result:
        console.print(f"[red]No open ports found.[/red]")
        return
    
    table = Table(title="Scan Results")
    table.add_column("Port", style="magenta")
    table.add_column("Status", style="magenta")
    table.add_column("Banner", style="magenta")

    for port, status, banner in sorted_result:
        table.add_row(str(port), status, banner)

    console.print(table)
    if args.output:
        output_data = [{"port": port, "status":status, "banner":banner} for port,status,banner in sorted_result]
        from modules.output import save_output
        save_output(output_data, args.output, args.format)