#port scanner project
import asyncio
import socket
import ipaddress
from datetime import datetime


#common ports for quick scans
COMMON_PORTS = [
    21, 22, 23, 25, 53,
    80, 110, 139, 143,
    443, 445, 3389,
    8080, 8443
]


#Input handling

def get_valid_host():
    #keep asking until a valid host/IP is given (aka user proof)
    while True:
        target = input("Enter hostname or IP: ").strip()
        try:
            ip = socket.gethostbyname(target)
            return target, ip
        except socket.gaierror:
            print("Invalid hostname/IP. Try again.\n")


def get_scan_mode():
    #user chooses between common or custom scan
    while True:
        print("\nChoose scan mode:")
        print("1. Common ports (fast)")
        print("2. Custom range")

        choice = input("Enter choice: ").strip()

        if choice == "1":
            return "common"
        elif choice == "2":
            return "range"
        else:
            print("Invalid choice.\n")


def get_valid_port(prompt):
    #ensure input is valid port number
    while True:
        value = input(prompt).strip()

        if not value.isdigit():
            print("Must be a number.\n")
            continue

        port = int(value)

        if 0 <= port <= 65535:
            return port
        else:
            print("Port must be between 0 – 65535.\n")


def get_port_range():
    #ensure start <= end
    while True:
        start = get_valid_port("Start port: ")
        end = get_valid_port("End port: ")

        if start > end:
            print("Start port cannot be greater than end port.\n")
        else:
            return start, end


#Port scanning

async def scan_port(host, port, timeout=1):
    #attempt TCP connection to single port
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)

        writer.close()
        try:
            await writer.wait_closed()
        except:
            pass

        #try to resolve service name
        try:
            service = socket.getservbyport(port, "tcp")
        except:
            service = None

        return port, True, service

    except:
        return port, False, None


async def scan_ports(host, ports):
    #this part scans multiple ports concurrently
    semaphore = asyncio.Semaphore(500)

    async def sem_scan(port):
        async with semaphore:
            result = await scan_port(host, port)

            if result[1]:
                port, _, service = result
                print(f"[OPEN] {port:<5} ({service or 'unknown'})")

            return result

    tasks = [asyncio.create_task(sem_scan(p)) for p in ports]

    results = []
    for task in asyncio.as_completed(tasks):
        results.append(await task)

    return results


#Network discovery

async def find_active_hosts(base_ip):
    #scan a /24 network for responsive devices
    print(f"\nScanning network {base_ip}/24...\n")

    active_hosts = []
    semaphore = asyncio.Semaphore(200)

    async def check_ip(ip):
        async with semaphore:
            try:
                #try connecting to port 80
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(str(ip), 80),
                    timeout=0.3
                )
                writer.close()
                await writer.wait_closed()

                print(f"[FOUND] {ip}")
                active_hosts.append(str(ip))

            except:
                pass  #no response

    network = ipaddress.ip_network(base_ip + "/24", strict=False)
    tasks = [asyncio.create_task(check_ip(ip)) for ip in network.hosts()]

    await asyncio.gather(*tasks)

    return active_hosts


#Main program

def main():
    print("--- Python Port Scanner ----\n")

    while True:
        target, ip = get_valid_host()

        #optional network scan
        choice = input("Scan local network for devices first? (y/n): ").lower()

        if choice == "y":
            base_ip = ip.rsplit(".", 1)[0] + ".0"
            found = asyncio.run(find_active_hosts(base_ip))

            print(f"\nFound {len(found)} devices.")
            if found:
                print("Devices:", ", ".join(found))

        #choose scan type
        mode = get_scan_mode()

        if mode == "common":
            ports = COMMON_PORTS
        else:
            start, end = get_port_range()
            ports = range(start, end + 1)

        print(f"\nTarget: {target} ({ip})")
        print("Scanning...\n")

        start_time = datetime.now()

        results = asyncio.run(scan_ports(ip, ports))

        #summary here
        print("\n--- Scan Complete ---\n")

        open_ports = [r for r in results if r[1]]

        if open_ports:
            for port, _, service in sorted(open_ports):
                print(f"Port {port:<5} OPEN ({service or 'unknown'})")
        else:
            print("No open ports found.")

        duration = datetime.now() - start_time
        print(f"\nTime taken: {duration.total_seconds():.2f} seconds\n")

        again = input("Scan another host? (y/n): ").strip().lower()
        if again != "y":
            print("Goodbye.")
            break


if __name__ == "__main__":
    main()
