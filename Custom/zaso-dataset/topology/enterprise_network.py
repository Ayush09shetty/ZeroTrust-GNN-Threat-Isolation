#!/usr/bin/env python3

import argparse
import os
import random
import signal
import subprocess
import sys
import time

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import Node, OVSSwitch


class LinuxRouter(Node):
    """Linux router with IP forwarding enabled."""

    def config(self, **params):
        super().config(**params)
        self.cmd("sysctl -w net.ipv4.ip_forward=1")

    def terminate(self):
        self.cmd("sysctl -w net.ipv4.ip_forward=0")
        super().terminate()


def create_network(
    run_benign=False,
    run_recon=False,
    run_bruteforce=False,
    run_dos=False,
    run_web_attack=False,
    run_lateral_movement=False,
    duration=300,
    experiment_id=None,
    bf_profile="medium"
):

    # =========================================================
    # CREATE MININET
    # =========================================================

    net = Mininet(
        controller=None,
        switch=OVSSwitch,
        link=TCLink,
    )

    # =========================================================
    # ROUTER
    # =========================================================

    info("*** Creating router\n")

    router = net.addHost(
        "r1",
        cls=LinuxRouter,
        ip=None,
    )

    # =========================================================
    # SWITCHES
    # =========================================================

    info("*** Creating switches\n")

    users = net.addSwitch("s2", failMode="standalone")
    servers = net.addSwitch("s3", failMode="standalone")
    dmz = net.addSwitch("s4", failMode="standalone")
    attack = net.addSwitch("s5", failMode="standalone")
    management = net.addSwitch("s6", failMode="standalone")

    # =========================================================
    # USER DEVICES
    # =========================================================

    info("*** Creating user devices\n")

    user_hosts = []

    for i in range(1, 11):
        host = net.addHost(
            f"pc{i}",
            ip=f"10.10.10.{i + 10}/24",
            defaultRoute="via 10.10.10.1",
        )
        user_hosts.append(host)

    # =========================================================
    # INTERNAL SERVERS
    # =========================================================

    info("*** Creating internal servers\n")

    web = net.addHost(
        "web",
        ip="10.10.20.10/24",
        defaultRoute="via 10.10.20.1",
    )

    database = net.addHost(
        "db",
        ip="10.10.20.20/24",
        defaultRoute="via 10.10.20.1",
    )

    dns = net.addHost(
        "dns",
        ip="10.10.20.30/24",
        defaultRoute="via 10.10.20.1",
    )

    file_server = net.addHost(
        "fileserver",
        ip="10.10.20.40/24",
        defaultRoute="via 10.10.20.1",
    )

    ssh_server = net.addHost(
        "sshserver",
        ip="10.10.20.50/24",
        defaultRoute="via 10.10.20.1",
    )

    # =========================================================
    # DMZ
    # =========================================================

    info("*** Creating DMZ devices\n")

    public_web = net.addHost(
        "publicweb",
        ip="10.10.30.10/24",
        defaultRoute="via 10.10.30.1",
    )

    api_server = net.addHost(
        "api",
        ip="10.10.30.20/24",
        defaultRoute="via 10.10.30.1",
    )

    # =========================================================
    # ATTACKER
    # =========================================================

    info("*** Creating attacker machine\n")

    attacker = net.addHost(
        "attacker",
        ip="10.10.50.10/24",
        defaultRoute="via 10.10.50.1",
    )

    # =========================================================
    # MONITOR
    # =========================================================

    info("*** Creating monitoring node\n")

    monitor = net.addHost(
        "monitor",
        ip="10.10.40.10/24",
        defaultRoute="via 10.10.40.1",
    )

    # =========================================================
    # CONNECT USER DEVICES
    # =========================================================

    info("*** Connecting user devices\n")

    for host in user_hosts:
        net.addLink(host, users)

    # =========================================================
    # CONNECT INTERNAL SERVERS
    # =========================================================

    info("*** Connecting internal servers\n")

    net.addLink(web, servers)
    net.addLink(database, servers)
    net.addLink(dns, servers)
    net.addLink(file_server, servers)
    net.addLink(ssh_server, servers)

    # =========================================================
    # CONNECT DMZ DEVICES
    # =========================================================

    info("*** Connecting DMZ devices\n")

    net.addLink(public_web, dmz)
    net.addLink(api_server, dmz)

    # =========================================================
    # CONNECT ATTACKER
    # =========================================================

    info("*** Connecting attacker\n")

    net.addLink(attacker, attack)

    # =========================================================
    # ROUTER → USERS
    # =========================================================

    info("*** Connecting router to user network\n")

    net.addLink(
        router,
        users,
        intfName1="r1-eth0",
        params1={"ip": "10.10.10.1/24"},
    )

    # =========================================================
    # ROUTER → SERVERS
    # =========================================================

    info("*** Connecting router to server network\n")

    net.addLink(
        router,
        servers,
        intfName1="r1-eth1",
        params1={"ip": "10.10.20.1/24"},
    )

    # =========================================================
    # ROUTER → DMZ
    # =========================================================

    info("*** Connecting router to DMZ network\n")

    net.addLink(
        router,
        dmz,
        intfName1="r1-eth2",
        params1={"ip": "10.10.30.1/24"},
    )

    # =========================================================
    # ROUTER → MANAGEMENT
    # =========================================================

    info("*** Connecting router to management network\n")

    net.addLink(
        router,
        management,
        intfName1="r1-eth3",
        params1={"ip": "10.10.40.1/24"},
    )

    # =========================================================
    # ROUTER → ATTACK
    # =========================================================

    info("*** Connecting router to attack network\n")

    net.addLink(
        router,
        attack,
        intfName1="r1-eth4",
        params1={"ip": "10.10.50.1/24"},
    )

    # =========================================================
    # MONITOR MANAGEMENT CONNECTION
    # =========================================================

    info("*** Connecting monitor management interface\n")

    net.addLink(
        monitor,
        management,
        intfName1="monitor-eth0",
    )

    # =========================================================
    # MONITOR CAPTURE INTERFACES
    # =========================================================

    info("*** Connecting monitor capture interfaces\n")

    # Users
    net.addLink(
        monitor,
        users,
        intfName1="monitor-eth1",
    )

    # Servers
    net.addLink(
        monitor,
        servers,
        intfName1="monitor-eth2",
    )

    # DMZ
    net.addLink(
        monitor,
        dmz,
        intfName1="monitor-eth3",
    )

    # Attack
    net.addLink(
        monitor,
        attack,
        intfName1="monitor-eth4",
    )

    # =========================================================
    # START NETWORK
    # =========================================================

    info("*** Starting network\n")

    net.start()

    router.cmd("sysctl -w net.ipv4.ip_forward=1")

    # =========================================================
    # START APPLICATION SERVICES
    # =========================================================

    info("*** Starting application services\n")

    # ---------------------------------------------------------
    # INTERNAL WEB SERVER
    # ---------------------------------------------------------

    web.cmd(
        "python3 -m http.server 80 "
        "--bind 10.10.20.10 "
        ">/tmp/web.log 2>&1 &"
    )

    # ---------------------------------------------------------
    # PUBLIC DMZ WEB SERVER
    # ---------------------------------------------------------

    public_web.cmd(
        "python3 -m http.server 80 "
        "--bind 10.10.30.10 "
        ">/tmp/publicweb.log 2>&1 &"
    )

    # ---------------------------------------------------------
    # API SERVER
    # ---------------------------------------------------------

    api_server.cmd(
        "python3 -m http.server 8080 "
        "--bind 10.10.30.20 "
        ">/tmp/api.log 2>&1 &"
    )

    # ---------------------------------------------------------
    # FILE SERVER
    # ---------------------------------------------------------

    file_server.cmd(
        "python3 -m http.server 8000 "
        "--bind 10.10.20.40 "
        ">/tmp/fileserver.log 2>&1 &"
    )

    info("*** Web services started\n")

    # =========================================================
    # SSH SERVICE
    # =========================================================

    info("*** Starting SSH service\n")

    ssh_server.cmd("mkdir -p /run/sshd")

    ssh_server.cmd(
        "id -u zaso_user >/dev/null 2>&1 || "
        "useradd -m -s /bin/bash zaso_user"
    )

    ssh_server.cmd(
        "echo 'zaso_user:ZasoLabPassword123!' | chpasswd"
    )

    ssh_server.cmd(
        "/usr/sbin/sshd "
        "-e "
        "-p 22 "
        ">/tmp/sshd.log 2>&1 &"
    )

    info(
        "*** SSH service started on "
        "10.10.20.50:22\n"
    )

    # =========================================================
    # DNS SERVICE
    # =========================================================

    info("*** Starting DNS service\n")

    dns.cmd(
        "dnsmasq "
        "--no-daemon "
        "--no-resolv "
        "--no-hosts "
        "--address=/internal.local/10.10.20.10 "
        "--address=/public.local/10.10.30.10 "
        "--address=/api.internal.local/10.10.30.20 "
        "--listen-address=10.10.20.30 "
        "--bind-interfaces "
        "--port=53 "
        "--local=/internal.local/ "
        "--local=/public.local/ "
        "--local=/api.internal.local/ "
        ">/tmp/dnsmasq.log 2>&1 &"
    )

    info(
        "*** DNS service started on "
        "10.10.20.30:53\n"
    )

    # =========================================================
    # PREPARE MONITOR CAPTURE INTERFACES
    # =========================================================

    info("*** Preparing monitor capture interfaces\n")

    capture_interfaces = [
        "monitor-eth1",
        "monitor-eth2",
        "monitor-eth3",
        "monitor-eth4",
    ]

    for interface in capture_interfaces:
        monitor.cmd(f"ip addr flush dev {interface}")
        monitor.cmd(f"ip link set {interface} up")

    # =========================================================
    # CONFIGURE OVS TRAFFIC MIRRORS
    # =========================================================

    info("*** Configuring OVS traffic mirrors\n")

    def configure_mirror(bridge_name, output_port, mirror_name):

        subprocess.run(
            [
                "ovs-vsctl",
                "--if-exists",
                "clear",
                "Bridge",
                bridge_name,
                "mirrors",
            ],
            check=True,
        )

        subprocess.run(
            [
                "ovs-vsctl",
                "--",
                "--id=@p",
                "get",
                "Port",
                output_port,
                "--",
                "--id=@m",
                "create",
                "Mirror",
                f"name={mirror_name}",
                "select-all=true",
                "output-port=@p",
                "--",
                "set",
                "Bridge",
                bridge_name,
                "mirrors=@m",
            ],
            check=True,
        )

        info(
            f"*** Mirror configured: "
            f"{bridge_name} -> {output_port}\n"
        )

    configure_mirror("s2", "s2-eth12", "mirror_users")
    configure_mirror("s3", "s3-eth7", "mirror_servers")
    configure_mirror("s4", "s4-eth4", "mirror_dmz")
    configure_mirror("s5", "s5-eth3", "mirror_attack")

    # =========================================================
    # OPTIONAL AUTOMATED DATASET CAPTURE
    # =========================================================

    capture_processes = []

    if (
        run_benign
        or run_recon
        or run_bruteforce
        or run_dos
        or run_web_attack
        or run_lateral_movement
    ):

        if run_benign:

            capture_type = "benign"
            capture_dir = (
                "/home/ayush/zaso-dataset/captures/benign"
            )

            capture_map = {
                "monitor-eth1": "users_benign.pcap",
                "monitor-eth2": "servers_benign.pcap",
                "monitor-eth3": "dmz_benign.pcap",
                "monitor-eth4": "attack_benign.pcap",
            }

        elif run_recon:

            capture_type = "reconnaissance"
            capture_dir = (
                "/home/ayush/zaso-dataset/captures/reconnaissance"
            )

            capture_map = {
                "monitor-eth4": "reconnaissance.pcap",
            }

        elif run_dos:

            capture_type = "dos"
            capture_dir = (
                "/home/ayush/zaso-dataset/captures/dos"
            )

            capture_map = {}

        elif run_web_attack:

            capture_type = "web_attack"
            capture_dir = (
                "/home/ayush/zaso-dataset/captures/web_attack"
            )

            capture_map = {}

        elif run_lateral_movement:

            capture_type = "lateral_movement"
            capture_dir = (
                "/home/ayush/zaso-dataset/captures/lateral_movement"
            )

            capture_map = {}

        else:

            capture_type = "brute_force"
            capture_dir = (
                "/home/ayush/zaso-dataset/captures/brute_force"
            )

            capture_map = {
                "monitor-eth4": "brute_force.pcap",
            }

        info(
            f"*** Starting automated "
            f"{capture_type.upper()} capture\n"
        )

        os.makedirs(capture_dir, exist_ok=True)

        for interface, filename in capture_map.items():

            output_file = os.path.join(
                capture_dir,
                filename
            )

            try:
                os.remove(output_file)
            except FileNotFoundError:
                pass

            process = monitor.popen(
                [
                    "tcpdump",
                    "-i",
                    interface,
                    "-nn",
                    "-U",
                    "-w",
                    output_file,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            capture_processes.append(process)

            info(
                f"    Capturing {interface} -> "
                f"{output_file}\n"
            )

        time.sleep(2)

        # =====================================================
        # BENIGN
        # =====================================================

        if run_benign:

            sys.path.insert(
                0,
                "/home/ayush/zaso-dataset/traffic"
            )

            from benign_traffic import generate_benign_traffic

            info(
                f"*** Generating BENIGN traffic "
                f"for {duration} seconds\n"
            )

            generate_benign_traffic(
                net,
                duration=duration
            )

        # =====================================================
        # RECONNAISSANCE
        # =====================================================

        elif run_recon:

            attacker = net.get("attacker")

            targets = [
                "10.10.20.10",
                "10.10.20.20",
                "10.10.20.30",
                "10.10.20.40",
                "10.10.20.50",
                "10.10.30.10",
                "10.10.30.20",
            ]

            common_ports = "22,53,80,8000,8080"

            start = time.time()

            while time.time() - start < duration:

                behavior = random.choice(
                    [
                        "syn_scan",
                        "syn_scan",
                        "syn_scan",
                        "service_discovery",
                        "targeted_scan",
                    ]
                )

                if behavior == "syn_scan":

                    target = random.choice(targets)

                    print(
                        f"[RECON] SYN scan -> {target}"
                    )

                    attacker.cmd(
                        f"nmap -sS -Pn -n -T3 "
                        f"-p {common_ports} {target}"
                    )

                elif behavior == "service_discovery":

                    target = random.choice(targets)

                    print(
                        f"[RECON] Service discovery "
                        f"-> {target}"
                    )

                    attacker.cmd(
                        f"nmap -sS -sV -Pn -n -T3 "
                        f"-p {common_ports} {target}"
                    )

                elif behavior == "targeted_scan":

                    target = random.choice(targets)

                    selected_ports = random.choice(
                        [
                            "22,80",
                            "53,80",
                            "80,8080",
                            "8000,8080",
                            "22,80,8080",
                        ]
                    )

                    print(
                        f"[RECON] Targeted scan -> "
                        f"{target} ports {selected_ports}"
                    )

                    attacker.cmd(
                        f"nmap -sS -Pn -n -T3 "
                        f"-p {selected_ports} {target}"
                    )

                interval = random.uniform(3, 10)

                print(
                    f"[RECON] Waiting "
                    f"{interval:.1f}s..."
                )

                time.sleep(interval)

            info(
                "\n========================================\n"
            )

            info(
                "   RECONNAISSANCE GENERATION DONE\n"
            )

            info(
                "========================================\n\n"
            )

        # =====================================================
        # DOS
        # =====================================================

        elif run_dos:

            attacker = net.get("attacker")
            monitor = net.get("monitor")

            if not experiment_id:
                experiment_id = "DOS_TEST"

            try:
                exp_number = int(
                    experiment_id.split("_")[-1]
                )
            except ValueError:
                exp_number = 1

            dos_profiles = {
                "low": {
                    "interval": 0.20,
                    "description":
                        "5 ICMP requests/sec",
                },
                "medium": {
                    "interval": 0.05,
                    "description":
                        "20 ICMP requests/sec",
                },
                "high": {
                    "interval": 0.01,
                    "description":
                        "100 ICMP requests/sec",
                },
            }

            profile_names = [
                "low",
                "medium",
                "high",
            ]

            dos_profile = profile_names[
                (exp_number - 1)
                % len(profile_names)
            ]

            interval = dos_profiles[
                dos_profile
            ]["interval"]

            capture_dir = (
                "/home/ayush/zaso-dataset/captures/dos"
            )

            metadata_dir = (
                "/home/ayush/zaso-dataset/metadata"
            )

            os.makedirs(
                capture_dir,
                exist_ok=True
            )

            os.makedirs(
                metadata_dir,
                exist_ok=True
            )

            capture_file = (
                f"{capture_dir}/"
                f"{experiment_id}.pcap"
            )

            metadata_file = (
                f"{metadata_dir}/experiments.csv"
            )

            target_map = {
                1: "10.10.20.10",
                2: "10.10.30.10",
                0: "10.10.30.20",
            }

            target = target_map[
                exp_number % 3
            ]

            print(
                "\n========================================"
            )
            print(
                "          DoS DATA COLLECTION"
            )
            print(
                "========================================"
            )

            print(
                f"Experiment: {experiment_id}"
            )

            print(
                f"Profile:    {dos_profile}"
            )

            print(
                f"Rate:       "
                f"{dos_profiles[dos_profile]['description']}"
            )

            print(
                f"Duration:   {duration} seconds"
            )

            print(
                f"Target:     {target}"
            )

            print(
                "Protocol:   ICMP"
            )

            print(
                f"PCAP:       {capture_file}"
            )

            print(
                "========================================\n"
            )

            attacker.cmd(
                f"rm -f {capture_file}"
            )

            monitor.cmd(
                f"tcpdump -ni monitor-eth4 "
                f"-s 0 -w {capture_file} "
                f"host {target} and icmp "
                f">/tmp/{experiment_id}_tcpdump.log "
                f"2>&1 &"
            )

            time.sleep(1)

            experiment_start = time.time()

            experiment_start_iso = time.strftime(
                "%Y-%m-%dT%H:%M:%S",
                time.localtime(
                    experiment_start
                )
            )

            ping_process = None

            try:

                ping_process = attacker.popen(
                    [
                        "ping",
                        "-n",
                        "-i",
                        str(interval),
                        target,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

                while (
                    time.time()
                    - experiment_start
                    < duration
                ):
                    time.sleep(1)

            except KeyboardInterrupt:

                print(
                    "\n[DoS] Experiment "
                    "interrupted by user."
                )

            finally:

                experiment_end = time.time()

                experiment_end_iso = time.strftime(
                    "%Y-%m-%dT%H:%M:%S",
                    time.localtime(
                        experiment_end
                    )
                )

                elapsed = int(
                    experiment_end
                    - experiment_start
                )

                if ping_process is not None:

                    try:
                        ping_process.terminate()
                        ping_process.wait(
                            timeout=2
                        )

                    except Exception:

                        attacker.cmd(
                            "pkill -f "
                            "'ping.*10.10.' "
                            ">/dev/null 2>&1"
                        )

                monitor.cmd(
                    "pkill tcpdump "
                    ">/dev/null 2>&1"
                )

                time.sleep(1)

                estimated_packets = int(
                    max(0, elapsed)
                    / interval
                )

                metadata_fields = [
                    "Experiment_ID",
                    "Start_Time",
                    "End_Time",
                    "Source",
                    "Destination",
                    "Destination_Port",
                    "Activity",
                    "Label",
                    "Attack_Type",
                    "PCAP_File",
                    "Duration_Seconds",
                    "Attempts",
                    "Bursts",
                    "Profile",
                ]

                metadata_row = {
                    "Experiment_ID":
                        experiment_id,

                    "Start_Time":
                        experiment_start_iso,

                    "End_Time":
                        experiment_end_iso,

                    "Source":
                        "10.10.50.10",

                    "Destination":
                        target,

                    "Destination_Port":
                        "",

                    "Activity":
                        "High-rate ICMP "
                        "echo request traffic",

                    "Label":
                        "MALICIOUS",

                    "Attack_Type":
                        "DoS",

                    "PCAP_File":
                        capture_file,

                    "Duration_Seconds":
                        elapsed,

                    "Attempts":
                        estimated_packets,

                    "Bursts":
                        1,

                    "Profile":
                        dos_profile,
                }

                import csv

                metadata_exists = (
                    os.path.exists(
                        metadata_file
                    )
                )

                if (
                    metadata_exists
                    and os.path.getsize(
                        metadata_file
                    ) > 0
                ):

                    with open(
                        metadata_file,
                        "r",
                        newline=""
                    ) as mf:

                        reader = csv.reader(mf)

                        existing_header = next(
                            reader,
                            []
                        )

                    if (
                        existing_header
                        != metadata_fields
                    ):

                        raise RuntimeError(
                            "experiments.csv has "
                            "an incompatible header. "
                            "Expected the 14-column "
                            "schema including Profile."
                        )

                with open(
                    metadata_file,
                    "a",
                    newline=""
                ) as f:

                    writer = csv.DictWriter(
                        f,
                        fieldnames=metadata_fields
                    )

                    if (
                        not metadata_exists
                        or os.path.getsize(
                            metadata_file
                        ) == 0
                    ):
                        writer.writeheader()

                    writer.writerow(
                        metadata_row
                    )

                print(
                    "\n========================================"
                )

                print(
                    "             DoS GENERATION DONE"
                )

                print(
                    "========================================"
                )

                print(
                    f"Experiment:   {experiment_id}"
                )

                print(
                    f"Profile:      {dos_profile}"
                )

                print(
                    f"Elapsed time: {elapsed} seconds"
                )

                print(
                    f"Est. packets: "
                    f"{estimated_packets}"
                )

                print(
                    "========================================"
                )

                print(
                    f"[DoS] Metadata saved -> "
                    f"{metadata_file}"
                )

                print(
                    f"[DoS] PCAP saved -> "
                    f"{capture_file}"
                )

        # =====================================================
        # LATERAL MOVEMENT
        # =====================================================

        elif run_lateral_movement:

            monitor = net.get("monitor")

            if not experiment_id:
                experiment_id = "LAT_001"

            try:
                exp_number = int(
                    experiment_id.split("_")[-1]
                )
            except ValueError:
                exp_number = 1

            # -------------------------------------------------
            # LATERAL MOVEMENT EXPERIMENT PROFILES
            #
            # Each experiment intentionally uses a different
            # internal workstation where possible.
            # -------------------------------------------------

            lateral_profiles = [
                "ssh_pc1_slow",
                "ssh_pc5_medium",
                "ssh_pc8_burst",
                "ssh_pc2_slow",
                "ssh_pc3_medium",
                "ssh_pc6_burst",
                "ssh_pc9_medium",
            ]

            lateral_profile = lateral_profiles[
                (exp_number - 1)
                % len(lateral_profiles)
            ]

            profile_info = {

                # LAT_001
                "ssh_pc1_slow": {
                    "source_node": "pc1",
                    "source_ip": "10.10.10.11",
                    "target": "10.10.20.50",
                    "port": 22,
                    "traffic_profile": "ssh_slow",
                    "activity":
                        "Internal SSH lateral movement "
                        "from compromised PC1",
                },

                # LAT_002
                "ssh_pc5_medium": {
                    "source_node": "pc5",
                    "source_ip": "10.10.10.15",
                    "target": "10.10.20.50",
                    "port": 22,
                    "traffic_profile": "ssh_medium",
                    "activity":
                        "Internal SSH lateral movement "
                        "from compromised PC5",
                },

                # LAT_003
                "ssh_pc8_burst": {
                    "source_node": "pc8",
                    "source_ip": "10.10.10.18",
                    "target": "10.10.20.50",
                    "port": 22,
                    "traffic_profile": "ssh_burst",
                    "activity":
                        "Bursty internal SSH lateral "
                        "movement from compromised PC8",
                },

                # LAT_004
                "ssh_pc2_slow": {
                    "source_node": "pc2",
                    "source_ip": "10.10.10.12",
                    "target": "10.10.20.50",
                    "port": 22,
                    "traffic_profile": "ssh_slow",
                    "activity":
                        "Internal SSH lateral movement "
                        "from compromised PC2",
                },

                # LAT_005
                "ssh_pc3_medium": {
                    "source_node": "pc3",
                    "source_ip": "10.10.10.13",
                    "target": "10.10.20.50",
                    "port": 22,
                    "traffic_profile": "ssh_medium",
                    "activity":
                        "Internal SSH lateral movement "
                        "from compromised PC3",
                },

                # LAT_006
                "ssh_pc6_burst": {
                    "source_node": "pc6",
                    "source_ip": "10.10.10.16",
                    "target": "10.10.20.50",
                    "port": 22,
                    "traffic_profile": "ssh_burst",
                    "activity":
                        "Bursty internal SSH lateral "
                        "movement from compromised PC6",
                },

                # LAT_007
                "ssh_pc9_medium": {
                    "source_node": "pc9",
                    "source_ip": "10.10.10.19",
                    "target": "10.10.20.50",
                    "port": 22,
                    "traffic_profile": "ssh_medium",
                    "activity":
                        "Internal SSH lateral movement "
                        "from compromised PC9",
                },
            }

            info_data = profile_info[
                lateral_profile
            ]

            source_node = net.get(
                info_data["source_node"]
            )

            capture_dir = (
                "/home/ayush/zaso-dataset/"
                "captures/lateral_movement"
            )

            metadata_dir = (
                "/home/ayush/zaso-dataset/"
                "metadata"
            )

            os.makedirs(
                capture_dir,
                exist_ok=True
            )

            os.makedirs(
                metadata_dir,
                exist_ok=True
            )

            capture_file = (
                f"{capture_dir}/"
                f"{experiment_id}.pcap"
            )

            metadata_file = (
                f"{metadata_dir}/"
                "experiments.csv"
            )

            print(
                "\n========================================"
            )

            print(
                "   LATERAL MOVEMENT DATA COLLECTION"
            )

            print(
                "========================================"
            )

            print(
                f"Experiment: "
                f"{experiment_id}"
            )

            print(
                f"Profile:    "
                f"{lateral_profile}"
            )

            print(
                f"Source:     "
                f"{info_data['source_ip']} "
                f"({info_data['source_node']})"
            )

            print(
                f"Target:     "
                f"{info_data['target']}:"
                f"{info_data['port']}"
            )

            print(
                f"Activity:   "
                f"{info_data['activity']}"
            )

            print(
                f"Duration:   "
                f"{duration} seconds"
            )

            print(
                f"PCAP:       "
                f"{capture_file}"
            )

            print(
                "========================================\n"
            )

            if not os.environ.get(
                "ZASO_LATERAL_PASSWORD"
            ):

                raise RuntimeError(
                    "Set the lab SSH password first: "
                    "export "
                    "ZASO_LATERAL_PASSWORD="
                    "'YOUR_LAB_PASSWORD'"
                )

            # -------------------------------------------------
            # Remove old PCAP
            # -------------------------------------------------

            source_node.cmd(
                f"rm -f {capture_file}"
            )

            # -------------------------------------------------
            # Capture ONLY the intended lateral movement
            #
            # monitor-eth1 = USERS
            #
            # Filter:
            # source PC ↔ SSH server
            # TCP/22 only
            # -------------------------------------------------

            monitor.cmd(
                f"tcpdump "
                f"-ni monitor-eth1 "
                f"-s 0 "
                f"-w {capture_file} "
                f"host {info_data['source_ip']} "
                f"and host {info_data['target']} "
                f"and tcp port {info_data['port']} "
                f">/tmp/{experiment_id}_tcpdump.log "
                f"2>&1 &"
            )

            time.sleep(1)

            sys.path.insert(
                0,
                "/home/ayush/zaso-dataset/traffic"
            )

            from lateral_movement_traffic import (
                run_profile
            )

            experiment_start = time.time()

            experiment_start_iso = time.strftime(
                "%Y-%m-%dT%H:%M:%S",
                time.localtime(
                    experiment_start
                )
            )

            result = {
                "attempts": 0,
                "bursts": 0,
                "elapsed": 0,
            }

            try:

                result = run_profile(
                    source_node,
                    info_data["traffic_profile"],
                    duration=duration,
                    target_ip=info_data["target"],
                )

            except KeyboardInterrupt:

                print(
                    "\n[LATERAL_MOVEMENT] "
                    "Experiment interrupted "
                    "by user."
                )

            finally:

                experiment_end = time.time()

                experiment_end_iso = time.strftime(
                    "%Y-%m-%dT%H:%M:%S",
                    time.localtime(
                        experiment_end
                    )
                )

                elapsed = int(
                    experiment_end
                    - experiment_start
                )

                monitor.cmd(
                    "pkill tcpdump "
                    ">/dev/null 2>&1"
                )

                time.sleep(1)

                metadata_fields = [
                    "Experiment_ID",
                    "Start_Time",
                    "End_Time",
                    "Source",
                    "Destination",
                    "Destination_Port",
                    "Activity",
                    "Label",
                    "Attack_Type",
                    "PCAP_File",
                    "Duration_Seconds",
                    "Attempts",
                    "Bursts",
                    "Profile",
                ]

                metadata_row = {
                    "Experiment_ID":
                        experiment_id,

                    "Start_Time":
                        experiment_start_iso,

                    "End_Time":
                        experiment_end_iso,

                    "Source":
                        info_data["source_ip"],

                    "Destination":
                        info_data["target"],

                    "Destination_Port":
                        info_data["port"],

                    "Activity":
                        info_data["activity"],

                    "Label":
                        "MALICIOUS",

                    "Attack_Type":
                        "LATERAL_MOVEMENT",

                    "PCAP_File":
                        capture_file,

                    "Duration_Seconds":
                        elapsed,

                    "Attempts":
                        result["attempts"],

                    "Bursts":
                        result["bursts"],

                    "Profile":
                        lateral_profile,
                }

                import csv

                metadata_exists = (
                    os.path.exists(
                        metadata_file
                    )
                )

                if (
                    metadata_exists
                    and os.path.getsize(
                        metadata_file
                    ) > 0
                ):

                    with open(
                        metadata_file,
                        "r",
                        newline=""
                    ) as mf:

                        reader = csv.reader(mf)

                        existing_header = next(
                            reader,
                            []
                        )

                    if (
                        existing_header
                        != metadata_fields
                    ):

                        raise RuntimeError(
                            "experiments.csv has "
                            "an incompatible header. "
                            "Expected the 14-column "
                            "schema including Profile."
                        )

                with open(
                    metadata_file,
                    "a",
                    newline=""
                ) as f:

                    writer = csv.DictWriter(
                        f,
                        fieldnames=metadata_fields
                    )

                    if (
                        not metadata_exists
                        or os.path.getsize(
                            metadata_file
                        ) == 0
                    ):

                        writer.writeheader()

                    writer.writerow(
                        metadata_row
                    )

                print(
                    "\n========================================"
                )

                print(
                    "   LATERAL MOVEMENT GENERATION DONE"
                )

                print(
                    "========================================"
                )

                print(
                    f"Experiment: "
                    f"{experiment_id}"
                )

                print(
                    f"Profile:    "
                    f"{lateral_profile}"
                )

                print(
                    f"Elapsed:    "
                    f"{elapsed} seconds"
                )

                print(
                    f"Attempts:   "
                    f"{result['attempts']}"
                )

                print(
                    f"Bursts:     "
                    f"{result['bursts']}"
                )

                print(
                    "========================================"
                )

                print(
                    f"[LATERAL_MOVEMENT] "
                    f"Metadata saved -> "
                    f"{metadata_file}"
                )

                print(
                    f"[LATERAL_MOVEMENT] "
                    f"PCAP saved -> "
                    f"{capture_file}"
                )

        # =====================================================
        # WEB ATTACK
        # =====================================================

        elif run_web_attack:

            attacker = net.get("attacker")
            monitor = net.get("monitor")

            if not experiment_id:
                experiment_id = "WEB_001"

            try:
                exp_number = int(
                    experiment_id.split("_")[-1]
                )
            except ValueError:
                exp_number = 1

            web_profiles = [
                "sqli",
                "traversal",
                "command_injection",
                "web_burst",
            ]

            web_profile = web_profiles[
                (exp_number - 1)
                % len(web_profiles)
            ]

            profile_info = {

                "sqli": {
                    "target":
                        "10.10.30.20",
                    "port": 8080,
                    "activity":
                        "SQL injection-style "
                        "HTTP requests",
                },

                "traversal": {
                    "target":
                        "10.10.30.10",
                    "port": 80,
                    "activity":
                        "Path traversal-style "
                        "HTTP requests",
                },

                "command_injection": {
                    "target":
                        "10.10.30.20",
                    "port": 8080,
                    "activity":
                        "Command injection-style "
                        "HTTP requests",
                },

                "web_burst": {
                    "target":
                        "10.10.30.10",
                    "port": 80,
                    "activity":
                        "Repeated malicious "
                        "HTTP requests",
                },
            }

            info_data = profile_info[
                web_profile
            ]

            capture_dir = (
                "/home/ayush/zaso-dataset/"
                "captures/web_attack"
            )

            metadata_dir = (
                "/home/ayush/zaso-dataset/"
                "metadata"
            )

            os.makedirs(
                capture_dir,
                exist_ok=True
            )

            os.makedirs(
                metadata_dir,
                exist_ok=True
            )

            capture_file = (
                f"{capture_dir}/"
                f"{experiment_id}.pcap"
            )

            metadata_file = (
                f"{metadata_dir}/"
                "experiments.csv"
            )

            print(
                "\n========================================"
            )

            print(
                "        WEB ATTACK DATA COLLECTION"
            )

            print(
                "========================================"
            )

            print(
                f"Experiment: "
                f"{experiment_id}"
            )

            print(
                f"Profile:    "
                f"{web_profile}"
            )

            print(
                f"Target:     "
                f"{info_data['target']}:"
                f"{info_data['port']}"
            )

            print(
                f"Activity:   "
                f"{info_data['activity']}"
            )

            print(
                f"Duration:   "
                f"{duration} seconds"
            )

            print(
                f"PCAP:       "
                f"{capture_file}"
            )

            print(
                "========================================\n"
            )

            attacker.cmd(
                f"rm -f {capture_file}"
            )

            monitor.cmd(
                f"tcpdump -ni monitor-eth4 "
                f"-s 0 -w {capture_file} "
                f"host {info_data['target']} "
                f"and tcp port "
                f"{info_data['port']} "
                f">/tmp/{experiment_id}_tcpdump.log "
                f"2>&1 &"
            )

            time.sleep(1)

            sys.path.insert(
                0,
                "/home/ayush/zaso-dataset/traffic"
            )

            from web_attack_traffic import (
                run_profile
            )

            experiment_start = time.time()

            experiment_start_iso = time.strftime(
                "%Y-%m-%dT%H:%M:%S",
                time.localtime(
                    experiment_start
                )
            )

            result = {
                "requests": 0,
                "bursts": 0,
                "elapsed": 0,
            }

            try:

                result = run_profile(
                    attacker,
                    web_profile,
                    duration=duration,
                )

            except KeyboardInterrupt:

                print(
                    "\n[WEB_ATTACK] "
                    "Experiment interrupted "
                    "by user."
                )

            finally:

                experiment_end = time.time()

                experiment_end_iso = time.strftime(
                    "%Y-%m-%dT%H:%M:%S",
                    time.localtime(
                        experiment_end
                    )
                )

                elapsed = int(
                    experiment_end
                    - experiment_start
                )

                monitor.cmd(
                    "pkill tcpdump "
                    ">/dev/null 2>&1"
                )

                time.sleep(1)

                metadata_fields = [
                    "Experiment_ID",
                    "Start_Time",
                    "End_Time",
                    "Source",
                    "Destination",
                    "Destination_Port",
                    "Activity",
                    "Label",
                    "Attack_Type",
                    "PCAP_File",
                    "Duration_Seconds",
                    "Attempts",
                    "Bursts",
                    "Profile",
                ]

                metadata_row = {
                    "Experiment_ID":
                        experiment_id,

                    "Start_Time":
                        experiment_start_iso,

                    "End_Time":
                        experiment_end_iso,

                    "Source":
                        "10.10.50.10",

                    "Destination":
                        info_data["target"],

                    "Destination_Port":
                        info_data["port"],

                    "Activity":
                        info_data["activity"],

                    "Label":
                        "MALICIOUS",

                    "Attack_Type":
                        "WEB_ATTACK",

                    "PCAP_File":
                        capture_file,

                    "Duration_Seconds":
                        elapsed,

                    "Attempts":
                        result["requests"],

                    "Bursts":
                        result["bursts"],

                    "Profile":
                        web_profile,
                }

                import csv

                metadata_exists = (
                    os.path.exists(
                        metadata_file
                    )
                )

                if (
                    metadata_exists
                    and os.path.getsize(
                        metadata_file
                    ) > 0
                ):

                    with open(
                        metadata_file,
                        "r",
                        newline=""
                    ) as mf:

                        reader = csv.reader(mf)

                        existing_header = next(
                            reader,
                            []
                        )

                    if (
                        existing_header
                        != metadata_fields
                    ):

                        raise RuntimeError(
                            "experiments.csv has "
                            "an incompatible header. "
                            "Expected the 14-column "
                            "schema including Profile."
                        )

                with open(
                    metadata_file,
                    "a",
                    newline=""
                ) as f:

                    writer = csv.DictWriter(
                        f,
                        fieldnames=metadata_fields
                    )

                    if (
                        not metadata_exists
                        or os.path.getsize(
                            metadata_file
                        ) == 0
                    ):
                        writer.writeheader()

                    writer.writerow(
                        metadata_row
                    )

                print(
                    "\n========================================"
                )

                print(
                    "       WEB ATTACK GENERATION DONE"
                )

                print(
                    "========================================"
                )

                print(
                    f"Experiment: "
                    f"{experiment_id}"
                )

                print(
                    f"Profile:    "
                    f"{web_profile}"
                )

                print(
                    f"Elapsed:    "
                    f"{elapsed} seconds"
                )

                print(
                    f"Requests:   "
                    f"{result['requests']}"
                )

                print(
                    f"Bursts:     "
                    f"{result['bursts']}"
                )

                print(
                    "========================================"
                )

                print(
                    f"[WEB_ATTACK] "
                    f"Metadata saved -> "
                    f"{metadata_file}"
                )

                print(
                    f"[WEB_ATTACK] "
                    f"PCAP saved -> "
                    f"{capture_file}"
                )

        # =====================================================
        # BRUTE FORCE
        # =====================================================

        else:

            attacker = net.get("attacker")
            monitor = net.get("monitor")

            if not experiment_id:
                experiment_id = "BF_TEST"

            if bf_profile not in {
                "slow",
                "medium",
                "burst"
            }:

                raise ValueError(
                    "bf_profile must be one of: "
                    "slow, medium, burst"
                )

            capture_dir = (
                "/home/ayush/zaso-dataset/"
                "captures/brute_force"
            )

            metadata_dir = (
                "/home/ayush/zaso-dataset/"
                "metadata"
            )

            os.makedirs(
                capture_dir,
                exist_ok=True
            )

            os.makedirs(
                metadata_dir,
                exist_ok=True
            )

            capture_file = (
                f"{capture_dir}/"
                f"{experiment_id}.pcap"
            )

            metadata_file = (
                f"{metadata_dir}/"
                "experiments.csv"
            )

            target = "10.10.20.50"
            username = "zaso_user"

            print(
                "\n========================================"
            )

            print(
                "       BRUTE FORCE DATA COLLECTION"
            )

            print(
                "========================================"
            )

            print(
                f"Experiment: "
                f"{experiment_id}"
            )

            print(
                f"Profile:    "
                f"{bf_profile}"
            )

            print(
                f"Duration:   "
                f"{duration} seconds"
            )

            print(
                f"Target:     "
                f"{target}:22"
            )

            print(
                f"User:       "
                f"{username}"
            )

            print(
                f"PCAP:       "
                f"{capture_file}"
            )

            print(
                "========================================\n"
            )

            attacker.cmd(
                f"rm -f {capture_file}"
            )

            monitor.cmd(
                f"tcpdump -ni monitor-eth4 "
                f"-s 0 -w {capture_file} "
                f"host {target} "
                f"and tcp port 22 "
                f">/tmp/{experiment_id}_tcpdump.log "
                f"2>&1 &"
            )

            time.sleep(1)

            wrong_passwords = [
                "wrong_password_01",
                "password123",
                "admin123",
                "letmein",
                "qwerty123",
                "ZasoWrongPass!",
                "welcome123",
                "test12345",
                "incorrect_password",
                "wrongpass2026",
                "not_the_password",
                "bad_password_01",
            ]

            experiment_start = time.time()

            experiment_start_iso = time.strftime(
                "%Y-%m-%dT%H:%M:%S",
                time.localtime(
                    experiment_start
                )
            )

            attempt = 0
            burst_count = 0

            try:

                while (
                    time.time()
                    - experiment_start
                    < duration
                ):

                    if bf_profile == "slow":
                        burst_size = random.randint(
                            1, 2
                        )

                    elif bf_profile == "burst":
                        burst_size = random.randint(
                            4, 6
                        )

                    else:
                        burst_size = random.randint(
                            2, 4
                        )

                    burst_count += 1

                    print(
                        f"[BRUTE_FORCE] "
                        f"Burst {burst_count}: "
                        f"{burst_size} attempt(s)"
                    )

                    for _ in range(
                        burst_size
                    ):

                        if (
                            time.time()
                            - experiment_start
                            >= duration
                        ):
                            break

                        password = random.choice(
                            wrong_passwords
                        )

                        attempt += 1

                        print(
                            f"[BRUTE_FORCE] "
                            f"Attempt {attempt}: "
                            f"{username}@{target}"
                        )

                        command = (
                            f"sshpass -p "
                            f"'{password}' "
                            f"ssh "
                            f"-o "
                            f"StrictHostKeyChecking=no "
                            f"-o "
                            f"UserKnownHostsFile=/dev/null "
                            f"-o ConnectTimeout=3 "
                            f"-o ConnectionAttempts=1 "
                            f"-o NumberOfPasswordPrompts=1 "
                            f"{username}@{target} exit"
                        )

                        attacker.cmd(
                            command
                            + " >/dev/null 2>&1"
                        )

                        if bf_profile == "slow":

                            time.sleep(
                                random.uniform(
                                    1.0,
                                    2.5
                                )
                            )

                        elif bf_profile == "burst":

                            time.sleep(
                                random.uniform(
                                    0.2,
                                    0.7
                                )
                            )

                        else:

                            time.sleep(
                                random.uniform(
                                    0.5,
                                    1.3
                                )
                            )

                    if bf_profile == "slow":

                        pause = random.uniform(
                            4.0,
                            8.0
                        )

                    elif bf_profile == "burst":

                        pause = random.uniform(
                            1.0,
                            2.5
                        )

                    else:

                        pause = random.uniform(
                            1.5,
                            3.5
                        )

                    print(
                        f"[BRUTE_FORCE] "
                        f"Waiting {pause:.1f}s "
                        f"before next burst..."
                    )

                    time.sleep(pause)

            except KeyboardInterrupt:

                print(
                    "\n[BRUTE_FORCE] "
                    "Experiment interrupted "
                    "by user."
                )

            finally:

                experiment_end = time.time()

                experiment_end_iso = time.strftime(
                    "%Y-%m-%dT%H:%M:%S",
                    time.localtime(
                        experiment_end
                    )
                )

                elapsed = int(
                    experiment_end
                    - experiment_start
                )

                attacker.cmd(
                    "pkill sshpass "
                    ">/dev/null 2>&1"
                )

                monitor.cmd(
                    "pkill tcpdump "
                    ">/dev/null 2>&1"
                )

                time.sleep(1)

                metadata_fields = [
                    "Experiment_ID",
                    "Start_Time",
                    "End_Time",
                    "Source",
                    "Destination",
                    "Destination_Port",
                    "Activity",
                    "Label",
                    "Attack_Type",
                    "PCAP_File",
                    "Duration_Seconds",
                    "Attempts",
                    "Bursts",
                    "Profile",
                ]

                metadata_row = {
                    "Experiment_ID":
                        experiment_id,

                    "Start_Time":
                        experiment_start_iso,

                    "End_Time":
                        experiment_end_iso,

                    "Source":
                        "10.10.50.10",

                    "Destination":
                        target,

                    "Destination_Port":
                        22,

                    "Activity":
                        "SSH password "
                        "authentication attempts",

                    "Label":
                        "MALICIOUS",

                    "Attack_Type":
                        "BRUTE_FORCE",

                    "PCAP_File":
                        capture_file,

                    "Duration_Seconds":
                        elapsed,

                    "Attempts":
                        attempt,

                    "Bursts":
                        burst_count,

                    "Profile":
                        bf_profile,
                }

                import csv

                metadata_exists = (
                    os.path.exists(
                        metadata_file
                    )
                )

                with open(
                    metadata_file,
                    "a",
                    newline=""
                ) as f:

                    writer = csv.DictWriter(
                        f,
                        fieldnames=metadata_fields
                    )

                    if not metadata_exists:
                        writer.writeheader()

                    writer.writerow(
                        metadata_row
                    )

                print(
                    "\n========================================"
                )

                print(
                    "       BRUTE FORCE GENERATION DONE"
                )

                print(
                    "========================================"
                )

                print(
                    f"Experiment:   "
                    f"{experiment_id}"
                )

                print(
                    f"Elapsed time: "
                    f"{elapsed} seconds"
                )

                print(
                    f"Attempts:     "
                    f"{attempt}"
                )

                print(
                    f"Bursts:       "
                    f"{burst_count}"
                )

                print(
                    "========================================"
                )

                print(
                    f"[BRUTE_FORCE] "
                    f"Metadata saved -> "
                    f"{metadata_file}"
                )

                print(
                    f"[BRUTE_FORCE] "
                    f"PCAP saved -> "
                    f"{capture_file}"
                )

        # =====================================================
        # STOP AUTOMATED CAPTURES
        # =====================================================

        info(
            f"*** Stopping "
            f"{capture_type.upper()} captures\n"
        )

        for process in capture_processes:

            try:

                process.send_signal(
                    signal.SIGINT
                )

                process.wait(
                    timeout=5
                )

            except Exception:

                try:

                    process.terminate()

                    process.wait(
                        timeout=2
                    )

                except Exception:
                    pass

        original_user = os.environ.get(
            "SUDO_USER"
        )

        if original_user:

            subprocess.run(
                [
                    "chown",
                    "-R",
                    f"{original_user}:"
                    f"{original_user}",
                    capture_dir,
                ],
                check=False,
            )

        info(
            f"*** "
            f"{capture_type.upper()} "
            f"PCAP capture completed\n"
        )

        info(
            f"*** Files saved in: "
            f"{capture_dir}\n"
        )

        net.stop()

        return

    # =========================================================
    # INFORMATION
    # =========================================================

    info("\n")

    info(
        "*** ========================================\n"
    )

    info(
        "*** NETWORK STARTED SUCCESSFULLY\n"
    )

    info(
        "*** ========================================\n"
    )

    info("\n*** Network segments:\n")

    info(
        "    Users       : "
        "10.10.10.0/24\n"
    )

    info(
        "    Servers     : "
        "10.10.20.0/24\n"
    )

    info(
        "    DMZ         : "
        "10.10.30.0/24\n"
    )

    info(
        "    Management  : "
        "10.10.40.0/24\n"
    )

    info(
        "    Attacker    : "
        "10.10.50.0/24\n"
    )

    info("\n*** Router interfaces:\n")

    info(
        "    r1-eth0 : "
        "10.10.10.1/24  [USERS]\n"
    )

    info(
        "    r1-eth1 : "
        "10.10.20.1/24  [SERVERS]\n"
    )

    info(
        "    r1-eth2 : "
        "10.10.30.1/24  [DMZ]\n"
    )

    info(
        "    r1-eth3 : "
        "10.10.40.1/24  [MANAGEMENT]\n"
    )

    info(
        "    r1-eth4 : "
        "10.10.50.1/24  [ATTACK]\n"
    )

    info("\n*** Internal services:\n")

    info(
        "    web        : "
        "10.10.20.10:80\n"
    )

    info(
        "    db         : "
        "10.10.20.20\n"
    )

    info(
        "    dns        : "
        "10.10.20.30:53\n"
    )

    info(
        "    fileserver : "
        "10.10.20.40:8000\n"
    )

    info(
        "    sshserver  : "
        "10.10.20.50:22\n"
    )

    info("\n*** DMZ services:\n")

    info(
        "    publicweb  : "
        "10.10.30.10:80\n"
    )

    info(
        "    api        : "
        "10.10.30.20:8080\n"
    )

    info("\n*** Monitoring:\n")

    info(
        "    monitor-eth0 : MANAGEMENT\n"
    )

    info(
        "    monitor-eth1 : USERS CAPTURE\n"
    )

    info(
        "    monitor-eth2 : SERVERS CAPTURE\n"
    )

    info(
        "    monitor-eth3 : DMZ CAPTURE\n"
    )

    info(
        "    monitor-eth4 : ATTACK CAPTURE\n"
    )

    info("\n*** Capture architecture:\n")

    info(
        "    s2 -> monitor-eth1\n"
    )

    info(
        "    s3 -> monitor-eth2\n"
    )

    info(
        "    s4 -> monitor-eth3\n"
    )

    info(
        "    s5 -> monitor-eth4\n"
    )

    info("\n*** Useful commands:\n")

    info("    nodes\n")
    info("    net\n")
    info("    r1 ip addr\n")
    info("    r1 ip route\n")
    info("    monitor ip addr\n")
    info("    monitor ip link\n")

    info(
        "    s2 ovs-vsctl get "
        "Bridge s2 mirrors\n"
    )

    info(
        "    s3 ovs-vsctl get "
        "Bridge s3 mirrors\n"
    )

    info(
        "    s4 ovs-vsctl get "
        "Bridge s4 mirrors\n"
    )

    info(
        "    s5 ovs-vsctl get "
        "Bridge s5 mirrors\n"
    )

    info("\n*** Service test commands:\n")

    info(
        "    pc1 curl -I "
        "http://10.10.20.10\n"
    )

    info(
        "    pc1 curl -I "
        "http://10.10.30.10\n"
    )

    info(
        "    pc1 curl -I "
        "http://10.10.30.20:8080\n"
    )

    info(
        "    pc1 curl -I "
        "http://10.10.20.40:8000\n"
    )

    info(
        "    dns nslookup "
        "internal.local "
        "10.10.20.30\n"
    )

    info(
        "    pc1 ssh "
        "10.10.20.50\n"
    )

    info("\n")

    # =========================================================
    # MININET CLI
    # =========================================================

    CLI(net)

    # =========================================================
    # STOP NETWORK
    # =========================================================

    info("*** Stopping network\n")

    net.stop()


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="ZASO enterprise Mininet topology"
    )

    parser.add_argument(
        "--benign",
        action="store_true",
        help=(
            "capture a clean automated "
            "BENIGN dataset and exit"
        ),
    )

    parser.add_argument(
        "--recon",
        action="store_true",
        help=(
            "capture an automated "
            "RECONNAISSANCE dataset and exit"
        ),
    )

    parser.add_argument(
        "--bruteforce",
        action="store_true",
        help=(
            "capture an automated "
            "BRUTE_FORCE dataset and exit"
        ),
    )

    parser.add_argument(
        "--dos",
        action="store_true",
        help=(
            "capture an automated "
            "DoS dataset and exit"
        ),
    )

    parser.add_argument(
        "--web-attack",
        action="store_true",
        help=(
            "capture an automated "
            "WEB_ATTACK dataset and exit"
        ),
    )

    parser.add_argument(
        "--lateral-movement",
        action="store_true",
        help=(
            "capture an automated "
            "LATERAL_MOVEMENT dataset "
            "and exit"
        ),
    )

    parser.add_argument(
        "--bf-profile",
        choices=[
            "slow",
            "medium",
            "burst"
        ],
        default="medium",
        help=(
            "Brute-force timing profile: "
            "slow, medium, or burst"
        ),
    )

    parser.add_argument(
        "--experiment-id",
        type=str,
        default=None,
        help=(
            "Experiment identifier, "
            "e.g. BF_001 or LAT_004"
        ),
    )

    parser.add_argument(
        "--duration",
        type=int,
        default=300,
        help=(
            "Dataset capture duration "
            "in seconds "
            "(default: 300)"
        ),
    )

    args = parser.parse_args()

    if args.duration <= 0:
        parser.error(
            "--duration must be greater than 0"
        )

    setLogLevel("info")

    selected_modes = sum(
        [
            args.benign,
            args.recon,
            args.bruteforce,
            args.dos,
            args.web_attack,
            args.lateral_movement,
        ]
    )

    if selected_modes > 1:

        parser.error(
            "Only one dataset capture mode "
            "can be used at a time: "
            "--benign, --recon, --bruteforce, "
            "--dos, --web-attack, "
            "--lateral-movement"
        )

    try:

        create_network(
            run_benign=args.benign,
            run_recon=args.recon,
            run_bruteforce=args.bruteforce,
            run_dos=args.dos,
            run_web_attack=args.web_attack,
            run_lateral_movement=args.lateral_movement,
            duration=args.duration,
            experiment_id=args.experiment_id,
            bf_profile=args.bf_profile,
        )

    except KeyboardInterrupt:

        info(
            "\n*** Interrupted by user\n"
        )
