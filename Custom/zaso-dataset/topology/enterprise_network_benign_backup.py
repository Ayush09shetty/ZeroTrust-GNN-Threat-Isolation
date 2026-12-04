import argparse
import os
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


def create_network(run_benign=False, benign_duration=300):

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
    # OPTIONAL BENIGN DATASET CAPTURE
    # =========================================================

    capture_processes = []

    if run_benign:
        info("*** Starting automated BENIGN capture\n")

        capture_dir = "/home/ayush/zaso-dataset/captures/benign"
        os.makedirs(capture_dir, exist_ok=True)

        capture_map = {
            "monitor-eth1": "users_benign.pcap",
            "monitor-eth2": "servers_benign.pcap",
            "monitor-eth3": "dmz_benign.pcap",
            "monitor-eth4": "attack_benign.pcap",
        }

        for interface, filename in capture_map.items():
            output_file = os.path.join(capture_dir, filename)

            try:
                os.remove(output_file)
            except FileNotFoundError:
                pass

            process = monitor.popen(
                [
                    "tcpdump",
                    "-i", interface,
                    "-nn",
                    "-U",
                    "-w", output_file,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            capture_processes.append(process)
            info(f"    Capturing {interface} -> {output_file}\n")

        time.sleep(2)

        sys.path.insert(0, "/home/ayush/zaso-dataset/traffic")
        from benign_traffic import generate_benign_traffic

        info(
            f"*** Generating BENIGN traffic for "
            f"{benign_duration} seconds\n"
        )
        generate_benign_traffic(net, duration=benign_duration)

        info("*** Stopping BENIGN captures\n")

        for process in capture_processes:
            try:
                process.send_signal(signal.SIGINT)
                process.wait(timeout=5)
            except Exception:
                try:
                    process.terminate()
                    process.wait(timeout=2)
                except Exception:
                    pass

        original_user = os.environ.get("SUDO_USER")
        if original_user:
            subprocess.run(
                [
                    "chown",
                    "-R",
                    f"{original_user}:{original_user}",
                    capture_dir,
                ],
                check=False,
            )

        info("*** BENIGN PCAP capture completed\n")
        info(f"*** Files saved in: {capture_dir}\n")

        net.stop()
        return

    # =========================================================
    # INFORMATION
    # =========================================================

    info("\n")
    info("*** ========================================\n")
    info("*** NETWORK STARTED SUCCESSFULLY\n")
    info("*** ========================================\n")

    info("\n*** Network segments:\n")
    info("    Users       : 10.10.10.0/24\n")
    info("    Servers     : 10.10.20.0/24\n")
    info("    DMZ         : 10.10.30.0/24\n")
    info("    Management  : 10.10.40.0/24\n")
    info("    Attacker    : 10.10.50.0/24\n")

    info("\n*** Router interfaces:\n")
    info("    r1-eth0 : 10.10.10.1/24  [USERS]\n")
    info("    r1-eth1 : 10.10.20.1/24  [SERVERS]\n")
    info("    r1-eth2 : 10.10.30.1/24  [DMZ]\n")
    info("    r1-eth3 : 10.10.40.1/24  [MANAGEMENT]\n")
    info("    r1-eth4 : 10.10.50.1/24  [ATTACK]\n")

    info("\n*** Internal services:\n")
    info("    web        : 10.10.20.10:80\n")
    info("    db         : 10.10.20.20\n")
    info("    dns        : 10.10.20.30:53\n")
    info("    fileserver : 10.10.20.40:8000\n")
    info("    sshserver  : 10.10.20.50:22\n")

    info("\n*** DMZ services:\n")
    info("    publicweb  : 10.10.30.10:80\n")
    info("    api        : 10.10.30.20:8080\n")

    info("\n*** Monitoring:\n")
    info("    monitor-eth0 : MANAGEMENT\n")
    info("    monitor-eth1 : USERS CAPTURE\n")
    info("    monitor-eth2 : SERVERS CAPTURE\n")
    info("    monitor-eth3 : DMZ CAPTURE\n")
    info("    monitor-eth4 : ATTACK CAPTURE\n")

    info("\n*** Capture architecture:\n")
    info("    s2 -> monitor-eth1\n")
    info("    s3 -> monitor-eth2\n")
    info("    s4 -> monitor-eth3\n")
    info("    s5 -> monitor-eth4\n")

    info("\n*** Useful commands:\n")
    info("    nodes\n")
    info("    net\n")
    info("    r1 ip addr\n")
    info("    r1 ip route\n")
    info("    monitor ip addr\n")
    info("    monitor ip link\n")
    info("    s2 ovs-vsctl get Bridge s2 mirrors\n")
    info("    s3 ovs-vsctl get Bridge s3 mirrors\n")
    info("    s4 ovs-vsctl get Bridge s4 mirrors\n")
    info("    s5 ovs-vsctl get Bridge s5 mirrors\n")

    info("\n*** Service test commands:\n")
    info("    pc1 curl -I http://10.10.20.10\n")
    info("    pc1 curl -I http://10.10.30.10\n")
    info("    pc1 curl -I http://10.10.30.20:8080\n")
    info("    pc1 curl -I http://10.10.20.40:8000\n")
    info("    dns nslookup internal.local 10.10.20.30\n")
    info("    pc1 ssh 10.10.20.50\n")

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
        help="capture a clean automated BENIGN dataset and exit",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=300,
        help="BENIGN capture duration in seconds (default: 300)",
    )
    args = parser.parse_args()

    if args.duration <= 0:
        parser.error("--duration must be greater than 0")

    setLogLevel("info")

    try:
        create_network(
            run_benign=args.benign,
            benign_duration=args.duration,
        )
    except KeyboardInterrupt:
        info("\n*** Interrupted by user\n")
