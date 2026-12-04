from mininet.net import Mininet
from mininet.node import OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel


def create_network():
    net = Mininet(
        switch=OVSSwitch,
        controller=None,
        autoSetMacs=True
    )

    print("*** Adding hosts")

    pc1 = net.addHost(
        "pc1",
        ip="10.0.0.1/24"
    )

    pc2 = net.addHost(
        "pc2",
        ip="10.0.0.2/24"
    )

    server = net.addHost(
        "server",
        ip="10.0.0.10/24"
    )

    print("*** Adding switch")

    switch = net.addSwitch(
        "s1",
        failMode="standalone"
    )

    print("*** Creating links")

    net.addLink(pc1, switch)
    net.addLink(pc2, switch)
    net.addLink(server, switch)

    print("*** Starting network")

    net.start()

    print("*** Network started")
    print("*** Hosts:")
    print("    PC1     : 10.0.0.1")
    print("    PC2     : 10.0.0.2")
    print("    Server  : 10.0.0.10")

    CLI(net)

    print("*** Stopping network")

    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    create_network()
