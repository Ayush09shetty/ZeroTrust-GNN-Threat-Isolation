"""Agent dependency helper.

Usage:
  python requirement.py                # print required packages
  python requirement.py --install      # install required packages
"""

from __future__ import annotations

import subprocess
import sys

REQUIRED_PACKAGES = [
    "requests>=2.31.0",
    "scapy>=2.5.0",
    "python-nmap>=0.7.1",
    "customtkinter>=5.2.0",
    "Pillow>=10.0.0",
]


def print_requirements() -> None:
    for pkg in REQUIRED_PACKAGES:
        print(pkg)


def install_requirements() -> int:
    cmd = [sys.executable, "-m", "pip", "install", *REQUIRED_PACKAGES]
    completed = subprocess.run(cmd, check=False)
    return completed.returncode


if __name__ == "__main__":
    if "--install" in sys.argv:
        raise SystemExit(install_requirements())

    print_requirements()
