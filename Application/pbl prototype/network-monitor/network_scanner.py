import subprocess
import socket
import re

def get_device_type(ip, hostname):
    hostname_lower = hostname.lower()
    if ip.endswith('.1') or ip.endswith('.254'):
        return 'Router/Gateway'
    elif any(term in hostname_lower for term in ['phone', 'mobile', 'android', 'iphone', 'ipad']):
        return 'Mobile Device'
    elif any(term in hostname_lower for term in ['pc', 'desktop', 'laptop', 'mac', 'windows']):
        return 'Computer'
    elif hostname != "Unknown":
        return 'Connected Device'
    else:
        return 'Unknown Device'

def scan_network():
    print("Scanning network...")
    try:
        # Run arp -a command
        result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
        output = result.stdout
        
        # Regex to extract IPs and MACs
        ip_pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
        mac_pattern = re.compile(r'([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})', re.IGNORECASE)
        
        devices = []
        seen_ips = set()
        
        for line in output.split('\n'):
            ip_match = ip_pattern.search(line)
            mac_match = mac_pattern.search(line)
            
            if ip_match and mac_match:
                ip = ip_match.group(1)
                
                # Deduplicate and ignore multicast/broadcast (>=224)
                if ip in seen_ips:
                    continue
                    
                first_octet = int(ip.split('.')[0])
                if first_octet >= 224:
                    continue
                    
                seen_ips.add(ip)
                
                # Attempt hostname resolution (timeout might be an issue, but we'll try)
                # On Windows this might take a second per unknown IP, let's just attempt it
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except socket.herror:
                    hostname = "Unknown"
                    
                device_type = get_device_type(ip, hostname)
                
                devices.append({
                    'ip': ip,
                    'type': device_type,
                    'hostname': hostname
                })
                
        print("\n--- Network Devices Found ---")
        for i, device in enumerate(devices, 1):
            name_str = f" ({device['hostname']})" if device['hostname'] != "Unknown" else ""
            print(f"Device {i}: {device['ip']} - {device['type']}{name_str}")
            
    except Exception as e:
        print(f"Error scanning network: {e}")

if __name__ == "__main__":
    scan_network()
