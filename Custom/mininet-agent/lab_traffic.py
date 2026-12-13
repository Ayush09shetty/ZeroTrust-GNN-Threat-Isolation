"""Generate traffic inside an existing Mininet net; never build/stop a network."""
import ipaddress
import math
import random
import shutil
import subprocess
import time

DOS_PROFILES = {'low': .20, 'medium': .05, 'high': .01}
BRUTE_PROFILES = {
    'slow': ((1, 2), (1., 2.5), (4., 8.)),
    'medium': ((2, 4), (.5, 1.3), (1.5, 3.5)),
    'burst': ((4, 6), (.2, .7), (1., 2.5)),
}
# Deliberately incorrect lab passwords, as in the original generator.
WRONG_PASSWORDS = ['wrong_password_01', 'password123', 'admin123', 'letmein',
                   'qwerty123', 'ZasoWrongPass!', 'welcome123', 'test12345',
                   'incorrect_password', 'wrongpass2026', 'not_the_password', 'bad_password_01']


def _prepare(net, target, duration):
    duration = float(duration)
    if not math.isfinite(duration) or duration <= 0:
        raise ValueError('duration must be a positive finite number of seconds')
    address = str(ipaddress.IPv4Address(target))
    matches = [host for host in net.hosts if any(i.IP() == address for i in host.intfList())]
    if len(matches) != 1:
        raise ValueError('Target must be exactly one host in the running Mininet network')
    attacker = net.get('attacker')
    if attacker not in net.hosts or not getattr(attacker, 'inNamespace', False):
        raise ValueError('An attacker host in its own Mininet namespace is required')
    if attacker is matches[0]:
        raise ValueError('Target must differ from attacker')
    return attacker, address, duration


def _stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def dos(net, profile='low', duration=60, target='10.10.20.10'):
    """Original bounded ICMP-rate profiles: low=5/s, medium=20/s, high=100/s."""
    if profile not in DOS_PROFILES:
        raise ValueError('profile must be low, medium, or high')
    if not shutil.which('ping'):
        raise RuntimeError('ping is not installed')
    attacker, address, duration = _prepare(net, target, duration)
    process = None
    print(f'[DOS] {attacker.name} -> {address}; profile={profile}; duration={duration:g}s')
    try:
        process = attacker.popen(['ping', '-n', '-i', str(DOS_PROFILES[profile]), '-w', str(math.ceil(duration)), address], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            process.wait(timeout=duration+2)
        except subprocess.TimeoutExpired:
            raise RuntimeError('ping exceeded its deadline')
        if process.returncode not in (0, 1):
            raise RuntimeError(f'ping failed with exit status {process.returncode}')
    except KeyboardInterrupt:
        print('[DOS] Interrupted')
    finally:
        _stop(process)
    print('[DOS] Done; existing Mininet network remains running')


def brute_force(net, profile='medium', duration=60, target='10.10.20.50'):
    """Original lab SSH wrong-password bursts, without PCAP/metadata writes."""
    if profile not in BRUTE_PROFILES:
        raise ValueError('profile must be slow, medium, or burst')
    if not shutil.which('sshpass') or not shutil.which('ssh'):
        raise RuntimeError('sshpass and ssh must be installed in the VM')
    attacker, address, duration = _prepare(net, target, duration)
    burst_range, delay_range, pause_range = BRUTE_PROFILES[profile]
    deadline = time.monotonic()+duration
    attempts = 0
    process = None
    def pause(bounds):
        time.sleep(min(random.uniform(*bounds), max(0., deadline-time.monotonic())))
    print(f'[BRUTE_FORCE] {attacker.name} -> zaso_user@{address}; profile={profile}; duration={duration:g}s')
    try:
        while time.monotonic() < deadline:
            for _ in range(random.randint(*burst_range)):
                remaining = deadline-time.monotonic()
                if remaining <= 0:
                    break
                attempts += 1
                print(f'[BRUTE_FORCE] Attempt {attempts}')
                process = attacker.popen(['sshpass', '-p', random.choice(WRONG_PASSWORDS), 'ssh',
                    '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
                    '-o', 'ConnectTimeout=3', '-o', 'ConnectionAttempts=1',
                    '-o', 'NumberOfPasswordPrompts=1', 'zaso_user@'+address, 'exit'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    process.wait(timeout=min(8., remaining))
                except subprocess.TimeoutExpired:
                    _stop(process)
                # Authentication failure is expected for these wrong passwords.
                if process.returncode in (127, 255) and attempts == 1:
                    print('[BRUTE_FORCE] SSH connection failed; check server reachability if this persists')
                pause(delay_range)
            pause(pause_range)
    except KeyboardInterrupt:
        print('[BRUTE_FORCE] Interrupted')
    finally:
        _stop(process)
    print(f'[BRUTE_FORCE] Done: {attempts} attempts; existing Mininet network remains running')
