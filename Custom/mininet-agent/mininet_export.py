"""Call start(net) from Mininet's CLI to export the actual running topology."""
import json
import os
import threading
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parent / "topology.json"

def snapshot(net):
    switches = set(net.switches)
    nodes = []
    for node in list(net.hosts) + list(net.switches) + list(net.controllers):
        ips = sorted({i.IP() for i in node.intfList() if i.IP()})
        kind = "switch" if node in switches else ("router" if node.name.startswith("r") else ("server" if node.name in {"web", "db", "dns", "fileserver", "sshserver", "publicweb", "api"} else "pc"))
        nodes.append({"id": "mininet:" + node.name, "name": node.name, "hostname": node.name, "type": kind, "ip": ips[0] if ips else None, "ips": ips})
    links = [{"id": str(link.intf1) + "--" + str(link.intf2), "source": "mininet:" + link.intf1.node.name, "target": "mininet:" + link.intf2.node.name, "source_interface": str(link.intf1), "target_interface": str(link.intf2)} for link in net.links]
    return {"source": "mininet", "nodes": nodes, "links": links}

_stop = globals().get("_stop")
_worker = globals().get("_worker")


def _signature(value, key):
    import hashlib
    import hmac
    return hmac.new(key.encode(), json.dumps(value, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def _atomic(path, value):
    import uuid
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    temporary.write_text(json.dumps(value))
    os.replace(temporary, path)


def start(net, path=None, interval=5):
    """Register the live net object; authenticated requests enumerate it afresh."""
    global _stop, _worker
    import fcntl
    import hmac
    import time
    config = json.loads((DEFAULT_PATH.parent / 'config.json').read_text())
    key = os.environ.get('MININET_AGENT_API_KEY', config.get('api_key', ''))
    if not key:
        raise ValueError('Configure the API key in the existing VM config first')
    if _stop is not None:
        _stop.set()
        if _worker:
            _worker.join(timeout=3)
            if _worker.is_alive():
                raise RuntimeError('Previous Mininet exporter is still stopping')
    destination = Path(path or config.get('mininet_topology_file') or DEFAULT_PATH)
    # Only one process may serve this topology. The lock is held for its lifetime.
    lock = destination.with_suffix('.export.lock').open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise RuntimeError('A Mininet exporter already owns this topology path')
    stop = _stop = threading.Event()
    _atomic(destination, snapshot(net))
    def loop():
        isolation_executor = None
        seen = {}
        last_request = None
        next_export = time.monotonic() + interval
        try:
            while not stop.wait(.1):
                try:
                    envelope = json.loads(destination.with_suffix('.request.json').read_text())
                    request = envelope['payload']
                    marker = (request.get('id'), request.get('time'))
                    if marker != last_request:
                        last_request = marker
                        if not hmac.compare_digest(envelope.get('signature', ''), _signature(request, key)):
                            continue
                        if abs(time.time() - request.get('time', 0)) > 30 or request.get('action') not in {'snapshot', 'isolate', 'release'}:
                            continue
                        identity = request['id']
                        if identity in seen:
                            reply = seen[identity]
                        else:
                            try:
                                if request['action'] == 'snapshot':
                                    data = snapshot(net)
                                    _atomic(destination, data)
                                    reply = {'id': identity, 'success': True, 'snapshot': data}
                                else:
                                    if isolation_executor is None:
                                        from importlib import reload
                                        import mininet_isolation
                                        isolation_executor = reload(mininet_isolation).EndpointIsolation(net)
                                    result = isolation_executor.execute(request['action'], request.get('ip'))
                                    reply = {'id': identity, 'success': True, 'result': result}
                            except Exception as error:
                                reply = {'id': identity, 'success': False, 'error': str(error)}
                            if reply['success']:
                                seen[identity] = reply
                            if len(seen) > 1000:
                                seen.pop(next(iter(seen)))
                        _atomic(destination.with_suffix('.reply.json'), {'payload': reply, 'signature': _signature(reply, key)})
                except (FileNotFoundError, ValueError, KeyError, TypeError):
                    pass
                if time.monotonic() >= next_export:
                    try:
                        _atomic(destination, snapshot(net))
                    except Exception:
                        pass
                    next_export = time.monotonic() + interval
        finally:
            lock.close()
    _worker = threading.Thread(target=loop, daemon=True)
    _worker.start()
    return str(destination)
