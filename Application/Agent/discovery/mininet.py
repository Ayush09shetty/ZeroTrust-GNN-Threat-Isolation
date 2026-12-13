"""Mininet-only discovery and authenticated live refresh."""
import fcntl
import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from pathlib import Path
import requests
from utils.logger import agent_logger

REFRESH_ACTIONS = {'refresh_topology', 'topology_refresh', 'refresh'}


def signature(value, key):
    return hmac.new(key.encode(), json.dumps(value, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def atomic(path, value):
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    temporary.write_text(json.dumps(value))
    os.replace(temporary, path)


class MininetScanner:
    def __init__(self, api_client):
        self.api_client = api_client
        self.path = Path(api_client.config.get('mininet_topology_file') or Path(__file__).resolve().parents[1] / 'topology.json')
        self.stop_event = threading.Event()
        self.thread = None
        self.mutex = threading.Lock()
        self.last_error = ''

    def _post(self, endpoint, payload):
        api = self.api_client
        if not api.token and not api.authenticate():
            raise RuntimeError('Backend authentication failed')
        response = requests.post(f'{api.base_url}/api/network/{endpoint}', json=payload, headers=api._get_headers(), timeout=15)
        if response.status_code == 401 and api.authenticate():
            response = requests.post(f'{api.base_url}/api/network/{endpoint}', json=payload, headers=api._get_headers(), timeout=15)
        response.raise_for_status()
        if response.status_code != 201:
            raise RuntimeError(f"Snapshot endpoint returned HTTP {response.status_code}; expected 201")
        return response.json()

    def _live_request(self, request_id, action="snapshot", ip=None):
        api = self.api_client
        if not api.api_key:
            raise ValueError('Configure the agent API key before starting the Mininet exporter')
        request = {'id': request_id, 'time': time.time(), 'action': action}
        if ip is not None:
            request['ip'] = ip
        atomic(self.path.with_suffix('.request.json'), {'payload': request, 'signature': signature(request, api.api_key)})
        deadline = time.monotonic() + (90 if action != "snapshot" else 12)
        while time.monotonic() < deadline and not self.stop_event.wait(.1):
            try:
                reply = json.loads(self.path.with_suffix('.reply.json').read_text())
            except (FileNotFoundError, json.JSONDecodeError):
                continue
            payload = reply['payload']
            if payload.get('id') != request_id:
                continue
            if not hmac.compare_digest(reply.get('signature', ''), signature(payload, api.api_key)):
                raise RuntimeError('Invalid Mininet exporter response signature')
            if not payload.get('success'):
                raise RuntimeError(payload.get('error', 'Mininet enumeration failed'))
            return payload
        raise RuntimeError('Live Mininet executor did not reply; reload mininet_export.start(net) in the existing mininet> session')

    def _live_snapshot(self, request_id):
        return self._live_request(request_id)['snapshot']

    def _publish(self, data, refresh_request_id=None):
        exported_ids = {node['id'] for node in data['nodes']}
        if data.get('source') != 'mininet' or len(exported_ids) != len(data['nodes']):
            raise ValueError('Invalid Mininet snapshot')
        # Exporter IDs remain namespaced locally; the snapshot API uses names.
        ids = {value: value.removeprefix('mininet:') for value in exported_ids}
        if len(set(ids.values())) != len(ids):
            raise ValueError('Snapshot node IDs collide')
        nodes = [{'id': ids[node['id']], 'name': node.get('name', node['id']),
                  'address': node.get('ip') or '', 'type': node['type']} for node in data['nodes']]
        if any(link['source'] not in ids or link['target'] not in ids for link in data['links']):
            raise ValueError('Link endpoints do not match exported node IDs')
        links = [{'source': ids[link['source']], 'target': ids[link['target']]} for link in data['links']]
        payload = {'nodes': nodes, 'links': links}
        if refresh_request_id is not None:
            payload['refresh_request_id'] = refresh_request_id
        result = self._post('topology/snapshot', payload)
        if result.get('source') != 'mininet' or result.get('nodes') != len(nodes) or result.get('links') != len(links):
            raise RuntimeError(f'Snapshot response mismatch: expected source=mininet, nodes={len(nodes)}, links={len(links)}; received {result}')
        agent_logger.info(f'Published Mininet snapshot (HTTP 201): {len(nodes)} nodes, {len(links)} links to {self.api_client.base_url}')
        return nodes

    def scan(self, command_id=None, refresh_request_id=None):
        if not self.mutex.acquire(blocking=False):
            self.last_error = 'Topology publication already in progress'
            return None
        try:
            with self.path.with_suffix('.publish.lock').open('a') as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise RuntimeError('Another agent is publishing Mininet topology')
                state_path = self.path.with_suffix('.commands.json')
                try:
                    completed = json.loads(state_path.read_text())
                except FileNotFoundError:
                    completed = {}
                identity = f'topology-snapshot-v1:{self.api_client.base_url}:{command_id}:{refresh_request_id}' if command_id is not None else None
                if identity in completed:
                    return completed[identity]
                data = self._live_snapshot('command:' + hashlib.sha256(identity.encode()).hexdigest() if identity else uuid.uuid4().hex)
                nodes = self._publish(data, refresh_request_id)
                if identity:
                    completed[identity] = nodes
                    atomic(state_path, completed)
                self.last_error = ''
                return nodes
        except Exception as error:
            self.last_error = str(error)
            agent_logger.error(f'Mininet discovery failed: {error}')
            return None
        finally:
            self.mutex.release()

    def _endpoint_command(self, command):
        import ipaddress
        command_id, action, value = command.get('id'), command.get('action'), command.get('ip')
        success = False
        try:
            if type(command_id) is not int or command_id < 0:
                raise ValueError('Command ID must be a nonnegative integer')
            value = str(ipaddress.ip_address(value))
            # Shared with discovery so the single authenticated request/reply
            # slot cannot be overwritten by periodic/manual topology requests.
            with self.mutex:
                with self.path.with_suffix('.publish.lock').open('a') as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    state_path = self.path.with_suffix('.endpoint-commands.json')
                    try:
                        done = json.loads(state_path.read_text())
                    except FileNotFoundError:
                        done = {}
                    identity = f'{self.api_client.base_url}:{command_id}'
                    description = {'action': action, 'ip': value}
                    if identity in done:
                        if done[identity] != description:
                            raise ValueError('Command ID was reused with a different endpoint/action')
                    else:
                        request_id = 'endpoint:' + hashlib.sha256((identity + json.dumps(description, sort_keys=True)).encode()).hexdigest()
                        reply = self._live_request(request_id, action, value)
                        result = reply.get('result', {})
                        if result.get('verified') is not True or result.get('ip') != value or result.get('action') != action:
                            raise RuntimeError('Mininet executor did not verify the requested operation')
                        done[identity] = description
                        atomic(state_path, done)
                    success = True
        except Exception as error:
            # IP is log data only. JSON quoting prevents embedded line breaks.
            agent_logger.error(f'Mininet command id={command_id!r} action={action} ip={json.dumps(value)} success=False reason={error}')
        if success:
            agent_logger.info(f'Mininet command id={command_id} action={action} ip={value} success=True')
        if type(command_id) is int and not self.api_client.complete_command(command_id, completed=success):
            agent_logger.error(f'Mininet command id={command_id} action={action} ip={json.dumps(value)} completion acknowledgement failed')
        return True

    def process_command(self, command):
        if command.get('action') in {'isolate', 'release'}:
            return self._endpoint_command(command)
        if command.get('action') not in REFRESH_ACTIONS:
            return False
        command_id = command.get('id')
        if command_id is None:
            agent_logger.error('Refresh command missing ID')
            return True
        result = self.scan(command_id, command.get('refresh_request_id', command_id))
        # Failure is reported through the host's existing completion contract;
        # this backend requeues completed=False requests for retry.
        self.api_client.complete_command(command_id, completed=result is not None)
        return True

    def start_periodic_scan(self, interval=15, poll_commands=False):
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        def loop():
            next_scan = 0
            while not self.stop_event.is_set():
                if poll_commands:
                    for command in self.api_client.fetch_commands():
                        self.process_command(command)
                if time.monotonic() >= next_scan:
                    self.scan()
                    next_scan = time.monotonic() + interval
                self.stop_event.wait(3)
        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    def stop_periodic_scan(self):
        self.stop_event.set()
