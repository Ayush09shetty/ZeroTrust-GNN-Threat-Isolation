import importlib.util
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

export = load('refresh_export', ROOT / 'mininet_export.py')
with patch.dict(sys.modules, {'utils.logger': SimpleNamespace(agent_logger=Mock())}):
    scanner_module = load('refresh_scanner', ROOT / 'discovery/mininet.py')

class RefreshTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / 'topology.json'
        self.api = SimpleNamespace(config={'mininet_topology_file': str(self.path)}, api_key='test-only-key', base_url='http://test-host:8000', token='test-token', complete_command=Mock(), _get_headers=lambda: {'Authorization': 'Bearer test-token'})
        self.scanner = scanner_module.MininetScanner(self.api)
        self.original_default = export.DEFAULT_PATH
        export.DEFAULT_PATH = self.path
        (self.path.parent / 'config.json').write_text(json.dumps({'api_key': self.api.api_key}))
        self.net = SimpleNamespace(hosts=[], switches=[], controllers=[], links=[])
        self.enumerations = 0
        def snapshot(net):
            self.enumerations += 1
            return {'source': 'mininet', 'nodes': [{'id': 'mininet:pc1', 'name': 'pc1', 'ip': '10.10.10.11', 'type': 'pc'}, {'id': 'mininet:s2', 'name': 's2', 'type': 'switch'}], 'links': [{'id': 'pc1-eth0--s2-eth1', 'source': 'mininet:pc1', 'target': 'mininet:s2'}]}
        self.snapshot_patch = patch.object(export, 'snapshot', snapshot)
        self.snapshot_patch.start()
        export.start(self.net, self.path, interval=3600)

    def tearDown(self):
        export._stop.set()
        export._worker.join(2)
        self.snapshot_patch.stop()
        export.DEFAULT_PATH = self.original_default
        self.directory.cleanup()

    def response(self, url, **kwargs):
        payload = kwargs['json']
        return SimpleNamespace(status_code=201, raise_for_status=lambda: None, json=lambda: {'source': 'mininet', 'nodes': len(payload['nodes']), 'links': len(payload['links'])})

    def test_live_refresh_posts_exact_links_and_deduplicates_command(self):
        with patch.object(scanner_module.requests, 'post', side_effect=self.response) as post:
            self.assertTrue(self.scanner.process_command({'id': 42, 'action': 'refresh_topology', 'refresh_request_id': 'queued-42'}))
            self.assertEqual(self.enumerations, 2)  # initial export + requested fresh enumeration
            self.assertEqual(post.call_count, 1)
            flow_call = post.call_args_list[0]
            self.assertEqual(flow_call.args[0], 'http://test-host:8000/api/network/topology/snapshot')
            payload = flow_call.kwargs['json']
            self.assertEqual(payload['refresh_request_id'], 'queued-42')
            self.assertEqual(payload['nodes'][0]['id'], 'pc1')
            self.assertEqual(payload['nodes'][0]['address'], '10.10.10.11')
            self.assertEqual(payload['links'], [{'source': 'pc1', 'target': 's2'}])
            self.scanner.process_command({'id': 42, 'action': 'refresh_topology', 'refresh_request_id': 'queued-42'})
            self.assertEqual(post.call_count, 1)
            self.assertEqual(self.enumerations, 2)
            self.api.complete_command.assert_called_with(42, completed=True)
            # Persisted completion also prevents duplication after agent restart.
            scanner_module.MininetScanner(self.api).process_command({'id': 42, 'action': 'refresh_topology', 'refresh_request_id': 'queued-42'})
            self.assertEqual(post.call_count, 1)

    def test_wrong_status_does_not_acknowledge_success(self):
        response = SimpleNamespace(status_code=200, raise_for_status=lambda: None, json=lambda: {'source': 'mininet', 'nodes': 2, 'links': 1})
        with patch.object(scanner_module.requests, 'post', return_value=response):
            self.scanner.process_command({'id': 49, 'action': 'refresh_topology', 'refresh_request_id': 'queued-49'})
        self.api.complete_command.assert_called_with(49, completed=False)

    def test_endpoint_commands_verify_before_ack_and_deduplicate_after_release(self):
        def execute(request_id, action, ip):
            return {'result': {'verified': True, 'ip': ip, 'action': action}}
        isolate = {'id': 101, 'action': 'isolate', 'ip': '10.10.10.11'}
        release = {'id': 102, 'action': 'release', 'ip': '10.10.10.11'}
        with patch.object(self.scanner, '_live_request', side_effect=execute) as request:
            self.scanner.process_command(isolate)
            self.api.complete_command.assert_called_with(101, completed=True)
            self.scanner.process_command(release)
            self.api.complete_command.assert_called_with(102, completed=True)
            self.scanner.process_command(isolate)
            self.assertEqual(request.call_count, 2)  # never re-isolate after release
            restarted = scanner_module.MininetScanner(self.api)
            with patch.object(restarted, '_live_request') as retry:
                restarted.process_command(isolate)
                retry.assert_not_called()

    def test_endpoint_failure_and_unknown_ip_report_false(self):
        with patch.object(self.scanner, '_live_request', side_effect=ValueError('Unknown Mininet IP')):
            self.scanner.process_command({'id': 103, 'action': 'isolate', 'ip': '192.168.1.3'})
        self.api.complete_command.assert_called_with(103, completed=False)
        with patch.object(self.scanner, '_live_request', return_value={'result': {'verified': False}}):
            self.scanner.process_command({'id': 104, 'action': 'release', 'ip': '10.10.10.11'})
        self.api.complete_command.assert_called_with(104, completed=False)

    def test_endpoint_command_id_reuse_rejected(self):
        with patch.object(self.scanner, '_live_request', return_value={'result': {'verified': True, 'action': 'isolate', 'ip': '10.10.10.11'}}) as request:
            self.scanner.process_command({'id': 105, 'action': 'isolate', 'ip': '10.10.10.11'})
            self.scanner.process_command({'id': 105, 'action': 'release', 'ip': '10.10.10.12'})
            self.assertEqual(request.call_count, 1)
        self.api.complete_command.assert_called_with(105, completed=False)

    def test_wrong_signature_is_not_processed(self):
        scanner_module.atomic(self.path.with_suffix('.request.json'), {'payload': {'id': 'forged', 'time': time.time(), 'action': 'snapshot'}, 'signature': 'invalid'})
        time.sleep(.25)
        self.assertEqual(self.enumerations, 1)
        self.assertFalse(self.path.with_suffix('.reply.json').exists())

    def test_partial_acceptance_reports_failure(self):
        response = SimpleNamespace(status_code=201, raise_for_status=lambda: None, json=lambda: {'source': 'mininet', 'nodes': 0, 'links': 0})
        with patch.object(scanner_module.requests, 'post', return_value=response):
            self.scanner.process_command({'id': 43, 'action': 'refresh_topology'})
        self.api.complete_command.assert_called_with(43, completed=False)
        self.assertIn('Snapshot response mismatch', self.scanner.last_error)

    def test_overlapping_scan_is_rejected(self):
        self.scanner.mutex.acquire()
        try:
            self.assertIsNone(self.scanner.scan(44))
            self.assertEqual(self.enumerations, 1)
        finally:
            self.scanner.mutex.release()

if __name__ == '__main__':
    unittest.main()
