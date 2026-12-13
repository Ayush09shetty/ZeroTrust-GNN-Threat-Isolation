import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('backend_setup', Path(__file__).resolve().parents[1] / 'backend_setup.py')
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)

class BackendSetupTest(unittest.TestCase):
    def test_addresses(self):
        for entered, expected in [('192.168.1.5','http://192.168.1.5:8000'),('192.168.1.5:9000','http://192.168.1.5:9000'),('https://host.example:8443/','https://host.example:8443'),('::1','http://[::1]:8000')]:
            self.assertEqual(setup.backend_url(entered),expected)
    def test_invalid_input(self):
        for entered in ['http://user:password@host','http://host/api','host:bad','host name','ftp://host']:
            with self.assertRaises(ValueError):setup.backend_url(entered)
    def test_prompt_keeps_credentials_and_config_unchanged(self):
        config={'backend_url':'http://192.168.1.3:8000','api_key':'test-only-key'}
        api=SimpleNamespace(base_url=config['backend_url'],api_key=config['api_key'],config=dict(config),token='old')
        with patch('builtins.print'):
            setup.select_backend(api,read=lambda _: '192.168.1.5')
        self.assertEqual(api.base_url,'http://192.168.1.5:8000')
        self.assertIsNone(api.token)
        self.assertEqual(api.config,config)
        self.assertEqual(api.api_key,'test-only-key')
    def test_enter_keeps_default(self):
        api=SimpleNamespace(base_url='http://host:8000',token=None)
        with patch('builtins.print'):setup.select_backend(api,read=lambda _: '')
        self.assertEqual(api.base_url,'http://host:8000')

if __name__=='__main__':unittest.main()
