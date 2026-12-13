import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
spec=importlib.util.spec_from_file_location('lab_traffic',Path(__file__).resolve().parents[1]/'lab_traffic.py')
traffic=importlib.util.module_from_spec(spec);spec.loader.exec_module(traffic)
class TrafficTest(unittest.TestCase):
    def setUp(self):
        self.attacker=SimpleNamespace(name='attacker',inNamespace=True,popen=Mock(),intfList=lambda:[])
        self.target=SimpleNamespace(intfList=lambda:[SimpleNamespace(IP=lambda:'10.10.20.10')])
        self.net=SimpleNamespace(hosts=[self.attacker,self.target],get=lambda name:self.attacker)
    def test_reject_external_target(self):
        with self.assertRaises(ValueError):traffic._prepare(self.net,'192.168.1.3',60)
        self.attacker.popen.assert_not_called()
    def test_dos_uses_namespace_and_bounded_profile(self):
        process=Mock(returncode=0);process.poll.return_value=0;self.attacker.popen.return_value=process
        with patch.object(traffic.shutil,'which',return_value='/usr/bin/ping'),patch('builtins.print'):
            traffic.dos(self.net,profile='medium',duration=3)
        argv=self.attacker.popen.call_args.args[0]
        self.assertEqual(argv,['ping','-n','-i','0.05','-w','3','10.10.20.10'])
        self.assertNotIn('shell',self.attacker.popen.call_args.kwargs)
    def test_invalid_profiles(self):
        with self.assertRaises(ValueError):traffic.dos(self.net,profile='invalid')
        with self.assertRaises(ValueError):traffic.brute_force(self.net,profile='invalid')
        self.attacker.popen.assert_not_called()
    def test_brute_force_uses_only_namespaced_process(self):
        process=Mock(returncode=5);process.poll.return_value=5;self.attacker.popen.return_value=process
        with patch.object(traffic.shutil,'which',return_value='/usr/bin/tool'),patch.object(traffic.time,'monotonic',side_effect=[0,0,0,2,2,2,2]),patch.object(traffic.time,'sleep'),patch.object(traffic.random,'randint',return_value=1),patch('builtins.print'):
            traffic.brute_force(self.net,duration=1,target='10.10.20.10')
        argv=self.attacker.popen.call_args.args[0]
        self.assertEqual(argv[0],'sshpass');self.assertEqual(argv[-2],'zaso_user@10.10.20.10')
if __name__=='__main__':unittest.main()
