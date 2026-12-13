from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from .models import FlowLog, NetworkTrafficLog


class FlowsViewTests(TestCase):
    def test_traffic_logs_are_visible_when_legacy_flows_exist(self):
        user = get_user_model().objects.create_user(email='flow-view@example.test', name='Flow View', password='not-a-real-password')
        client = APIClient()
        client.force_authenticate(user=user)
        FlowLog.objects.create(src_ip='10.0.0.1', dst_ip='10.0.0.2', protocol='TCP')
        NetworkTrafficLog.objects.create(src_ip='10.10.50.10', dst_ip='10.10.20.10', protocol='1', packets=5)
        response = client.get('/api/flows', {'protocol': 'ICMP'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data['flows']), 1)
        self.assertEqual(response.data['flows'][0]['src_ip'], '10.10.50.10')
        self.assertEqual(response.data['flows'][0]['protocol'], 'ICMP')

    def test_legacy_flows_are_available_if_no_traffic_logs_exist(self):
        user = get_user_model().objects.create_user(email='legacy-flow@example.test', name='Legacy Flow', password='not-a-real-password')
        client = APIClient()
        client.force_authenticate(user=user)
        FlowLog.objects.create(src_ip='10.0.0.1', dst_ip='10.0.0.2', protocol='TCP')
        response = client.get('/api/flows')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['flows'][0]['src_ip'], '10.0.0.1')
