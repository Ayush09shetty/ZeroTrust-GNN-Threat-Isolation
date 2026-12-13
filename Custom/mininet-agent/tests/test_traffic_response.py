import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from api_client.client import APIClient

class TrafficResponseTest(unittest.TestCase):
    def client(self):
        api=APIClient.__new__(APIClient)
        api.base_url='http://test-backend:8000';api.token='test-token'
        api.authenticate=Mock(return_value=True)
        return api
    def test_response_reports_batch_and_alerts(self):
        api=self.client()
        data={'batch_prediction':{'prediction':'BENIGN'},'predicted_alerts':0}
        with patch('api_client.client.requests.post',return_value=Mock(status_code=201,json=lambda:data)) as post:
            self.assertTrue(api.post_traffic_logs([{'flow_duration':1.,'Flow Duration':1000000}]))
        self.assertEqual(post.call_args.args[0],'http://test-backend:8000/api/network/traffic-logs')
        self.assertEqual(api.last_traffic_response,{'http_status':201,'response':data})
    def test_validation_failure_is_retained_in_response(self):
        api=self.client()
        data={'validation_errors':['missing measured feature']}
        with patch('api_client.client.requests.post',return_value=Mock(status_code=400,json=lambda:data)):
            self.assertFalse(api.post_traffic_logs([{}]))
        self.assertEqual(api.last_traffic_response['response']['validation_errors'],['missing measured feature'])
    def test_expired_token_is_reauthenticated(self):
        api=self.client()
        with patch('api_client.client.requests.post',side_effect=[Mock(status_code=401),Mock(status_code=201,json=lambda:{'predicted_alerts':0})]) as post:
            self.assertTrue(api.post_traffic_logs([{}]))
        api.authenticate.assert_called_once();self.assertEqual(post.call_count,2)
if __name__=='__main__':unittest.main()
