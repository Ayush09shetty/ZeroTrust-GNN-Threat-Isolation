import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from flow_processor.aggregator import FlowAggregator

class FlowExpiryTests(unittest.TestCase):
    def test_only_completed_five_second_windows_are_exported(self):
        aggregator = FlowAggregator([], Mock(), interval=20)
        aggregator.window_origin = 100.
        completed = {'window_id': 0, 'first_ts': 100., 'last_ts': 104.9}
        current = {'window_id': 1, 'first_ts': 105., 'last_ts': 105.1}
        aggregator.active_flows = {'old': completed, 'current': current}
        with patch('flow_processor.aggregator.time.time',return_value=105.3):
            self.assertEqual(aggregator._collect_expired(),[completed])
        self.assertEqual(aggregator.active_flows,{'current':current})
        self.assertLessEqual(aggregator.interval,1.)
