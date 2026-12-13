import sys
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from flow_processor.aggregator import FlowAggregator

class FlowExpiryTests(unittest.TestCase):
    def test_active_flow_is_exported_after_max_segment_age(self):
        aggregator = FlowAggregator([], Mock(), interval=20)
        now = time.time()
        old_active = {'first_ts': now - 40, 'last_ts': now - 1}
        recent = {'first_ts': now - 2, 'last_ts': now - 1}
        aggregator.active_flows = {'old': old_active, 'recent': recent}
        self.assertEqual(aggregator._collect_expired(), [old_active])
        self.assertEqual(aggregator.active_flows, {'recent': recent})

if __name__ == '__main__':
    unittest.main()
