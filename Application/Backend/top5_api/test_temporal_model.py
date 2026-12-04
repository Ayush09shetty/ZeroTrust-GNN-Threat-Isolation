import unittest

from temporal_model import flow_to_features


class FlowFeatureTests(unittest.TestCase):
    def test_explicit_zero_context_features_are_preserved(self):
        features = flow_to_features(
            {
                "source_port": 52341,
                "destination_port": 22,
                "ssh_connections": 0,
                "unique_source_ports": 0,
            }
        )

        self.assertEqual(features["ssh_connections"], 0.0)
        self.assertEqual(features["unique_source_ports"], 0.0)

    def test_missing_context_features_default_to_zero(self):
        features = flow_to_features(
            {
                "source_port": 52341,
                "destination_port": 22,
            }
        )

        self.assertEqual(features["ssh_connections"], 0.0)
        self.assertEqual(features["unique_source_ports"], 0.0)

    def test_context_feature_aliases_are_supported(self):
        features = flow_to_features(
            {
                "SSH Connections": 2,
                "Unique Source Ports": 3,
            }
        )

        self.assertEqual(features["ssh_connections"], 2.0)
        self.assertEqual(features["unique_source_ports"], 3.0)

    def test_flow_duration_is_normalized_to_seconds(self):
        seconds = flow_to_features({"flow_duration": 2.5})
        microseconds = flow_to_features({"flow_duration": 2_500_000})

        self.assertEqual(seconds["flow_duration"], 2.5)
        self.assertEqual(microseconds["flow_duration"], 2.5)


if __name__ == "__main__":
    unittest.main()