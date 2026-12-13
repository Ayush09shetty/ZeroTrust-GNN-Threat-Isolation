from django.test import SimpleTestCase

from .risk_policy import calculate_risk


class RiskPolicyTests(SimpleTestCase):
	def test_benign_prediction_is_allowed(self):
		result = calculate_risk(
			{"predicted_class": "BENIGN", "confidence": 0.99},
			{},
		)

		self.assertEqual(result.decision, "ALLOW")
		self.assertEqual(result.risk_score, 4.5)

	def test_lateral_movement_can_trigger_isolation(self):
		result = calculate_risk(
			{"predicted_class": "LATERAL_MOVEMENT", "confidence": 0.95},
			{"ssh_connections": 4, "unique_source_ports": 3},
			asset_score=90,
			context_score=80,
		)

		self.assertEqual(result.decision, "ISOLATE")
		self.assertGreater(result.risk_score, 80)
		self.assertEqual(result.confidence, 0.95)
		self.assertLessEqual(result.risk_score, 100)

	def test_confidence_is_not_used_as_the_entire_risk_score(self):
		result = calculate_risk(
			{"predicted_class": "RECONNAISSANCE", "confidence": 0.95},
			{"unique_source_ports": 1},
			asset_score=10,
			context_score=50,
		)

		self.assertNotEqual(result.risk_score, result.confidence)
		self.assertEqual(result.decision, "MONITOR")
