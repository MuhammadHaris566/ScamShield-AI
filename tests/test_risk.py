import unittest
from risk_engine import calculate_risk_score
class RiskTests(unittest.TestCase):
    def test_levels(self):
        for level in ['HIGH','MEDIUM','LOW','UNKNOWN']:
            self.assertEqual(calculate_risk_score({'text_analysis':{'risk_level':level}})['risk_level'],level)
    def test_threat(self):
        self.assertEqual(calculate_risk_score({'url_results':[{'reputation_check':{'status':'THREAT_DETECTED'}}]})['risk_score'],100)
    def test_empty(self):
        self.assertIsNone(calculate_risk_score({})['risk_score'])
    def test_structural_warning(self):
        self.assertEqual(calculate_risk_score({'url_results':[{'reputation_check':{'status':'NO_KNOWN_THREAT'},'structural_analysis':{'warning_signs':['HTTP']}}]})['risk_level'],'MEDIUM')

