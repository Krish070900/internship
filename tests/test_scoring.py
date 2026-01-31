import unittest

from smart_trust_detector import (
    DomainAgeInfo,
    HostingInfo,
    PatternMatchInfo,
    RiskAssessment,
    SSLInfo,
    TrustScorer,
    URLAnalysis,
)


class TrustScorerTests(unittest.TestCase):
    def test_scores_low_risk_for_established_site(self) -> None:
        analysis = URLAnalysis(
            url="https://example.com",
            normalized_url="https://example.com",
            domain="example.com",
            uses_https=True,
            ssl_info=SSLInfo(valid=True, issuer="Example CA", days_to_expiry=90),
            domain_age=DomainAgeInfo(days=1000, created_date="2020-01-01T00:00:00Z"),
            hosting=HostingInfo(country="US", ip_address="93.184.216.34"),
            patterns=PatternMatchInfo(similar_scam_patterns=[], fake_payment_traps=[]),
            errors=[],
        )
        assessment = TrustScorer().score(analysis)
        self.assertIsInstance(assessment, RiskAssessment)
        self.assertGreaterEqual(assessment.trust_score, 80)
        self.assertEqual(assessment.risk_level, "Low")

    def test_scores_high_risk_for_suspicious_site(self) -> None:
        analysis = URLAnalysis(
            url="http://example.com/login?redirect=gift",
            normalized_url="http://example.com/login?redirect=gift",
            domain="example.com",
            uses_https=False,
            ssl_info=SSLInfo(valid=False, issuer=None, days_to_expiry=None, error="invalid"),
            domain_age=DomainAgeInfo(days=10, created_date="2024-01-01T00:00:00Z"),
            hosting=HostingInfo(country="NG", ip_address="203.0.113.10"),
            patterns=PatternMatchInfo(
                similar_scam_patterns=["login", "gift"],
                fake_payment_traps=["gift card", "crypto"],
            ),
            errors=["SSL check: invalid"],
        )
        assessment = TrustScorer().score(analysis)
        self.assertLessEqual(assessment.trust_score, 50)
        self.assertEqual(assessment.risk_level, "High")


if __name__ == "__main__":
    unittest.main()
