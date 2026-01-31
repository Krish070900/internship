#!/usr/bin/env python3
"""Smart Website Trust & Scam Detection System.

This module analyzes a URL using lightweight checks and produces a trust score,
explanations, and a recommendation. It avoids external dependencies by using
stdlib networking and optional public APIs.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import re
import socket
import ssl
import sys
import urllib.parse
import urllib.request
from typing import Iterable, Optional


@dataclasses.dataclass(frozen=True)
class SSLInfo:
    valid: bool
    issuer: Optional[str]
    days_to_expiry: Optional[int]
    error: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class DomainAgeInfo:
    days: Optional[int]
    created_date: Optional[str]
    error: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class HostingInfo:
    country: Optional[str]
    ip_address: Optional[str]
    error: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class PatternMatchInfo:
    similar_scam_patterns: list[str]
    fake_payment_traps: list[str]


@dataclasses.dataclass(frozen=True)
class URLAnalysis:
    url: str
    normalized_url: str
    domain: str
    uses_https: bool
    ssl_info: SSLInfo
    domain_age: DomainAgeInfo
    hosting: HostingInfo
    patterns: PatternMatchInfo
    errors: list[str]


@dataclasses.dataclass(frozen=True)
class RiskAssessment:
    trust_score: int
    risk_level: str
    explanation: list[str]
    recommendation: str


class URLAnalyzer:
    """Analyze a URL to extract trust signals."""

    scam_keywords = [
        "login",
        "verify",
        "secure",
        "account",
        "update",
        "free",
        "bonus",
        "claim",
        "refund",
        "support",
        "urgent",
        "limited",
        "offer",
        "gift",
        "password",
        "wallet",
        "crypto",
        "bitcoin",
    ]
    fake_payment_keywords = [
        "gift card",
        "wire transfer",
        "crypto",
        "bitcoin",
        "pay now",
        "urgent payment",
        "invoice",
        "bank transfer",
    ]
    high_risk_countries = {"RU", "CN", "NG", "KP", "IR"}

    def analyze(self, url: str) -> URLAnalysis:
        normalized_url = self.normalize_url(url)
        parsed = urllib.parse.urlparse(normalized_url)
        domain = parsed.hostname or ""
        uses_https = parsed.scheme.lower() == "https"
        errors: list[str] = []

        ssl_info = self.check_ssl(domain) if uses_https and domain else SSLInfo(False, None, None, "No domain")
        if ssl_info.error:
            errors.append(f"SSL check: {ssl_info.error}")

        domain_age = self.check_domain_age(domain) if domain else DomainAgeInfo(None, None, "No domain")
        if domain_age.error:
            errors.append(f"Domain age: {domain_age.error}")

        hosting = self.get_hosting_country(domain) if domain else HostingInfo(None, None, "No domain")
        if hosting.error:
            errors.append(f"Hosting lookup: {hosting.error}")

        patterns = self.scan_patterns(normalized_url)

        return URLAnalysis(
            url=url,
            normalized_url=normalized_url,
            domain=domain,
            uses_https=uses_https,
            ssl_info=ssl_info,
            domain_age=domain_age,
            hosting=hosting,
            patterns=patterns,
            errors=errors,
        )

    @staticmethod
    def normalize_url(url: str) -> str:
        if not url.startswith(("http://", "https://")):
            return f"https://{url}"
        return url

    @staticmethod
    def check_ssl(domain: str) -> SSLInfo:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
            not_after = cert.get("notAfter")
            issuer = None
            issuer_entries = cert.get("issuer")
            if issuer_entries:
                issuer = ", ".join("=".join(item) for item in issuer_entries[0])
            days_to_expiry = None
            if not_after:
                expiry = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_to_expiry = (expiry - dt.datetime.utcnow()).days
            return SSLInfo(True, issuer, days_to_expiry)
        except (ssl.SSLError, socket.error, ValueError) as exc:
            return SSLInfo(False, None, None, str(exc))

    @staticmethod
    def check_domain_age(domain: str) -> DomainAgeInfo:
        """Look up domain age using the public RDAP endpoint."""
        try:
            with urllib.request.urlopen(f"https://rdap.org/domain/{domain}", timeout=6) as response:
                payload = json.loads(response.read().decode("utf-8"))
            events = payload.get("events", [])
            created = None
            for event in events:
                if event.get("eventAction") == "registration":
                    created = event.get("eventDate")
                    break
            if not created:
                return DomainAgeInfo(None, None, "Registration date not found")
            created_date = dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
            days = (dt.datetime.now(dt.timezone.utc) - created_date).days
            return DomainAgeInfo(days, created)
        except (urllib.error.URLError, json.JSONDecodeError, ValueError) as exc:
            return DomainAgeInfo(None, None, str(exc))

    @staticmethod
    def get_hosting_country(domain: str) -> HostingInfo:
        try:
            ip_address = socket.gethostbyname(domain)
            with urllib.request.urlopen(f"https://ipapi.co/{ip_address}/json/", timeout=6) as response:
                payload = json.loads(response.read().decode("utf-8"))
            country = payload.get("country")
            return HostingInfo(country, ip_address)
        except (socket.gaierror, urllib.error.URLError, json.JSONDecodeError) as exc:
            return HostingInfo(None, None, str(exc))

    def scan_patterns(self, url: str) -> PatternMatchInfo:
        lower_url = url.lower()
        similar_scam_patterns = [kw for kw in self.scam_keywords if kw in lower_url]

        fake_payment_traps: list[str] = []
        for kw in self.fake_payment_keywords:
            if kw in lower_url:
                fake_payment_traps.append(kw)

        # Additional heuristic: suspicious query parameters
        if re.search(r"(redirect|login|secure)=", lower_url):
            similar_scam_patterns.append("suspicious query param")

        return PatternMatchInfo(
            similar_scam_patterns=sorted(set(similar_scam_patterns)),
            fake_payment_traps=sorted(set(fake_payment_traps)),
        )


class TrustScorer:
    """Compute trust score and recommendation based on analysis."""

    def score(self, analysis: URLAnalysis) -> RiskAssessment:
        score = 100
        explanation: list[str] = []

        if not analysis.uses_https:
            score -= 15
            explanation.append("URL does not use HTTPS.")

        if analysis.ssl_info.valid:
            if analysis.ssl_info.days_to_expiry is not None and analysis.ssl_info.days_to_expiry < 10:
                score -= 10
                explanation.append("SSL certificate expires soon.")
        else:
            score -= 25
            explanation.append("SSL certificate could not be validated.")

        score, age_notes = self._apply_domain_age(score, analysis.domain_age)
        explanation.extend(age_notes)

        score, host_notes = self._apply_hosting(score, analysis.hosting)
        explanation.extend(host_notes)

        score, pattern_notes = self._apply_patterns(score, analysis.patterns)
        explanation.extend(pattern_notes)

        score = max(0, min(100, score))
        risk_level = self._risk_level(score)
        recommendation = self._recommendation(risk_level)

        if analysis.errors:
            explanation.extend([f"Partial data: {error}" for error in analysis.errors])

        return RiskAssessment(
            trust_score=score,
            risk_level=risk_level,
            explanation=explanation,
            recommendation=recommendation,
        )

    @staticmethod
    def _apply_domain_age(score: int, domain_age: DomainAgeInfo) -> tuple[int, list[str]]:
        notes: list[str] = []
        if domain_age.days is None:
            score -= 5
            notes.append("Domain age could not be determined.")
            return score, notes

        if domain_age.days < 30:
            score -= 30
            notes.append("Domain is younger than 30 days.")
        elif domain_age.days < 180:
            score -= 20
            notes.append("Domain is younger than 6 months.")
        elif domain_age.days < 365:
            score -= 10
            notes.append("Domain is younger than 1 year.")
        else:
            notes.append("Domain age looks established.")
        return score, notes

    @staticmethod
    def _apply_hosting(score: int, hosting: HostingInfo) -> tuple[int, list[str]]:
        notes: list[str] = []
        if hosting.country is None:
            score -= 5
            notes.append("Hosting country could not be determined.")
            return score, notes

        if hosting.country in URLAnalyzer.high_risk_countries:
            score -= 10
            notes.append(f"Hosting country {hosting.country} is higher risk.")
        else:
            notes.append(f"Hosting country {hosting.country} appears typical.")
        return score, notes

    @staticmethod
    def _apply_patterns(score: int, patterns: PatternMatchInfo) -> tuple[int, list[str]]:
        notes: list[str] = []
        if patterns.similar_scam_patterns:
            deduction = min(20, 5 * len(patterns.similar_scam_patterns))
            score -= deduction
            notes.append(f"URL contains suspicious keywords: {', '.join(patterns.similar_scam_patterns)}.")

        if patterns.fake_payment_traps:
            deduction = min(30, 10 * len(patterns.fake_payment_traps))
            score -= deduction
            notes.append(f"Potential fake payment traps: {', '.join(patterns.fake_payment_traps)}.")

        if not notes:
            notes.append("No obvious scam patterns detected in the URL text.")

        return score, notes

    @staticmethod
    def _risk_level(score: int) -> str:
        if score >= 80:
            return "Low"
        if score >= 50:
            return "Medium"
        return "High"

    @staticmethod
    def _recommendation(level: str) -> str:
        if level == "Low":
            return "Proceed normally, but stay alert for unusual requests."
        if level == "Medium":
            return "Proceed with caution; verify the site via trusted channels."
        return "Avoid interacting or entering payment details until verified."


def format_output(analysis: URLAnalysis, assessment: RiskAssessment) -> dict:
    return {
        "url": analysis.url,
        "normalized_url": analysis.normalized_url,
        "domain": analysis.domain,
        "trust_score": assessment.trust_score,
        "risk_level": assessment.risk_level,
        "recommendation": assessment.recommendation,
        "explanation": assessment.explanation,
        "signals": {
            "uses_https": analysis.uses_https,
            "ssl": dataclasses.asdict(analysis.ssl_info),
            "domain_age": dataclasses.asdict(analysis.domain_age),
            "hosting": dataclasses.asdict(analysis.hosting),
            "patterns": dataclasses.asdict(analysis.patterns),
        },
    }


def parse_args(argv: Optional[Iterable[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Smart Website Trust & Scam Detection System")
    parser.add_argument("url", help="URL or domain to analyze")
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Iterable[str]] = None) -> int:
    args = parse_args(argv)
    analyzer = URLAnalyzer()
    analysis = analyzer.analyze(args.url)
    assessment = TrustScorer().score(analysis)

    payload = format_output(analysis, assessment)
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Trust score: {payload['trust_score']} ({payload['risk_level']})")
        print(f"Recommendation: {payload['recommendation']}")
        print("\nExplanation:")
        for item in payload["explanation"]:
            print(f"- {item}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
