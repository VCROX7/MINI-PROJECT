"""Tests for Level 6 Threat Intelligence Providers, Multi-Source Queries, and Caching."""

import pytest
from unittest.mock import patch, MagicMock
import httpx
from app.services.detection.threat_intel import (
    URLhausProvider,
    PhishTankProvider,
    LocalThreatCatalogProvider,
    ThreatIntelligenceAdapter,
    ThreatIntelCache,
)
from app.schemas.investigation import ThreatIntelResult


class TestURLhausProvider:
    """Test URLhaus provider response handling, errors, and rate limits."""

    def test_urlhaus_malicious_match(self):
        provider = URLhausProvider(timeout_seconds=2.0)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "query_status": "is_threat",
            "threat": "malware_download",
            "tags": ["agent_tesla", "stealer"],
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/999999/",
            "date_added": "2026-10-15 12:00:00",
        }

        with patch("httpx.Client.post", return_value=mock_resp):
            res = provider.lookup_url("http://malicious-test-c2.net/invoice.exe")
            assert res.status == "positive"
            assert res.provider == "URLhaus (abuse.ch)"
            assert res.threatType == "malware_download"
            assert res.confidence == "High"
            assert res.details["tags"] == ["agent_tesla", "stealer"]

    def test_urlhaus_not_found(self):
        provider = URLhausProvider(timeout_seconds=2.0)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"query_status": "no_results"}

        with patch("httpx.Client.post", return_value=mock_resp):
            res = provider.lookup_url("http://benign-unknown-domain.org")
            assert res.status == "not_found"
            assert res.threatType is None
            assert res.status != "clean"  # Absence of record != clean

    def test_urlhaus_http_500_error(self):
        provider = URLhausProvider(timeout_seconds=2.0)
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        mock_resp.text = "Internal Server Error"

        with patch("httpx.Client.post", return_value=mock_resp):
            res = provider.lookup_url("http://any-domain.com")
            assert res.status == "error"
            assert res.confidence == "Low"
            assert "HTTP 500" in res.details["error"]

    def test_urlhaus_timeout(self):
        provider = URLhausProvider(timeout_seconds=0.1)

        with patch("httpx.Client.post", side_effect=httpx.TimeoutException("Read timed out")):
            res = provider.lookup_url("http://slow-responder.com")
            assert res.status == "timeout"
            assert "timed out" in res.details["error"].lower()


class TestPhishTankProvider:
    """Test PhishTank / OpenPhish provider verification and fallbacks."""

    def test_phishtank_confirmed_phish(self):
        provider = PhishTankProvider(api_key="mock_key", timeout_seconds=2.0)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "results": {
                "in_database": True,
                "phish_id": "8765432",
                "phish_detail_page": "https://www.phishtank.com/phish_detail.php?phish_id=8765432",
                "verified": "y",
                "verified_at": "2026-10-14T10:00:00Z",
                "valid": "y",
            }
        }

        with patch("httpx.Client.post", return_value=mock_resp):
            res = provider.lookup_url("http://secure-paypal-verify.com.bad.com")
            assert res.status == "positive"
            assert "PhishTank" in res.provider
            assert res.threatType == "phishing"
            assert res.confidence == "High"
            assert res.details["phish_id"] == "8765432"

    def test_phishtank_not_in_database(self):
        provider = PhishTankProvider(api_key="mock_key", timeout_seconds=2.0)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "results": {
                "in_database": False,
            }
        }

        with patch("httpx.Client.post", return_value=mock_resp):
            res = provider.lookup_url("http://normal-business.com")
            assert res.status == "not_found"
            assert res.threatType is None

    def test_phishtank_rate_limited(self):
        provider = PhishTankProvider(timeout_seconds=2.0)
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        mock_resp.text = "Too Many Requests"

        with patch("httpx.Client.post", return_value=mock_resp):
            res = provider.lookup_url("http://target.com")
            assert res.status == "error"
            assert "Rate limited" in res.details["error"]


class TestMultiProviderPreservation:
    """Ensure multiple sources preserve individual provenance and do not falsely collapse."""

    def test_multi_provider_individual_results_preserved(self):
        adapter = ThreatIntelligenceAdapter()

        urlhaus_resp = MagicMock()
        urlhaus_resp.status_code = 200
        urlhaus_resp.json.return_value = {
            "query_status": "is_threat",
            "threat": "malware_download",
            "tags": ["stealer"],
        }

        phishtank_resp = MagicMock()
        phishtank_resp.status_code = 200
        phishtank_resp.json.return_value = {
            "results": {"in_database": False}
        }

        def mock_post(url, *args, **kwargs):
            if "urlhaus" in str(url):
                return urlhaus_resp
            return phishtank_resp

        with patch("httpx.Client.post", side_effect=mock_post):
            results = adapter.lookup_url_multi("http://target-multi-intel.com")
            assert len(results) >= 2
            providers = [r.provider for r in results]
            assert any("URLhaus" in p for p in providers)
            assert any("PhishTank" in p for p in providers)

            urlhaus_res = next(r for r in results if "URLhaus" in r.provider)
            phishtank_res = next(r for r in results if "PhishTank" in r.provider)

            # Preserves independent statuses: URLhaus positive, PhishTank not_found
            assert urlhaus_res.status == "positive"
            assert phishtank_res.status == "not_found"

    def test_adapter_cached_entry_expiry(self):
        cache = ThreatIntelCache(ttl_seconds=1)
        res = ThreatIntelResult(
            provider="TestProvider",
            queriedAt="2026-10-15T00:00:00Z",
            indicator="http://expire-me.com",
            status="positive",
            threatType="malware",
            confidence="High",
            cached=False,
        )
        cache.set("test:1", res)
        # Immediately available
        assert cache.get("test:1") is not None

        # Expired lookup returns None by default (or stale_cache when requested)
        with patch("time.time", return_value=9999999999):
            assert cache.get("test:1", return_stale=False) is None
            stale = cache.get("test:1", return_stale=True)
            assert stale is not None
            assert stale.status == "stale_cache"
