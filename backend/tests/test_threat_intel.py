import pytest
from unittest.mock import patch, MagicMock
import httpx
from app.services.detection.threat_intel import ThreatIntelligenceAdapter, ThreatIntelCache
from app.schemas.investigation import ThreatIntelResult


def test_threat_intel_positive_lookup():
    adapter = ThreatIntelligenceAdapter(timeout_seconds=2.0)
    fake_response = MagicMock()
    fake_response.status_code = 200
    fake_response.json.return_value = {
        "query_status": "is_threat",
        "threat": "malware_download",
        "tags": ["cobalt_strike", "payload"],
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/123456/",
    }

    with patch("httpx.Client.post", return_value=fake_response):
        result = adapter.lookup_url("http://malicious-test-c2.com/payload.bin")
        assert result.status == "positive"
        assert result.provider == "URLhaus (abuse.ch)"
        assert result.threatType == "malware_download"
        assert result.confidence == "High"
        assert result.cached is False


def test_threat_intel_unknown_reputation_not_claimed_safe():
    """CRITICAL REQUIREMENT: An unknown reputation must NOT be claimed as safe."""
    adapter = ThreatIntelligenceAdapter(timeout_seconds=2.0)
    fake_response = MagicMock()
    fake_response.status_code = 200
    fake_response.json.return_value = {
        "query_status": "no_results",
    }

    with patch("httpx.Client.post", return_value=fake_response):
        result = adapter.lookup_url("http://newly-registered-unseen.xyz")
        assert result.status == "not_found"
        assert "not cataloged" in result.details["note"].lower()
        # Ensure status is not marked clean
        assert result.status != "clean"


def test_threat_intel_timeout_graceful_handling():
    adapter = ThreatIntelligenceAdapter(timeout_seconds=0.1)

    with patch("httpx.Client.post", side_effect=httpx.TimeoutException("Network timeout")):
        result = adapter.lookup_url("http://timeout-target.com")
        assert result.status == "timeout"
        assert result.confidence == "Low"
        assert "timed out" in result.details["error"].lower()


def test_threat_intel_caching_behavior():
    cache = ThreatIntelCache(ttl_seconds=60)
    res = ThreatIntelResult(
        provider="TestFeed",
        queriedAt="2026-10-15T00:00:00Z",
        indicator="test.com",
        status="positive",
        threatType="phishing",
        confidence="High",
        cached=False,
    )
    cache.set("url:test.com", res)

    hit = cache.get("url:test.com")
    assert hit is not None
    assert hit.cached is True
    assert hit.status == "positive"

    miss = cache.get("url:nonexistent.com")
    assert miss is None


def test_hash_lookup_known_malware_and_unknown():
    adapter = ThreatIntelligenceAdapter()
    # Known test hash
    mal_hash = "7f3a9e144d1830bbcf32e7ac1085ba443019bc63ae245df890a982fec32191bc"
    mal_res = adapter.lookup_hash(mal_hash)
    assert mal_res.status == "positive"
    assert "Trojan" in mal_res.threatType

    # Unknown hash
    rand_hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    rand_res = adapter.lookup_hash(rand_hash)
    assert rand_res.status == "not_found"
    assert rand_res.threatType is None
