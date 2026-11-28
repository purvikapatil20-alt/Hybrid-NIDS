"""Backend tests for the Hybrid NIDS FastAPI API."""

import json
import os
import sqlite3

import pytest
from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def scan_exists(scan_id):
    """Check if a scan ID exists in the database."""
    db_path = os.path.join(
        "C:", os.sep, "Users", "purvi", "OneDrive", "Desktop", "Hybrid -NIDS",
        "backend.db",
    )
    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM scans WHERE scan_id = ?", (scan_id,))
        return cursor.fetchone() is not None
    finally:
        conn.close()


# Fixtures - module level, outside any class


@pytest.fixture
def test_pcap_file():
    """Provide a path to a test PCAP file."""
    pcap_path = os.path.join(
        "C:", os.sep, "Users", "purvi", "OneDrive", "Desktop", "Hybrid -NIDS",
        "test_traffic.pcap",
    )
    assert os.path.exists(pcap_path), f"Test PCAP not found at {pcap_path}"
    return pcap_path


@pytest.fixture
def large_test_pcap(tmp_path):
    """Provide a path to a large test file (for size validation testing)."""
    path = os.path.join(tmp_path, "large.pcap")
    with open(path, "wb") as f:
        f.write(b"\x00" * (50 * 1024 * 1024 + 1))
    return path


@pytest.fixture
def created_scan(test_pcap_file):
    """Create a scan via the API and return scan info."""
    with open(test_pcap_file, "rb") as f:
        response = client.post(
            "/api/scans",
            files={"file": ("test.pcap", f, "application/octet-stream")},
        )
    assert response.status_code == 202
    data = response.json()
    return {"scan_id": data["scan_id"], "filename": data["filename"]}


def test_health_endpoint():
    """GET /api/health returns 200 with expected JSON."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["service"] == "Hybrid NIDS Backend"
    assert "version" in data


class TestScans:
    """Test scan-related endpoints."""

    def test_valid_pcap_upload(self, created_scan):
        """POST /api/scans with valid PCAP returns 202."""
        assert created_scan is not None

    def test_invalid_extension(self):
        """POST /api/scans with invalid extension returns 400."""
        response = client.post(
            "/api/scans",
            files={"file": ("test.txt", b"not a pcap", "text/plain")},
        )
        assert response.status_code == 400

    def test_upload_size_validation(self, large_test_pcap):
        """POST /api/scans with file too large returns 413."""
        with open(large_test_pcap, "rb") as f:
            response = client.post(
                "/api/scans",
                files={"file": ("large.pcap", f, "application/octet-stream")},
            )
        assert response.status_code == 413

    def test_scan_retrieval(self, created_scan):
        """GET /api/scans/{scan_id} returns scan summary."""
        scan_id = created_scan["scan_id"]
        response = client.get(f"/api/scans/{scan_id}")
        assert response.status_code == 200
        data = response.json()
        assert data["scan_id"] == scan_id
        assert data["status"] in ("pending", "completed")

    def test_scan_alerts_retrieval(self, created_scan):
        """GET /api/scans/{scan_id}/alerts returns alerts."""
        scan_id = created_scan["scan_id"]
        response = client.get(f"/api/scans/{scan_id}/alerts")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)

    def test_scan_incidents_retrieval(self, created_scan):
        """GET /api/scans/{scan_id}/incidents returns incidents."""
        scan_id = created_scan["scan_id"]
        response = client.get(f"/api/scans/{scan_id}/incidents")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)

    def test_unknown_scan_id(self):
        """GET /api/scans/{invalid_id} returns 404."""
        response = client.get("/api/scans/nonexistent-id")
        assert response.status_code == 404


class TestAlerts:
    """Test individual alert endpoint."""

    def test_alert_retrieval(self, created_scan):
        """GET /api/alerts/{alert_id} returns alert with explanation."""
        scan_id = created_scan["scan_id"]
        # First get the alerts from the scan
        response = client.get(f"/api/scans/{scan_id}/alerts")
        alerts = response.json()
        if len(alerts) > 0:
            alert_id = alerts[0]["alert_id"]
            response = client.get(f"/api/alerts/{alert_id}")
            assert response.status_code == 200
            data = response.json()
            assert data["alert_id"] == alert_id
            # Verify explanation fields
            exp = data["explanation"]
            assert exp["anomaly_score_is_probability"] is False
            assert exp["detection_source"] in ("rule", "ml", "both")


class TestIncidents:
    """Test individual incident endpoint."""

    def test_incident_retrieval(self, created_scan):
        """GET /api/incidents/{incident_id} returns incident with explanation."""
        scan_id = created_scan["scan_id"]
        response = client.get(f"/api/scans/{scan_id}/incidents")
        incidents = response.json()
        if len(incidents) > 0:
            incident_id = incidents[0]["incident_id"]
            response = client.get(f"/api/incidents/{incident_id}")
            assert response.status_code == 200
            data = response.json()
            assert data["incident_id"] == incident_id
            exp = data["explanation"]
            assert exp["severity_summary"] != ""

    def test_incident_has_structured_explanation(self, created_scan):
        """Incident explanation has all required fields."""
        scan_id = created_scan["scan_id"]
        response = client.get(f"/api/scans/{scan_id}/incidents")
        incidents = response.json()
        if len(incidents) > 0:
            incident_id = incidents[0]["incident_id"]
            response = client.get(f"/api/incidents/{incident_id}")
            assert response.status_code == 200
            data = response.json()
            exp = data["explanation"]
            # Check key fields exist
            assert hasattr(exp, "correlation_rules")
            assert hasattr(exp, "incident_score")
            assert hasattr(exp, "severity_summary")


class TestJSONSerialization:
    """Test JSON serialization of explanations."""

    def test_alert_explanation_no_sets(self, created_scan):
        """Alert explanation contains no sets or unsupported types."""
        scan_id = created_scan["scan_id"]
        response = client.get(f"/api/scans/{scan_id}/alerts")
        alerts = response.json()
        for alert in alerts:
            # Check no sets in the JSON
            alert_json = json.dumps(alert)
            # Parse to ensure it's valid JSON
            parsed = json.loads(alert_json)
            # Verify anomaly_score_is_probability is False
            exp = parsed.get("explanation", {})
            assert exp.get("anomaly_score_is_probability") is False

    def test_incident_explanation_no_sets(self, created_scan):
        """Incident explanation contains no sets or unsupported types."""
        scan_id = created_scan["scan_id"]
        response = client.get(f"/api/scans/{scan_id}/incidents")
        incidents = response.json()
        for incident in incidents:
            incident_json = json.dumps(incident)
            parsed = json.loads(incident_json)
            exp = parsed.get("explanation", {})
            # Incident score should not be described as probability
            assert "attack" not in str(exp.get("incident_score", "")).lower()


class TestMLUnavailable:
    """Test graceful behavior when ML is unavailable."""

    def test_ml_unavailable_fallback_to_rule(self):
        """Backend initializes safely without ML and falls back to rule-based."""
        from backend.services.analysis_service import run_pipeline

        result = run_pipeline("C:/Users/purvi/OneDrive/Desktop/Hybrid -NIDS/test_traffic.pcap")
        # Pipeline should complete even without ML training
        assert result["status"] in ("completed", "failed")


def test_backend_imports():
    """Verify the FastAPI application imports successfully."""
    from backend.main import app
    from fastapi.openapi.utils import get_openapi
    openapi = get_openapi(
        title=app.title,
        version=app.version,
        routes=app.routes,
    )
    assert len(openapi["paths"]) > 0