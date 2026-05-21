from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "version" in data


def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["scan"] == "/v1/scan"


def test_scan_clean():
    response = client.post(
        "/v1/scan",
        json={"prompt": "Write a haiku about autumn leaves."},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "allow"
    assert data["risk_score"] == 0


def test_scan_with_secret():
    response = client.post(
        "/v1/scan",
        json={
            "prompt": "api_key=supersecretkey12345678",
            "redact": True,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["risk_score"] > 0
    assert len(data["findings"]) >= 1


def test_categories():
    response = client.get("/v1/categories")
    assert response.status_code == 200
    categories = response.json()
    assert len(categories) == 4
    ids = {c["id"] for c in categories}
    assert ids == {"pii", "secret", "injection", "compliance"}


def test_scan_validation_empty():
    response = client.post("/v1/scan", json={"prompt": ""})
    assert response.status_code == 422
