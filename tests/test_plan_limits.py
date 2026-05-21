from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_basic_tier_blocks_policy_pack():
    response = client.post(
        "/v1/scan",
        json={"prompt": "hello", "policy": "healthcare"},
        headers={"X-RapidAPI-Subscription-Tier": "basic"},
    )
    assert response.status_code == 403
    assert response.json().get("upgrade_required") is True


def test_ultra_tier_allows_messages():
    response = client.post(
        "/v1/scan",
        json={
            "messages": [{"role": "user", "content": "hello"}],
        },
        headers={"X-RapidAPI-Subscription-Tier": "ultra"},
    )
    assert response.status_code == 200
