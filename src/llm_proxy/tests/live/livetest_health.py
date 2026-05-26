import requests

BASE_URL = "https://api.BoundaryTrace.app"


def test_health():
    response = requests.get(f"{BASE_URL}/health")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "ok"
    assert data["version"] == "2.0.0"

