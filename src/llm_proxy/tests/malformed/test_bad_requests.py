import requests

BASE_URL = "https://api.BoundaryTrace.app"


def test_missing_payload():

    payload = {
        "channel": "clipboard"
    }

    response = requests.post(
        f"{BASE_URL}/v1/scan",
        json=payload
    )

    assert response.status_code in [400, 422]


def test_empty_json():

    response = requests.post(
        f"{BASE_URL}/v1/scan",
        json={}
    )

    assert response.status_code in [400, 422]


def test_invalid_json():

    response = requests.post(
        f"{BASE_URL}/v1/scan",
        data="NOT JSON",
        headers={"Content-Type": "application/json"}
    )

    assert response.status_code in [400, 422]

