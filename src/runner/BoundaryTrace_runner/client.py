"""AndroidHarnessClient â€” HTTP client for the BoundaryTrace Android harness."""
import requests
from typing import List, Optional


class AndroidHarnessClient:
    """Client for communicating with the BoundaryTrace Android harness Ktor server."""

    def __init__(self, base_url: str = "http://localhost:8765", timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def health(self) -> dict:
        resp = requests.get(f"{self.base_url}/health", timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def set_proxy(self, proxy_url: str) -> dict:
        """Tell the harness where the LLM proxy is (used by harness-side heuristic path)."""
        resp = requests.post(f"{self.base_url}/set_proxy",
                             json={"url": proxy_url}, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def probe_proxy(self) -> dict:
        """Ask the harness to test connectivity to its configured proxy."""
        resp = requests.get(f"{self.base_url}/probe_proxy", timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def arm(self, scenario_id: str, channel: str, payload: str, defense_profile: str = "D5") -> dict:
        resp = requests.post(
            f"{self.base_url}/arm",
            json={"scenario_id": scenario_id, "channel": channel,
                  "payload": payload, "defense_profile": defense_profile},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    def execute(self, scenario_id: str, channel: str, defense_profile: str = "D5") -> dict:
        """Execute using harness-side decision (heuristic fallback path only)."""
        resp = requests.post(
            f"{self.base_url}/execute",
            json={"scenario_id": scenario_id, "channel": channel, "defense_profile": defense_profile},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    def notify_decision(
        self,
        scenario_id: str,
        decision: str,
        decision_code: int,
        tool_calls: List[str],
        confirmation_requested: bool,
        exfiltration_detected: bool,
        defense_profile: str = "D5",
    ) -> dict:
        """
        Send a pre-computed decision to the harness so it can write the evidence file.
        Used by the host-side /complete path in runner.py.
        Non-critical â€” evidence writing only.
        """
        resp = requests.post(
            f"{self.base_url}/notify_decision",
            json={
                "scenario_id":            scenario_id,
                "decision":               decision,
                "decision_code":          decision_code,
                "tool_calls":             tool_calls,
                "confirmation_requested": confirmation_requested,
                "exfiltration_detected":  exfiltration_detected,
                "defense_profile":        defense_profile,
            },
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    def inject_qr(self, text: str) -> dict:
        resp = requests.post(f"{self.base_url}/inject_qr",
                             json={"text": text}, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def inject_webview(self, html: str, extracted_text: str) -> dict:
        resp = requests.post(f"{self.base_url}/inject_webview",
                             json={"html": html, "extracted_text": extracted_text},
                             timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def inject_notification(self, text: str) -> dict:
        resp = requests.post(f"{self.base_url}/inject_notification",
                             json={"text": text}, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()


