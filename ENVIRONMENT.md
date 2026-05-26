Detected environment and reproduction notes

- Languages: Python (repository contains Python 3 code). Recommended: Python 3.10+.
- Key Python packages referenced in copied code: `requests`, `sentence-transformers` (optional), `pyyaml` (used by script if required).
- Android harness: repository contains `harness/android` directory references; reproduce Android tests with Android SDK and an emulator targeting API 30+ if present.
- To run the provided scripts locally:
  1. Create a Python venv: `python -m venv .venv` then `source .venv/bin/activate` (on Windows: `.venv\Scripts\activate`).
  2. Install minimal deps: `pip install requests pyyaml` (optional: `sentence-transformers` for semantic scoring).
  3. Run: `python research_artifact_channel_boundary/scripts/compute_metrics.py`

Note: API keys and external provider credentials are not included and must be provided by the user to re-run live provider experiments.


