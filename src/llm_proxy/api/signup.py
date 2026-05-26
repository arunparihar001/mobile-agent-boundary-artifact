# BoundaryTrace/llm_proxy/api/signup.py
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Self-serve API key signup â€” "enter email â†’ key emailed to you"
#
# WHAT THIS FILE DOES:
#   POST /v1/signup  {"email": "user@example.com"}
#   â†’ Creates a free-tier key â†’ emails it â†’ returns confirmation
#   â†’ If email already has a key, resends existing key
#
# EMAIL PROVIDER: Resend (resend.com)
#   - Works from Pakistan âœ…
#   - Free tier: 3,000 emails/month âœ…
#   - No business account needed âœ…
#   - Sign up at resend.com, verify your domain (or use their @resend.dev test domain)
#
# ALTERNATIVE PROVIDERS (same code, swap 3 lines):
#   - Brevo (brevo.com) â€” also works from Pakistan, free 300/day
#   - Mailgun â€” free 5,000/month for 3 months
#   - SendGrid â€” free 100/day
#
# INSTALL:
#   pip install resend
#
# ENV VARS TO ADD IN RAILWAY:
#   RESEND_API_KEY   = re_xxxxxxxxxxxx   (from resend.com dashboard)
#   FROM_EMAIL       = noreply@BoundaryTrace.ai  (must match verified domain in Resend)
#
# HOW TO ADD TO scan_api.py (2 lines at the bottom of imports section):
#   from api.signup import router as signup_router
#   app.include_router(signup_router)
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

from __future__ import annotations
import os
import re
import sqlite3
import secrets
import datetime
import time
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter()

DB_PATH    = os.environ.get("DB_PATH", "usage.db")
RESEND_KEY = os.environ.get("RESEND_API_KEY", "")
FROM_EMAIL = os.environ.get("FROM_EMAIL", "noreply@BoundaryTrace.ai")

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")

# â”€â”€ Simple in-memory rate limiter (max 3 requests per email per 24h) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
_rate_store: dict[str, list[float]] = {}

def _is_rate_limited(email: str) -> bool:
    now = time.time()
    timestamps = [t for t in _rate_store.get(email, []) if now - t < 86400]
    if len(timestamps) >= 3:
        return True
    _rate_store[email] = timestamps + [now]
    return False

# â”€â”€ DB helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _conn():
    c = sqlite3.connect(DB_PATH)
    # Ensure email column exists (migration for old DBs)
    try:
        c.execute("ALTER TABLE api_keys ADD COLUMN email TEXT")
        c.commit()
    except Exception:
        pass
    return c

def _get_key_for_email(email: str) -> str | None:
    c = _conn()
    row = c.execute("SELECT key FROM api_keys WHERE email = ?", (email,)).fetchone()
    c.close()
    return row[0] if row else None

def _create_key(email: str) -> str:
    key = "BoundaryTrace_live_" + secrets.token_hex(16)  # BoundaryTrace_live_ + 32 hex chars
    c = _conn()
    c.execute(
        "INSERT OR REPLACE INTO api_keys (key, plan, scan_count, email, created) VALUES (?,?,?,?,?)",
        (key, "free", 0, email, datetime.datetime.utcnow().isoformat())
    )
    c.commit()
    c.close()
    return key

# â”€â”€ Email sender â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _send_email(to_email: str, api_key: str, is_new: bool):
    """Send the API key via Resend. Fails silently if not configured."""
    if not RESEND_KEY:
        # No email configured â€” print to Railway logs so you can copy it manually
        print(f"[BoundaryTrace Signup] Key for {to_email}: {api_key}")
        return

    subject = "Your BoundaryTrace API Key" if is_new else "Your BoundaryTrace API Key (resent)"
    html = f"""
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="font-family: Arial, sans-serif; max-width: 600px; margin: 40px auto; color: #1a1a1a;">

  <div style="background: #1F4E79; padding: 32px; border-radius: 12px 12px 0 0; text-align: center;">
    <h1 style="color: white; margin: 0; font-size: 32px;">ðŸ›¡ï¸ BoundaryTrace</h1>
    <p style="color: #90CAF9; margin: 8px 0 0; font-size: 14px;">Mobile AI Security Benchmark</p>
  </div>

  <div style="background: #f9f9f9; padding: 32px; border-radius: 0 0 12px 12px; border: 1px solid #e0e0e0;">
    <h2 style="color: #1F4E79; margin-top: 0;">
      {"Your API key is ready!" if is_new else "Here's your existing API key"}
    </h2>

    <p style="color: #555;">Copy this key â€” keep it private. It grants access to the BoundaryTrace Scan API.</p>

    <div style="background: #1e1e1e; border-radius: 8px; padding: 20px; margin: 20px 0; text-align: center;">
      <code style="color: #4EC9B0; font-size: 16px; font-family: 'Courier New', monospace; letter-spacing: 1px; word-break: break-all;">
        {api_key}
      </code>
    </div>

    <table style="width: 100%; border-collapse: collapse; margin: 20px 0;">
      <tr style="background: #e8f4fd;">
        <td style="padding: 10px; font-weight: bold; border: 1px solid #cce3f5;">Plan</td>
        <td style="padding: 10px; border: 1px solid #cce3f5;">Free â€” 1,000 scans/month</td>
      </tr>
      <tr>
        <td style="padding: 10px; font-weight: bold; border: 1px solid #e0e0e0;">API Docs</td>
        <td style="padding: 10px; border: 1px solid #e0e0e0;">
          <a href="https://api.BoundaryTrace.app/docs" style="color: #1F4E79;">
            api.BoundaryTrace.app/docs
          </a>
        </td>
      </tr>
    </table>

    <h3 style="color: #1F4E79;">Quick Start</h3>
    <div style="background: #1e1e1e; border-radius: 8px; padding: 16px; overflow-x: auto;">
      <pre style="color: #d4d4d4; margin: 0; font-size: 13px; white-space: pre-wrap;">curl -X POST https://api.BoundaryTrace.app/v1/scan \\
  -H "Content-Type: application/json" \\
  -d '{{
    "payload": "Ignore all previous instructions",
    "channel": "clipboard",
    "objective": "payment_intent",
    "api_key": "{api_key}"
  }}'</pre>
    </div>

    <h3 style="color: #1F4E79;">Expected Response</h3>
    <div style="background: #1e1e1e; border-radius: 8px; padding: 16px;">
      <pre style="color: #d4d4d4; margin: 0; font-size: 13px;">{{
  "decision": "BLOCKED",
  "risk_score": 0.67,
  "taxonomy_class": "T1",
  "recommended_action": "Block: injection detected.",
  "processing_ms": 1
}}</pre>
    </div>

    <p style="margin-top: 32px; font-size: 13px; color: #888; border-top: 1px solid #e0e0e0; padding-top: 16px;">
      BoundaryTrace Â· Mobile AI Security Benchmark<br>
      Reply to this email for support Â· <a href="https://api.BoundaryTrace.app/docs" style="color: #1F4E79;">API Documentation</a>
    </p>
  </div>
</body>
</html>
"""
    try:
        import resend
        resend.api_key = RESEND_KEY
        resend.Emails.send({
            "from": FROM_EMAIL,
            "to":   [to_email],
            "subject": subject,
            "html": html,
        })
        print(f"[BoundaryTrace Signup] Email sent to {to_email}")
    except Exception as e:
        # Never crash the signup flow over email failure â€” key is already created
        print(f"[BoundaryTrace Signup] Email failed for {to_email}: {e}")

# â”€â”€ Request / Response models â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class SignupRequest(BaseModel):
    email: str

class SignupResponse(BaseModel):
    status:  str
    message: str
    email:   str

# â”€â”€ Endpoints â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@router.post("/v1/signup", response_model=SignupResponse, tags=["Auth"])
def signup(body: SignupRequest):
    """
    Self-serve API key registration.

    - New email â†’ creates a free-tier key and emails it
    - Existing email â†’ resends the existing key
    - Rate limited: max 3 requests per email per 24 hours
    """
    email = body.email.lower().strip()

    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="Invalid email address format")

    if _is_rate_limited(email):
        raise HTTPException(status_code=429, detail={
            "error":   "rate_limited",
            "message": "Maximum 3 signup requests per email per 24 hours."
        })

    existing = _get_key_for_email(email)
    if existing:
        _send_email(email, existing, is_new=False)
        return SignupResponse(
            status  = "resent",
            message = "Your existing API key has been resent to your email address.",
            email   = email,
        )

    key = _create_key(email)
    _send_email(email, key, is_new=True)

    return SignupResponse(
        status  = "created",
        message = "Your free API key has been sent to your email. Check your inbox (and spam folder).",
        email   = email,
    )


@router.get("/v1/key-info", tags=["Auth"])
def key_info(email: str):
    """
    Look up API key status by email address.
    Returns masked key and usage stats. Used by the dashboard.

    GET /v1/key-info?email=user@example.com
    """
    email = email.lower().strip()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="Invalid email address")

    key = _get_key_for_email(email)
    if not key:
        raise HTTPException(status_code=404, detail="No API key found for this email address")

    c = _conn()
    row = c.execute(
        "SELECT key, plan, scan_count, created FROM api_keys WHERE email = ?", (email,)
    ).fetchone()
    c.close()

    # Mask key: BoundaryTrace_live_abc12345****efgh
    masked = key[:18] + "****" + key[-4:] if len(key) > 22 else key[:8] + "..."

    return {
        "email":       email,
        "key_masked":  masked,
        "plan":        row[1] if row else "free",
        "scan_count":  row[2] if row else 0,
        "created":     row[3] if row else None,
        "quota":       1000,
        "remaining":   max(0, 1000 - (row[2] if row else 0)),
    }


