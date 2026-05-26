# BoundaryTrace/llm_proxy/api/billing.py
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# BoundaryTrace Billing â€” Paddle Integration (Stripe alternative for Pakistan)
#
# WHY PADDLE INSTEAD OF STRIPE:
#   Stripe does NOT support Pakistan as a business country.
#   Paddle works from Pakistan because Paddle is the "Merchant of Record" â€”
#   YOU receive the money through Paddle's payout system (bank transfer or
#   Payoneer/Wise). Paddle handles all tax/VAT compliance globally.
#
# HOW TO SET UP PADDLE (step by step):
#   1. Go to paddle.com â†’ Sign up as a seller
#   2. Select "Software & SaaS" as business type
#   3. Add Pakistan as your country (Paddle supports it)
#   4. Verify identity (passport/CNIC)
#   5. Add payout method: Payoneer account OR bank transfer
#   6. Create two products in Paddle dashboard:
#      - "BoundaryTrace Pro" â†’ $49/month (or $499/year)
#      - "BoundaryTrace Certify" â†’ $2,500 one-time
#   7. Copy the Price IDs from Paddle dashboard
#   8. Get your API key from Paddle â†’ Developers â†’ Authentication
#   9. Add to Railway env vars (see below)
#
# OTHER OPTIONS IF PADDLE DOESN'T WORK:
#   - Lemon Squeezy (lemonsqueezy.com) â€” also works from Pakistan, similar to Paddle
#   - Gumroad â€” simple, works globally, takes 10% fee
#   - PayPal Business â€” accepts Pakistan businesses
#
# ENV VARS TO ADD IN RAILWAY:
#   PADDLE_API_KEY            = pdl_live_xxxxxxxx
#   PADDLE_PRO_PRICE_ID       = pri_xxxxxxxx    (Pro plan price ID)
#   PADDLE_CERTIFY_PRICE_ID   = pri_xxxxxxxx    (Certify price ID)
#   PADDLE_WEBHOOK_SECRET     = whsec_xxxxxxxx  (from Paddle â†’ Notifications)
#   PADDLE_SANDBOX            = false           (set true for testing)
#
# INSTALL:
#   pip install httpx
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

from __future__ import annotations
import os
import hmac
import hashlib
import sqlite3
import datetime
import json
from fastapi import APIRouter, HTTPException, Request, Header
from pydantic import BaseModel

router = APIRouter()

DB_PATH             = os.environ.get("DB_PATH", "usage.db")
PADDLE_API_KEY      = os.environ.get("PADDLE_API_KEY", "")
PADDLE_PRO_PRICE    = os.environ.get("PADDLE_PRO_PRICE_ID", "")
PADDLE_CERT_PRICE   = os.environ.get("PADDLE_CERTIFY_PRICE_ID", "")
PADDLE_WEBHOOK_SEC  = os.environ.get("PADDLE_WEBHOOK_SECRET", "")
PADDLE_SANDBOX      = os.environ.get("PADDLE_SANDBOX", "false").lower() == "true"

PADDLE_BASE = "https://sandbox-api.paddle.com" if PADDLE_SANDBOX else "https://api.paddle.com"

# â”€â”€ DB helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _init_billing_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS subscriptions (
            sub_id       TEXT PRIMARY KEY,
            api_key      TEXT,
            email        TEXT,
            plan         TEXT,
            status       TEXT,
            paddle_sub   TEXT,
            created      TEXT,
            renews_at    TEXT,
            cancelled_at TEXT
        )
    """)
    conn.commit()
    conn.close()

_init_billing_db()

# â”€â”€ Paddle API helper â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

async def _paddle_post(path: str, body: dict) -> dict:
    try:
        import httpx
        async with httpx.AsyncClient() as client:
            r = await client.post(
                f"{PADDLE_BASE}{path}",
                headers={
                    "Authorization": f"Bearer {PADDLE_API_KEY}",
                    "Content-Type": "application/json",
                },
                json=body,
                timeout=15,
            )
            return r.json()
    except Exception as e:
        return {"error": str(e)}

# â”€â”€ Request models â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class CheckoutRequest(BaseModel):
    api_key: str
    email:   str
    plan:    str  # "pro" or "certify"

# â”€â”€ Endpoints â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@router.post("/v1/billing/checkout", tags=["Billing"])
async def create_checkout(body: CheckoutRequest):
    """
    Create a Paddle checkout session.
    Returns a payment URL the user opens in their browser or WebView.

    Plans:
      "pro"     â†’ $49/month (1,000 scans/month)
      "certify" â†’ $2,500 one-time (annual certification + PDF report)
    """
    # Validate API key
    conn = sqlite3.connect(DB_PATH)
    row  = conn.execute("SELECT key FROM api_keys WHERE key = ?", (body.api_key,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid API key")

    price_id = PADDLE_PRO_PRICE if body.plan == "pro" else PADDLE_CERT_PRICE
    if not price_id:
        # Paddle not configured â€” return manual payment instructions
        return {
            "payment_url": None,
            "manual": True,
            "instructions": (
                f"Paddle not configured yet. To purchase BoundaryTrace {body.plan.title()}, "
                f"email anonymous@BoundaryTrace.ai with your API key: {body.api_key}"
            ),
        }

    if not PADDLE_API_KEY:
        raise HTTPException(status_code=503, detail="Payment provider not configured")

    paddle_body = {
        "items":       [{"price_id": price_id, "quantity": 1}],
        "customer":    {"email": body.email},
        "custom_data": {"api_key": body.api_key, "plan": body.plan},
    }
    result = await _paddle_post("/transactions", paddle_body)

    checkout_url = result.get("data", {}).get("checkout", {}).get("url")
    if not checkout_url:
        raise HTTPException(status_code=502, detail=f"Paddle error: {result}")

    return {
        "payment_url":  checkout_url,
        "plan":         body.plan,
        "amount":       "$49/month" if body.plan == "pro" else "$2,500 one-time",
        "instructions": "Complete payment at the URL. Your plan upgrades automatically within 60 seconds.",
    }


@router.post("/v1/billing/webhook/paddle", include_in_schema=False)
async def paddle_webhook(request: Request):
    """
    Paddle webhook endpoint.
    Add this URL in Paddle Dashboard â†’ Notifications:
    https://api.BoundaryTrace.app/v1/billing/webhook/paddle

    Events handled:
      transaction.completed â†’ upgrade plan / start certify
      subscription.cancelled â†’ downgrade to free
    """
    raw_body = await request.body()
    sig_header = request.headers.get("paddle-signature", "")

    # Verify webhook signature
    if PADDLE_WEBHOOK_SEC and sig_header:
        ts_part = ""
        h1_part = ""
        for part in sig_header.split(";"):
            if part.startswith("ts="):
                ts_part = part[3:]
            elif part.startswith("h1="):
                h1_part = part[3:]

        signed_payload = f"{ts_part}:{raw_body.decode()}"
        expected = hmac.new(
            PADDLE_WEBHOOK_SEC.encode(), signed_payload.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, h1_part):
            raise HTTPException(status_code=401, detail="Invalid webhook signature")

    try:
        event = json.loads(raw_body)
    except Exception:
        return {"ok": True}

    event_type  = event.get("event_type", "")
    event_data  = event.get("data", {})
    custom_data = event_data.get("custom_data") or {}

    api_key = custom_data.get("api_key", "")
    plan    = custom_data.get("plan", "pro")

    if not api_key:
        return {"ok": True}

    conn = sqlite3.connect(DB_PATH)

    if event_type == "transaction.completed":
        if plan == "pro":
            # Upgrade to Pro
            conn.execute(
                "UPDATE api_keys SET plan = 'pro' WHERE key = ?", (api_key,)
            )
            conn.commit()
            print(f"[Billing] Upgraded {api_key} to Pro")

        elif plan == "certify":
            # Certify payment received â€” trigger assessment
            # (certify.py handles the actual benchmark run)
            order_id = custom_data.get("order_id", "")
            if order_id:
                conn.execute(
                    "UPDATE certify_orders SET status='paid', paid_at=? WHERE order_id=?",
                    (datetime.datetime.utcnow().isoformat(), order_id)
                )
                conn.commit()
                print(f"[Billing] Certify payment received for order {order_id}")

    elif event_type in ("subscription.cancelled", "subscription.paused"):
        # Downgrade to free
        conn.execute("UPDATE api_keys SET plan = 'free' WHERE key = ?", (api_key,))
        conn.commit()
        print(f"[Billing] Downgraded {api_key} to free")

    conn.close()
    return {"ok": True}


@router.get("/v1/billing/plans", tags=["Billing"])
def get_plans():
    """Return available pricing plans."""
    return {
        "plans": [
            {
                "id":          "free",
                "name":        "Free",
                "price":       "$0/month",
                "scans":       "1,000 scans/month",
                "features":    ["Full 7-layer pipeline", "All channels", "All objectives", "API access"],
                "cta":         "Sign up at /v1/signup",
            },
            {
                "id":          "pro",
                "name":        "Pro",
                "price":       "$49/month",
                "scans":       "50,000 scans/month",
                "features":    ["Everything in Free", "50,000 scans/month", "Priority support", "Usage dashboard"],
                "checkout":    "POST /v1/billing/checkout with plan=pro",
            },
            {
                "id":          "certify",
                "name":        "BoundaryTrace Certify",
                "price":       "$2,500/year",
                "scans":       "Annual assessment",
                "features":    ["Full 410-scenario benchmark", "5 statistical runs", "Scored PDF report", "Per-class breakdown", "Certification badge (SVG)", "Valid 1 year"],
                "checkout":    "POST /v1/certify/start",
            },
        ]
    }


