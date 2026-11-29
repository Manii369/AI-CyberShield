import hmac
import os

from fastapi import FastAPI, Header, HTTPException
from cybershield_sdk import (
    CyberShieldAPIError,
    CyberShieldClient,
    CyberShieldError,
)


client = CyberShieldClient(
    os.environ["CYBERSHIELD_API_URL"],
    os.environ["CYBERSHIELD_API_TOKEN"],
    timeout=float(os.environ.get("CYBERSHIELD_TIMEOUT_SECONDS", "5")),
)
app = FastAPI(title="AI CyberShield FastAPI integration example")


@app.post("/integration-test")
def verify_integration(authorization: str = Header(default="")):
    trigger = os.environ.get("INTEGRATION_TEST_TRIGGER_TOKEN", "")
    supplied = authorization.encode("utf-8")
    expected = f"Bearer {trigger}".encode("utf-8")
    if not trigger or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")

    try:
        return client.submit_event(
            {
                "event_type": "integration_test",
                "risk_level": "low",
                "action_taken": "allowed",
                "metadata": {
                    "method": "POST",
                    "route": "integration_check",
                    "status": 200,
                    "parameter_count": 0,
                },
            }
        )
    except CyberShieldAPIError as error:
        raise HTTPException(
            status_code=502,
            detail={"code": error.code, "message": "Event submission failed."},
        ) from None
    except CyberShieldError:
        raise HTTPException(
            status_code=502, detail="AI CyberShield is unavailable."
        ) from None


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
