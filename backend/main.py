import json
from fastapi import FastAPI
from pydantic import BaseModel

from backend.db.database import SessionLocal, ScanLog, init_db
from backend.risk_engine.scorer import calculate_risk

app = FastAPI(title="AI-Based Multi-Layer QR Code Security API")


@app.on_event("startup")
def on_startup():
    init_db()


class AnalyzeRequest(BaseModel):
    input_url: str
    final_url: str | None = None
    hop_count: int = 0
    destination_drift_flag: bool = False
    homograph_suspect: bool = False
    domain_risk_prob: float = 0.0


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/analyze")
def analyze_qr(payload: AnalyzeRequest):
    qr_data = {
        "hop_count": payload.hop_count,
        "destination_drift_flag": payload.destination_drift_flag,
    }
    domain_data = {
        "homograph_suspect": payload.homograph_suspect,
        "domain_risk_prob": payload.domain_risk_prob,
    }

    result = calculate_risk(qr_data, domain_data)
    final_url = payload.final_url or payload.input_url

    db = SessionLocal()
    try:
        log = ScanLog(
            input_url=payload.input_url,
            final_url=final_url,
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            details_json=json.dumps(result["reasons"]),
        )
        db.add(log)
        db.commit()
        db.refresh(log)
        scan_id = log.id
    finally:
        db.close()

    return {
        "scan_id": scan_id,
        "input_url": payload.input_url,
        "final_url": final_url,
        **result,
    }


@app.get("/api/logs")
def get_logs(limit: int = 20):
    db = SessionLocal()
    try:
        rows = db.query(ScanLog).order_by(ScanLog.id.desc()).limit(limit).all()
        return [
            {
                "id": r.id,
                "input_url": r.input_url,
                "final_url": r.final_url,
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "reasons": json.loads(r.details_json or "[]"),
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    finally:
        db.close()