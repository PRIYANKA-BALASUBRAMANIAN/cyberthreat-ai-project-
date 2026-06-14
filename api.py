import json
import os
import io
from typing import List
from fastapi import FastAPI, UploadFile, File, Form
from fastapi.responses import Response, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from policy_gateway import PolicyGateway
from dlp_engine import get_live_whitelist

gateway = PolicyGateway()
WHITELIST_FILE = "whitelist.json"

app = FastAPI(title="Shadow Data DLP Gateway")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")

class ScanRequest(BaseModel):
    text: str
    user: str = "employee_01"

class WhitelistAdd(BaseModel):
    item: str

@app.get("/")
def root():
    return FileResponse("static/index.html")

@app.post("/api/scan")
def scan_text(req: ScanRequest):
    result = gateway.evaluate(req.text, user=req.user)
    return result

@app.post("/api/scan/bulk")
async def scan_bulk(files: List[UploadFile] = File(...)):
    bulk_results = []
    for f in files:
        content = (await f.read()).decode("utf-8", errors="ignore")
        res = gateway.evaluate(content, user="bulk_auditor_service")
        bulk_results.append({
            "filename": f.filename,
            "total_risk_score": res["total_risk_score"],
            "action": res["action"],
            "flag_count": len(res["flags"]),
            "flag_types": list(set(fl["type"] for fl in res["flags"])) if res["flags"] else [],
        })
    return {"results": bulk_results}

@app.get("/api/stats")
def get_stats():
    return gateway.get_stats()

@app.get("/api/incidents")
def get_incidents():
    return {"incidents": gateway.get_incidents()}

@app.get("/api/whitelist")
def get_whitelist():
    return {"whitelist": get_live_whitelist()}

@app.post("/api/whitelist")
def add_whitelist(req: WhitelistAdd):
    wl = get_live_whitelist()
    if req.item.strip() and req.item not in wl:
        wl.append(req.item.strip())
        with open(WHITELIST_FILE, "w") as f:
            json.dump(wl, f)
    return {"whitelist": get_live_whitelist()}

@app.delete("/api/whitelist")
def clear_whitelist():
    with open(WHITELIST_FILE, "w") as f:
        json.dump([], f)
    return {"whitelist": []}

@app.get("/api/export")
def export_csv():
    path = gateway.export_csv()
    if not path:
        return {"error": "No incidents to export"}
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    return Response(content=content, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=incidents_export.csv"})

@app.get("/api/forecast")
def get_forecast():
    return gateway.calculate_predictive_forecast()

@app.get("/api/export/threat")
def export_threat():
    path = gateway.export_extraction_summary()
    if not path:
        return {"error": "No data available to extract yet."}
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    return Response(content=content, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=threat_extraction_summary.csv"})

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api:app", host="0.0.0.0", port=8080, reload=True)
