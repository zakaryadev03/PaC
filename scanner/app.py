from fastapi import FastAPI, UploadFile, File
from typing import List
import yaml
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware

from kubernetes_scanner import load_kubernetes_manifest_from_text  


class ScanRequest(BaseModel):
    manifest: str
    
app = FastAPI(title="K8s Manifest Security Checker")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def health():
    return {"status": "ok"}

@app.post("/scan/text")
async def scan_from_text(request: ScanRequest):
    results = load_kubernetes_manifest_from_text(request.manifest)
    return {"status": "success", "results": results}

@app.post("/scan/file")
async def scan_from_file(file: UploadFile = File(...)):
    content = (await file.read()).decode("utf-8")
    results = load_kubernetes_manifest_from_text(content)
    return {"status": "success", "results": results}
