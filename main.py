# main.py
from fastapi import FastAPI, UploadFile, File, Query
from fastapi.responses import FileResponse, JSONResponse
import pandas as pd
import os
from typing import Optional
import uvicorn
import csv
from io import BytesIO

app = FastAPI(title="Log Classifier")

def classify_and_confidence(log: str):
    """Return (label, confidence) based on simple heuristics."""
    if not isinstance(log, str):
        return "Workflow", 0.60
    s = log.lower()
    # strong indicators
    if "error" in s or "failed" in s or "abort" in s:
        return "System Error", 0.98
    if "blocked" in s or "attack" in s or "malicious" in s:
        return "Security Alert", 0.97
    if "admin access" in s or "escalation" in s or "privilege" in s:
        return "Security Alert", 0.92
    if "backup" in s or "uploaded" in s or "created" in s or "completed" in s:
        return "System Notification", 0.90
    if "deprecated" in s or "retired" in s or "no longer" in s or "will be retired" in s:
        return "Deprecation Warning", 0.93
    if "invoice" in s or "order" in s or "ticket" in s or "process" in s or "workflow" in s:
        return "Workflow", 0.75
    # fallback
    return "Workflow", 0.70

@app.get("/")
def read_root():
    return {"message": "🚀 FastAPI Log Classifier is up!"}

@app.post("/classify")
async def classify_log(
    file: UploadFile = File(...),
    format: Optional[str] = Query("csv", pattern="^(csv|xlsx)$"),
    compact: Optional[bool] = Query(True, description="If true, return only source, log_message, target_label, confidence"),
    sort_by_confidence: Optional[bool] = Query(False, description="If true, sort output by confidence descending"),
):
    # Read file into DataFrame (support csv and xlsx input)
    try:
        if file.filename.lower().endswith((".xls", ".xlsx")) or format == "xlsx":
            # read excel
            df = pd.read_excel(file.file)
        else:
            # try reading CSV (handle different encodings/newlines gracefully)
            file.file.seek(0)
            df = pd.read_csv(file.file)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": f"Unable to read input file. Make sure file is valid CSV/XLSX. Detail: {e}"})

    if 'log_message' not in df.columns:
        return JSONResponse(status_code=400, content={"error": "Input must contain 'log_message' column."})

    # Ensure 'source' exists (if not, create empty)
    if 'source' not in df.columns:
        df['source'] = ""

    # Classify
    labels = []
    confidences = []
    for log in df['log_message']:
        label, conf = classify_and_confidence(log)
        labels.append(label)
        # keep numeric float with two decimals
        confidences.append(round(float(conf), 2))

    df['target_label'] = labels
    df['confidence'] = confidences

    # Select compact or full
    if compact:
        # ensure desired column order: source, log_message, target_label, confidence
        out_cols = ['source', 'log_message', 'target_label', 'confidence']
        # if some columns missing (edge-case), fill with blanks
        for c in out_cols:
            if c not in df.columns:
                df[c] = ""
        out_df = df[out_cols].copy()
    else:
        out_df = df.copy()

    # Optionally sort by confidence descending
    if sort_by_confidence:
        out_df = out_df.sort_values(by='confidence', ascending=False).reset_index(drop=True)

    # Save CSV with log_message quoted (QUOTE_ALL) so messages are in double-quotes in CSV
    csv_path = "classified_output.csv"
    try:
        out_df.to_csv(csv_path, index=False, quoting=csv.QUOTE_ALL, encoding='utf-8')
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": f"Failed to write CSV. Detail: {e}"})

    # Also prepare XLSX (optional) - keep as backup
    xlsx_path = "classified_output.xlsx"
    try:
        out_df.to_excel(xlsx_path, index=False, engine="openpyxl")
    except Exception:
        # ignore xlsx creation failure (not critical)
        xlsx_path = None

    # Return CSV by default
    return FileResponse(path=csv_path, filename="classified_output.csv", media_type='text/csv')

if __name__ == "__main__":
    # run for dev convenience
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
