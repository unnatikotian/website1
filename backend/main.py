"""
main.py -- FastAPI backend for the age ZKP system.

Architecture:
  - The dataset (with real DOBs) lives ONLY here, in server-side SQLite.
  - POST /api/issue looks up a record's real DOB and builds a ZK proof
    server-side. The DOB itself is never included in any API response.
  - POST /api/verify checks a proof server-side (the browser no longer
    needs to run any crypto itself).
  - Every issuance and verification is logged to SQLite for audit purposes.
    This is safe to log in full because a valid ZK proof provably reveals
    nothing about the underlying DOB -- that's the point of the scheme.

Run with:
    uvicorn main:app --host 0.0.0.0 --port 8000 --reload
"""

import base64
import csv
import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from age_zkp import AgeProof, BitProof, prove_age_at_least, verify_age_proof

BASE_DIR = Path(__file__).parent
CSV_PATH = BASE_DIR / "dataset.csv"
DB_PATH = BASE_DIR / "app.db"

app = FastAPI(title="Age ZKP Backend")

# Demo-only: allow any origin so the static frontend can be hosted anywhere
# and still call this API. Restrict this to your real frontend's origin
# before deploying beyond a demo.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ----------------------------------------------------------------------
# Database setup
# ----------------------------------------------------------------------

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                masked_uid TEXT,             -- display label only; NOT unique in this dataset
                dob TEXT NOT NULL,           -- server-side only, never returned via API
                state TEXT,
                consent_status TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS issuance_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id INTEGER,
                masked_uid TEXT,
                threshold INTEGER,
                success INTEGER,
                reason TEXT,
                created_at TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS verification_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                proof_hash TEXT,
                threshold INTEGER,
                valid INTEGER,
                proof_blob TEXT,   -- safe to store in full: a valid ZK proof reveals no DOB
                created_at TEXT
            )
        """)
        # Load the dataset once, if the records table is empty.
        count = db.execute("SELECT COUNT(*) AS c FROM records").fetchone()["c"]
        if count == 0:
            with open(CSV_PATH, newline="", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                rows = [
                    (row["Masked_UID"], row["DOB"], row["State"], row["Consent_Status"])
                    for row in reader
                ]
            db.executemany(
                "INSERT INTO records (masked_uid, dob, state, consent_status) VALUES (?, ?, ?, ?)",
                rows,
            )
        # Backfill: if issuance_log still references old masked_uid text keys
        # from a prior schema, this is a fresh demo DB so no migration needed.


init_db()


# ----------------------------------------------------------------------
# Proof <-> transport blob serialization (must match the JS frontend format)
# ----------------------------------------------------------------------

def proof_to_blob(proof: AgeProof) -> str:
    obj = {
        "v": 1,
        "threshold": proof.threshold,
        "nBits": proof.n_bits,
        "bitCommitments": [format(c, "x") for c in proof.bit_commitments],
        "bitProofs": [
            {
                "a0": format(bp.a0, "x"), "a1": format(bp.a1, "x"),
                "c0": format(bp.c0, "x"), "c1": format(bp.c1, "x"),
                "z0": format(bp.z0, "x"), "z1": format(bp.z1, "x"),
            }
            for bp in proof.bit_proofs
        ],
        "ageCommitment": format(proof.age_commitment, "x"),
    }
    return base64.b64encode(json.dumps(obj).encode()).decode()


def blob_to_proof(blob: str) -> AgeProof:
    try:
        obj = json.loads(base64.b64decode(blob.strip()).decode())
        bit_commitments = [int(x, 16) for x in obj["bitCommitments"]]
        bit_proofs = [
            BitProof(
                int(bp["a0"], 16), int(bp["a1"], 16),
                int(bp["c0"], 16), int(bp["c1"], 16),
                int(bp["z0"], 16), int(bp["z1"], 16),
            )
            for bp in obj["bitProofs"]
        ]
        age_commitment = int(obj["ageCommitment"], 16)
        return AgeProof(obj["threshold"], obj["nBits"], bit_commitments, bit_proofs, age_commitment)
    except Exception as e:
        raise ValueError(f"Malformed proof blob: {e}")


# ----------------------------------------------------------------------
# API models
# ----------------------------------------------------------------------

class IssueRequest(BaseModel):
    record_id: int
    threshold: int = 18


class VerifyRequest(BaseModel):
    proof: str


# ----------------------------------------------------------------------
# Endpoints
# ----------------------------------------------------------------------

@app.get("/api/records")
def list_records(limit: int = 50, offset: int = 0):
    """Public listing -- deliberately excludes DOB."""
    with get_db() as db:
        rows = db.execute(
            "SELECT id, masked_uid, state, consent_status FROM records ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        total = db.execute("SELECT COUNT(*) AS c FROM records").fetchone()["c"]
    return {"total": total, "records": [dict(r) for r in rows]}


@app.post("/api/issue")
def issue_proof(req: IssueRequest):
    with get_db() as db:
        row = db.execute(
            "SELECT dob, masked_uid FROM records WHERE id = ?", (req.record_id,)
        ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="No record with that id.")

    dob = date.fromisoformat(row["dob"])
    masked_uid = row["masked_uid"]
    now = datetime.utcnow().isoformat()

    try:
        proof = prove_age_at_least(dob, threshold=req.threshold, as_of=date.today(), n_bits=8)
        blob = proof_to_blob(proof)
        with get_db() as db:
            db.execute(
                "INSERT INTO issuance_log (record_id, masked_uid, threshold, success, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (req.record_id, masked_uid, req.threshold, 1, None, now),
            )
        return {"success": True, "proof": blob}
    except ValueError as e:
        with get_db() as db:
            db.execute(
                "INSERT INTO issuance_log (record_id, masked_uid, threshold, success, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (req.record_id, masked_uid, req.threshold, 0, str(e), now),
            )
        return {"success": False, "reason": "This record does not satisfy the requested age threshold."}


@app.post("/api/verify")
def verify_proof(req: VerifyRequest):
    now = datetime.utcnow().isoformat()
    proof_hash = hashlib.sha256(req.proof.encode()).hexdigest()

    try:
        proof = blob_to_proof(req.proof)
    except ValueError:
        with get_db() as db:
            db.execute(
                "INSERT INTO verification_log (proof_hash, threshold, valid, proof_blob, created_at) VALUES (?, ?, ?, ?, ?)",
                (proof_hash, None, 0, req.proof, now),
            )
        raise HTTPException(status_code=400, detail="Could not parse this as a proof.")

    valid = verify_age_proof(proof)
    with get_db() as db:
        db.execute(
            "INSERT INTO verification_log (proof_hash, threshold, valid, proof_blob, created_at) VALUES (?, ?, ?, ?, ?)",
            (proof_hash, proof.threshold, int(valid), req.proof, now),
        )
    return {"valid": valid, "threshold": proof.threshold}


@app.get("/api/audit/issuances")
def audit_issuances(limit: int = 20):
    with get_db() as db:
        rows = db.execute(
            "SELECT record_id, masked_uid, threshold, success, reason, created_at FROM issuance_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return {"issuances": [dict(r) for r in rows]}


@app.get("/api/audit/verifications")
def audit_verifications(limit: int = 20):
    with get_db() as db:
        rows = db.execute(
            "SELECT proof_hash, threshold, valid, created_at FROM verification_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return {"verifications": [dict(r) for r in rows]}


@app.get("/api/health")
def health():
    return {"status": "ok"}
