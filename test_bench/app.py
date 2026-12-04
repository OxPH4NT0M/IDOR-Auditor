"""
Multi-Tenant Mock Application for IDOR & Privilege Escalation Auditing
Simulates real-world authorization flaws (BOLA / BFLA) and secure endpoints.
"""

from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import Optional, Dict

app = FastAPI(
    title="IDOR Auditing Lab Target",
    description="Multi-tenant test bench for evaluating Burp Suite authorization extensions.",
    version="1.0.0"
)

# Simulated in-memory database
USERS_DB = {
    101: {
        "id": 101,
        "username": "alice",
        "email": "alice@corp.local",
        "role": "user",
        "bio": "Lead Security Architect. Private project notes: Project Titan internal docs."
    },
    102: {
        "id": 102,
        "username": "bob",
        "email": "bob@corp.local",
        "role": "user",
        "bio": "Junior QA Analyst. Public profile only."
    },
    999: {
        "id": 999,
        "username": "admin",
        "email": "admin@corp.local",
        "role": "admin",
        "bio": "System Administrator. Root access keys: SEC-9981-RESTRICTED."
    }
}

TOKEN_TO_USER_ID = {
    "token_alice_123": 101,
    "token_bob_456": 102,
    "token_admin_999": 999
}

INVOICES_DB = {
    1001: {"id": 1001, "owner_id": 101, "amount": 4500.00, "description": "Enterprise Pentest License", "status": "Paid"},
    1002: {"id": 1002, "owner_id": 102, "amount": 79.99, "description": "Standard Workstation Backup", "status": "Pending"},
    9001: {"id": 9001, "owner_id": 999, "amount": 95000.00, "description": "Datacenter Uplink & Transit", "status": "Paid"}
}

class ProfileUpdateRequest(BaseModel):
    bio: Optional[str] = None
    email: Optional[str] = None


def get_current_user(authorization: Optional[str] = Header(None)) -> dict:
    """Extract and validate Bearer token from Authorization header."""
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid token format. Expected: Bearer <token>")
    
    token = parts[1]
    user_id = TOKEN_TO_USER_ID.get(token)
    if not user_id or user_id not in USERS_DB:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    
    return USERS_DB[user_id]


# -------------------------------------------------------------
# Web UI / Documentation Dashboard
# -------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def index():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>IDOR Auditing Lab</title>
        <style>
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; max-width: 900px; margin: 0 auto; }
            h1 { color: #38bdf8; border-bottom: 2px solid #334155; padding-bottom: 0.5rem; }
            h2 { color: #94a3b8; margin-top: 1.5rem; }
            .card { background: #1e293b; border-radius: 8px; padding: 1.2rem; margin-bottom: 1rem; border-left: 4px solid #38bdf8; }
            .vuln { border-left-color: #ef4444; }
            .secure { border-left-color: #22c55e; }
            code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #f43f5e; font-family: monospace; }
            table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; }
            th, td { text-align: left; padding: 8px; border-bottom: 1px solid #334155; }
            th { color: #94a3b8; }
            .badge { padding: 2px 8px; border-radius: 4px; font-size: 0.8rem; font-weight: bold; }
            .badge-vuln { background: #7f1d1d; color: #fca5a5; }
            .badge-secure { background: #14532d; color: #86efac; }
        </style>
    </head>
    <body>
        <h1>🛡️ IDOR & Broken Access Control Lab</h1>
        <p>This local target bench allows auditing authorization boundaries using Burp Suite.</p>
        
        <h2>Available Lab Roles & Tokens</h2>
        <div class="card">
            <table>
                <tr><th>User</th><th>User ID</th><th>Role</th><th>Header to Send</th></tr>
                <tr><td><strong>Alice</strong> (Baseline)</td><td>101</td><td>user</td><td><code>Authorization: Bearer token_alice_123</code></td></tr>
                <tr><td><strong>Bob</strong> (Attacker Profile)</td><td>102</td><td>user</td><td><code>Authorization: Bearer token_bob_456</code></td></tr>
                <tr><td><strong>Admin</strong></td><td>999</td><td>admin</td><td><code>Authorization: Bearer token_admin_999</code></td></tr>
            </table>
        </div>

        <h2>Test Endpoints Matrix</h2>
        
        <div class="card vuln">
            <span class="badge badge-vuln">VULNERABLE (BOLA / IDOR)</span>
            <h3>GET /api/v1/profile/{user_id}</h3>
            <p>Returns any user profile without verifying object ownership. Alice browsing <code>/profile/101</code> can be read by Bob.</p>
        </div>

        <div class="card vuln">
            <span class="badge badge-vuln">VULNERABLE (BOLA / IDOR)</span>
            <h3>GET /api/v1/invoices/{invoice_id}</h3>
            <p>Allows accessing invoice records across tenants without ownership validation (Invoices: <code>1001</code>, <code>1002</code>, <code>9001</code>).</p>
        </div>

        <div class="card secure">
            <span class="badge badge-secure">PROPERLY ENFORCED</span>
            <h3>GET /api/v1/secure/profile/{user_id}</h3>
            <p>Enforces authorization check. Returns <code>403 Forbidden</code> if requester does not match <code>user_id</code>.</p>
        </div>

        <div class="card secure">
            <span class="badge badge-secure">PROPERLY ENFORCED (BFLA Check)</span>
            <h3>GET /api/v1/admin/audit-logs</h3>
            <p>Enforces function-level authorization. Returns <code>403 Forbidden</code> unless requester role is <code>admin</code>.</p>
        </div>
    </body>
    </html>
    """


# -------------------------------------------------------------
# 1. Vulnerable Endpoints (IDOR / BOLA)
# -------------------------------------------------------------
@app.get("/api/v1/profile/{user_id}")
def get_user_profile_vulnerable(user_id: int, current_user: dict = Depends(get_current_user)):
    """
    VULNERABLE ENDPOINT:
    Verifies that the request is authenticated, but fails to verify that
    the caller is authorized to view the requested user_id.
    """
    if user_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="User not found")
    
    # IDOR flaw: Any authenticated user can view any other user's full profile
    return {
        "status": "success",
        "data": USERS_DB[user_id],
        "audited_by": "VulnerableAccessController"
    }


@app.get("/api/v1/invoices/{invoice_id}")
def get_invoice_vulnerable(invoice_id: int, current_user: dict = Depends(get_current_user)):
    """
    VULNERABLE ENDPOINT:
    Fails to check if current_user['id'] == invoice['owner_id'].
    """
    invoice = INVOICES_DB.get(invoice_id)
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice record not found")
    
    return {
        "status": "success",
        "invoice": invoice
    }


@app.put("/api/v1/profile/{user_id}")
def update_profile_vulnerable(user_id: int, update: ProfileUpdateRequest, current_user: dict = Depends(get_current_user)):
    """
    VULNERABLE ENDPOINT:
    Allows horizontal privilege escalation / tampering with another user's data.
    """
    if user_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="User not found")
    
    user = USERS_DB[user_id]
    if update.bio is not None:
        user["bio"] = update.bio
    if update.email is not None:
        user["email"] = update.email
        
    return {
        "status": "updated",
        "user": user
    }


# -------------------------------------------------------------
# 2. Properly Secured Endpoints (Access Control Enforced)
# -------------------------------------------------------------
@app.get("/api/v1/secure/profile/{user_id}")
def get_user_profile_secure(user_id: int, current_user: dict = Depends(get_current_user)):
    """
    SECURE ENDPOINT:
    Validates that current_user['id'] matches user_id or is an administrator.
    """
    if user_id not in USERS_DB:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Proper Access Control Check:
    if current_user["id"] != user_id and current_user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"Forbidden: User {current_user['username']} (ID: {current_user['id']}) is not authorized to access Profile {user_id}."
        )
    
    return {
        "status": "success",
        "data": USERS_DB[user_id],
        "enforced": True
    }


@app.get("/api/v1/secure/invoices/{invoice_id}")
def get_invoice_secure(invoice_id: int, current_user: dict = Depends(get_current_user)):
    """
    SECURE ENDPOINT:
    Validates ownership of the financial record before returning data.
    """
    invoice = INVOICES_DB.get(invoice_id)
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice record not found")
        
    if invoice["owner_id"] != current_user["id"] and current_user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Forbidden: You do not own this invoice record."
        )
        
    return {
        "status": "success",
        "invoice": invoice,
        "enforced": True
    }


@app.get("/api/v1/admin/audit-logs")
def get_admin_audit_logs(current_user: dict = Depends(get_current_user)):
    """
    SECURE ENDPOINT (BFLA Protection):
    Requires 'admin' role. Rejects ordinary users with 403 Forbidden.
    """
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Forbidden: Administrative privileges required.")
    
    return {
        "status": "success",
        "audit_logs": [
            {"event": "System startup", "actor": "system", "timestamp": "2026-09-25T10:00:00Z"},
            {"event": "User login: alice", "actor": "alice", "timestamp": "2026-09-25T10:15:22Z"},
            {"event": "User login: bob", "actor": "bob", "timestamp": "2026-09-25T10:18:04Z"}
        ]
    }
