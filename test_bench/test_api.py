"""
Verification Suite for IDOR Auditing Lab Target
Uses FastAPI TestClient to verify authorization behaviors in the test bench.
"""

import sys
import unittest
from fastapi.testclient import TestClient

try:
    from app import app
except ImportError:
    from test_bench.app import app

client = TestClient(app)

class TestAuthAndIDORBehavior(unittest.TestCase):
    
    def test_unauthenticated_request_rejected(self):
        """Unauthenticated requests must return 401 Unauthorized"""
        response = client.get("/api/v1/profile/101")
        self.assertEqual(response.status_code, 401)

    def test_alice_accesses_own_profile(self):
        """Alice accessing Alice's profile should succeed (200 OK)"""
        headers = {"Authorization": "Bearer token_alice_123"}
        response = client.get("/api/v1/profile/101", headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["username"], "alice")

    def test_vulnerable_idor_bob_accesses_alice_profile(self):
        """
        VULNERABLE TEST: Bob accessing Alice's profile succeeds on /api/v1/profile/101.
        This confirms the intentional IDOR flaw exists for the Burp extension to catch.
        """
        headers = {"Authorization": "Bearer token_bob_456"}
        response = client.get("/api/v1/profile/101", headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["username"], "alice")

    def test_vulnerable_idor_bob_accesses_alice_invoice(self):
        """Bob accessing Alice's invoice 1001 succeeds on vulnerable endpoint."""
        headers = {"Authorization": "Bearer token_bob_456"}
        response = client.get("/api/v1/invoices/1001", headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["invoice"]["owner_id"], 101)

    def test_secured_endpoint_enforces_authorization(self):
        """
        SECURE TEST: Bob attempting to access Alice's secure profile is blocked (403 Forbidden).
        """
        headers = {"Authorization": "Bearer token_bob_456"}
        response = client.get("/api/v1/secure/profile/101", headers=headers)
        self.assertEqual(response.status_code, 403)

    def test_secured_invoice_enforces_authorization(self):
        """Bob attempting to access Alice's secure invoice is blocked (403 Forbidden)."""
        headers = {"Authorization": "Bearer token_bob_456"}
        response = client.get("/api/v1/secure/invoices/1001", headers=headers)
        self.assertEqual(response.status_code, 403)

    def test_admin_function_blocks_regular_user(self):
        """Bob attempting to access Admin audit logs is blocked with 403 Forbidden."""
        headers = {"Authorization": "Bearer token_bob_456"}
        response = client.get("/api/v1/admin/audit-logs", headers=headers)
        self.assertEqual(response.status_code, 403)

    def test_admin_accesses_audit_logs(self):
        """Admin accessing Admin audit logs succeeds (200 OK)."""
        headers = {"Authorization": "Bearer token_admin_999"}
        response = client.get("/api/v1/admin/audit-logs", headers=headers)
        self.assertEqual(response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
