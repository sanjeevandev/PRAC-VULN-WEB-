"""Independent HTTP-level tests for Batch 2 modules:
- Chapter 05: Broken Access Control
- Chapter 05: IDOR
- Chapter 03: Authentication Weaknesses (password reset & user enumeration)
- Chapter 04: Session Management (fixation, cookie flags, logout revocation)
"""

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from app import create_app
from app.db import get_db
from app.modules.ch03_authentication import issue_secure_reset_token


class Batch2ModulesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmpdir.name, "batch2_store.db")
        upload_dir = os.path.join(self.tmpdir.name, "uploads")
        self.app = create_app(
            {
                "TESTING": True,
                "DB_PATH": db_path,
                "UPLOAD_FOLDER": upload_dir,
                "DEFAULT_MODE": "vulnerable",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _login(self, email: str, password: str):
        resp = self.client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(resp.status_code, 200)

    # --- Broken Access Control ---

    def test_broken_access_control_customer_vs_admin(self):
        # Unauthenticated rejected in both modes
        unauth = self.client.get("/api/admin/metrics")
        self.assertEqual(unauth.status_code, 401)

        # Log in as normal customer (alex)
        self._login("alex@northstar.local", "customer123")

        # Mode A allows customer to reach restricted admin metrics & report
        r_vuln_api = self.client.get(
            "/api/admin/metrics",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln_api.status_code, 200)
        self.assertEqual(r_vuln_api.get_json()["metrics"]["total_users"], 3)

        r_vuln_page = self.client.get(
            "/admin/reports",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln_page.status_code, 200)

        # Mode B blocks customer with 403
        r_sec_api = self.client.get(
            "/api/admin/metrics",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec_api.status_code, 403)

        r_sec_page = self.client.get(
            "/admin/reports",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec_page.status_code, 403)

        # Admin succeeds in Mode B
        self.client.get("/logout")
        self._login("admin@northstar.local", "NorthstarAdmin!2026")
        r_admin = self.client.get(
            "/api/admin/metrics",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_admin.status_code, 200)

    # --- IDOR ---

    def test_idor_other_customer_order(self):
        # Order #2 belongs to jordan (user_id=3); alex is user_id=2
        self._login("alex@northstar.local", "customer123")

        # Own order #1 works in both modes
        own_sec = self.client.get(
            "/api/orders/1",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(own_sec.status_code, 200)
        self.assertEqual(own_sec.get_json()["order"]["order_ref"], "NS-2026-1001")

        # Another customer's order #2 exposed in Mode A, blocked in Mode B
        other_vuln = self.client.get(
            "/api/orders/2",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(other_vuln.status_code, 200)
        self.assertEqual(other_vuln.get_json()["order"]["order_ref"], "NS-2026-1002")

        other_sec = self.client.get(
            "/api/orders/2",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(other_sec.status_code, 403)

        other_page_sec = self.client.get(
            "/orders/2",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(other_page_sec.status_code, 403)

        # Admin can read any order in Mode B
        self.client.get("/logout")
        self._login("admin@northstar.local", "NorthstarAdmin!2026")
        admin_read = self.client.get(
            "/api/orders/2",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(admin_read.status_code, 200)

    # --- Authentication Weaknesses ---

    def test_auth_user_enumeration_and_predictable_token(self):
        # Mode A leaks account existence and returns predictable token
        missing_a = self.client.post(
            "/api/auth/reset-request",
            json={"email": "nobody@northstar.local"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(missing_a.status_code, 404)

        exists_a = self.client.post(
            "/api/auth/reset-request",
            json={"email": "alex@northstar.local"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(exists_a.status_code, 200)
        token_a = exists_a.get_json()["reset_token"]
        self.assertEqual(token_a, "RESET-2-2026")

        # Predictable token updates password and is reusable in Mode A
        c1 = self.client.post(
            "/api/auth/reset-confirm",
            json={"token": token_a, "new_password": "TempPass1!"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(c1.status_code, 200)
        c2 = self.client.post(
            "/api/auth/reset-confirm",
            json={"token": token_a, "new_password": "TempPass2!"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(c2.status_code, 200)

    def test_auth_secure_generic_response_single_use_and_expiry(self):
        # Mode B returns identical generic status for existing and missing emails
        missing_b = self.client.post(
            "/api/auth/reset-request",
            json={"email": "nobody@northstar.local"},
            headers={"X-Lab-Mode": "secure"},
        )
        exists_b = self.client.post(
            "/api/auth/reset-request",
            json={"email": "alex@northstar.local"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(missing_b.status_code, 200)
        self.assertEqual(exists_b.status_code, 200)
        self.assertEqual(missing_b.get_json()["status"], exists_b.get_json()["status"])
        self.assertNotIn("reset_token", exists_b.get_json())

        # Issue valid random token, confirm once, verify reuse is rejected
        with self.app.app_context():
            raw_token = issue_secure_reset_token(user_id=2, ttl_minutes=15)

        first = self.client.post(
            "/api/auth/reset-confirm",
            json={"token": raw_token, "new_password": "NewStrongPassword!1"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(first.status_code, 200)

        reuse = self.client.post(
            "/api/auth/reset-confirm",
            json={"token": raw_token, "new_password": "AnotherPassword!2"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(reuse.status_code, 400)

        # Verify updated password works in Mode B login
        login_ok = self.client.post(
            "/api/auth/login",
            json={"email": "alex@northstar.local", "password": "NewStrongPassword!1"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(login_ok.status_code, 200)

        # Expired token rejected
        with self.app.app_context():
            expired_token = issue_secure_reset_token(user_id=2, ttl_minutes=-5)
            db = get_db()
            past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
            db.execute("UPDATE password_resets SET expires_at = ? WHERE is_hashed = 1 AND used = 0", (past,))
            db.commit()

        exp_resp = self.client.post(
            "/api/auth/reset-confirm",
            json={"token": expired_token, "new_password": "ExpiredTestPassword!1"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(exp_resp.status_code, 400)
        self.assertEqual(exp_resp.get_json()["error"], "token_expired")

    # --- Session Management ---

    def test_session_fixation_flags_and_revocation_mode_a(self):
        # Set caller-supplied fixation cookie
        fixed_sid = "attacker-fixed-sid-12345"
        self.client.set_cookie("lab_sid", fixed_sid)

        issue = self.client.post(
            "/api/session/issue",
            json={"email": "alex@northstar.local", "password": "customer123"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(issue.status_code, 200)
        set_cookie = issue.headers.get("Set-Cookie", "")
        self.assertIn(f"lab_sid={fixed_sid}", set_cookie)
        self.assertNotIn("HttpOnly", set_cookie)

        # Logout in Mode A does not revoke token server-side
        self.client.post("/api/session/logout", headers={"X-Lab-Mode": "vulnerable"})
        self.client.set_cookie("lab_sid", fixed_sid)
        replay = self.client.get("/api/session/info", headers={"X-Lab-Mode": "vulnerable"})
        self.assertEqual(replay.status_code, 200)
        self.assertTrue(replay.get_json()["authenticated"])

    def test_session_rotation_flags_and_revocation_mode_b(self):
        fixed_sid = "attacker-fixed-sid-99999"
        self.client.set_cookie("lab_sid", fixed_sid)

        issue = self.client.post(
            "/api/session/issue",
            json={"email": "alex@northstar.local", "password": "customer123"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(issue.status_code, 200)
        set_cookie = issue.headers.get("Set-Cookie", "")
        self.assertNotIn(f"lab_sid={fixed_sid}", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)

        # Extract rotated token
        rotated_sid = set_cookie.split("lab_sid=", 1)[1].split(";", 1)[0]
        self.assertNotEqual(rotated_sid, fixed_sid)

        info_ok = self.client.get("/api/session/info", headers={"X-Lab-Mode": "secure"})
        self.assertEqual(info_ok.status_code, 200)

        # Logout revokes token server-side
        self.client.post("/api/session/logout", headers={"X-Lab-Mode": "secure"})
        self.client.set_cookie("lab_sid", rotated_sid)
        replay = self.client.get("/api/session/info", headers={"X-Lab-Mode": "secure"})
        self.assertEqual(replay.status_code, 401)


if __name__ == "__main__":
    unittest.main()
