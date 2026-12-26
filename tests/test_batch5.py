"""Independent HTTP-level tests for Batch 5 modules:
- Chapter 24: Security Misconfiguration
- Chapter 02: Clickjacking (framing protections)
- Chapter 16: API Security (BOLA, BFLA, Mass Assignment, Excessive Data Exposure)
"""

import os
import tempfile
import unittest

from app import create_app


class Batch5ModulesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmpdir.name, "batch5_store.db")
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

    # --- Security Misconfiguration ---

    def test_security_misconfiguration_mode_a_vs_mode_b(self):
        r_vuln = self.client.get(
            "/api/system/info",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        vuln_json = r_vuln.get_json()
        self.assertIn("framework", vuln_json)
        self.assertIn("python_version", vuln_json)
        self.assertNotIn("X-Content-Type-Options", r_vuln.headers)

        r_sec = self.client.get(
            "/api/system/info",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 200)
        self.assertEqual(r_sec.get_json(), {"status": "ok"})
        self.assertEqual(r_sec.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(
            r_sec.headers.get("Referrer-Policy"),
            "strict-origin-when-cross-origin",
        )
        self.assertEqual(r_sec.headers.get("Cache-Control"), "no-store")

    # --- Clickjacking ---

    def test_clickjacking_framing_headers_mode_a_vs_mode_b(self):
        for path in ("/account/security", "/lab/clickjacking-preview"):
            r_vuln = self.client.get(path, headers={"X-Lab-Mode": "vulnerable"})
            self.assertEqual(r_vuln.status_code, 200)
            self.assertNotIn("X-Frame-Options", r_vuln.headers)
            self.assertNotIn("frame-ancestors", r_vuln.headers.get("Content-Security-Policy", ""))

            r_sec = self.client.get(path, headers={"X-Lab-Mode": "secure"})
            self.assertEqual(r_sec.status_code, 200)
            self.assertEqual(r_sec.headers.get("X-Frame-Options"), "DENY")
            self.assertIn("frame-ancestors 'none'", r_sec.headers.get("Content-Security-Policy", ""))

    # --- API Security: BOLA + Excessive Data Exposure ---

    def test_api_bola_and_excessive_data_exposure(self):
        # Log in as alex (user_id=2); jordan is user_id=3
        self._login("alex@northstar.local", "customer123")

        # Mode A exposes another user's full record including synthetic password_plain
        r_vuln = self.client.get(
            "/api/v1/users/3",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        user_a = r_vuln.get_json()["user"]
        self.assertEqual(user_a["username"], "jordan")
        self.assertIn("password_plain", user_a)
        self.assertIn("shipping_address", user_a)

        # Mode B blocks reading another user's record (BOLA fixed)
        r_sec_other = self.client.get(
            "/api/v1/users/3",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec_other.status_code, 403)

        # Mode B reading own record uses minimal DTO (Excessive Data Exposure fixed)
        r_sec_self = self.client.get(
            "/api/v1/users/2",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec_self.status_code, 200)
        user_b = r_sec_self.get_json()["user"]
        self.assertEqual(set(user_b.keys()), {"id", "username", "full_name", "role"})

    # --- API Security: Mass Assignment ---

    def test_api_mass_assignment(self):
        self._login("alex@northstar.local", "customer123")

        # Mode B ignores privileged role field and keeps role='customer'
        r_sec = self.client.patch(
            "/api/v1/users/2",
            json={"full_name": "Alex R.", "role": "admin", "department": "Security"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 200)
        sec_json = r_sec.get_json()
        self.assertEqual(sec_json["user"]["role"], "customer")
        self.assertEqual(sec_json["user"]["full_name"], "Alex R.")
        self.assertIn("role", sec_json["ignored_fields"])

        # Mode B blocks patching another user
        r_sec_other = self.client.patch(
            "/api/v1/users/3",
            json={"full_name": "Tampered"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec_other.status_code, 403)

        # Mode A allows mass assignment of role
        r_vuln = self.client.patch(
            "/api/v1/users/2",
            json={"role": "admin"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertEqual(r_vuln.get_json()["user"]["role"], "admin")

    # --- API Security: BFLA ---

    def test_api_bfla_admin_users_endpoint(self):
        self._login("alex@northstar.local", "customer123")

        r_vuln = self.client.get(
            "/api/v1/admin/users",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertEqual(r_vuln.get_json()["count"], 3)

        r_sec = self.client.get(
            "/api/v1/admin/users",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 403)

        # Admin succeeds in Mode B
        self.client.get("/logout")
        self._login("admin@northstar.local", "NorthstarAdmin!2026")
        r_admin = self.client.get(
            "/api/v1/admin/users",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_admin.status_code, 200)


if __name__ == "__main__":
    unittest.main()
