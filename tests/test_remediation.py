"""Remediation verification tests (Stages 1-3):
- Mode A vs Mode B CORS policy
- Legacy /files upload hardening in Mode B
- Global baseline Mode B security headers (preserving CSP)
- Placeholder SECRET_KEY warning & LAB_ALLOW_MODE_HEADER=false lock
- SQLi category-filter & login error divergence
- Unauthenticated /api/v1/* checks
- CSRF token rotation on login/logout
- Shared auth_service module refactor
"""

import io
import os
import tempfile
import unittest
import warnings

from app import create_app
from app.modules.ch07_injection import sqli as ch07_sqli
from app.services import auth_service


class RemediationTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "remediation_store.db")
        self.upload_dir = os.path.join(self.tmpdir.name, "uploads")
        self.app = create_app(
            {
                "TESTING": True,
                "DB_PATH": self.db_path,
                "UPLOAD_FOLDER": self.upload_dir,
                "DEFAULT_MODE": "vulnerable",
                "CORS_ALLOWED_ORIGINS": ("http://127.0.0.1:8080", "http://lab.internal:8080"),
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_cors_mode_a_wildcard_vs_mode_b_allowlist(self):
        # Mode A preserves wildcard CORS demonstration
        r_a = self.client.get(
            "/api/health",
            headers={"Origin": "http://untrusted.example", "X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_a.status_code, 200)
        self.assertEqual(r_a.headers.get("Access-Control-Allow-Origin"), "*")

        # Mode B allows only explicitly configured lab origins
        r_allowed = self.client.get(
            "/api/health",
            headers={"Origin": "http://127.0.0.1:8080", "X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_allowed.status_code, 200)
        self.assertEqual(
            r_allowed.headers.get("Access-Control-Allow-Origin"),
            "http://127.0.0.1:8080",
        )
        self.assertEqual(r_allowed.headers.get("Vary"), "Origin")

        # Mode B denies disallowed origin (no Access-Control-Allow-Origin header)
        r_disallowed = self.client.get(
            "/api/health",
            headers={"Origin": "http://untrusted.example", "X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_disallowed.status_code, 200)
        self.assertNotIn("Access-Control-Allow-Origin", r_disallowed.headers)

    def test_legacy_files_upload_hardened_in_mode_b(self):
        # Mode B rejects disallowed extension
        r_bad = self.client.post(
            "/files",
            data={"title": "Bad", "file": (io.BytesIO(b"echo hi"), "bad.sh")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_bad.status_code, 400)

        # Mode B rejects double extension
        r_double = self.client.post(
            "/files",
            data={"title": "Double", "file": (io.BytesIO(b"hi"), "doc.php.txt", "text/plain")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_double.status_code, 400)

        # Mode B rejects MIME mismatch
        r_mime = self.client.post(
            "/files",
            data={"title": "Mime", "file": (io.BytesIO(b"<b>x</b>"), "pic.png", "text/html")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_mime.status_code, 400)

        # Mode B accepts valid .txt and renames to UUID
        r_ok = self.client.post(
            "/files",
            data={"title": "Spec", "file": (io.BytesIO(b"clean text"), "spec.txt", "text/plain")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
            follow_redirects=True,
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertNotIn(b"<code>spec.txt</code>", r_ok.data)

        # Mode A preserves legacy unvalidated inert upload behavior
        r_a = self.client.post(
            "/files",
            data={"title": "Legacy", "file": (io.BytesIO(b"echo ok"), "legacy.sh")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "vulnerable"},
            follow_redirects=False,
        )
        self.assertEqual(r_a.status_code, 302)

    def test_global_mode_b_security_headers_preserve_csp(self):
        r_home = self.client.get("/", headers={"X-Lab-Mode": "secure"})
        self.assertEqual(r_home.status_code, 200)
        self.assertEqual(r_home.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r_home.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(
            r_home.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin"
        )
        self.assertEqual(r_home.headers.get("Cache-Control"), "no-store")

        # Module-specific CSP on /lab/xss/dom is preserved
        r_dom = self.client.get("/lab/xss/dom", headers={"X-Lab-Mode": "secure"})
        self.assertEqual(r_dom.status_code, 200)
        self.assertIn("script-src 'self'", r_dom.headers.get("Content-Security-Policy", ""))
        self.assertEqual(r_dom.headers.get("X-Frame-Options"), "DENY")

    def test_placeholder_secret_warning_and_locked_mode_header(self):
        with tempfile.TemporaryDirectory() as d:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                locked_app = create_app(
                    {
                        "TESTING": False,
                        "DB_PATH": os.path.join(d, "lock.db"),
                        "UPLOAD_FOLDER": os.path.join(d, "up"),
                        "DEFAULT_MODE": "secure",
                        "ALLOW_MODE_HEADER": False,
                    }
                )
            self.assertTrue(
                any(
                    issubclass(w.category, RuntimeWarning)
                    and "placeholder LAB_SECRET_KEY" in str(w.message)
                    for w in caught
                )
            )
            client = locked_app.test_client()
            # X-Lab-Mode header must be ignored when ALLOW_MODE_HEADER=False
            resp = client.get("/api/health", headers={"X-Lab-Mode": "vulnerable"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["mode"], "secure")

    def test_sqli_category_and_login_error_divergence(self):
        # Category filter syntax error diverges between Mode A (500) and Mode B (200)
        cat_a = self.client.get(
            "/api/products?category=Lighting'",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(cat_a.status_code, 500)
        self.assertEqual(cat_a.get_json()["error"], "database_error")

        cat_b = self.client.get(
            "/api/products?category=Lighting'",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(cat_b.status_code, 200)
        self.assertEqual(cat_b.get_json()["count"], 0)

        # Login syntax error diverges between Mode A (500) and Mode B (401)
        login_a = self.client.post(
            "/api/auth/login",
            json={"email": "alex'", "password": "x"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(login_a.status_code, 500)
        self.assertEqual(login_a.get_json()["error"], "database_error")

        login_b = self.client.post(
            "/api/auth/login",
            json={"email": "alex'", "password": "x"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(login_b.status_code, 401)
        self.assertEqual(login_b.get_json()["error"], "invalid_credentials")

    def test_unauthenticated_api_v1_endpoints_return_401(self):
        for method, path in (
            ("GET", "/api/v1/users/2"),
            ("PATCH", "/api/v1/users/2"),
            ("GET", "/api/v1/admin/users"),
        ):
            resp = self.client.open(path, method=method, headers={"X-Lab-Mode": "secure"})
            self.assertEqual(resp.status_code, 401, f"Expected 401 for {method} {path}")

    def test_csrf_token_rotation_on_login_and_logout(self):
        self.client.post(
            "/api/auth/login",
            json={"email": "alex@northstar.local", "password": "customer123"},
            headers={"X-Lab-Mode": "secure"},
        )
        t1 = self.client.get("/api/csrf-token").get_json()["csrf_token"]

        # Re-login rotates CSRF token
        self.client.post(
            "/api/auth/login",
            json={"email": "alex@northstar.local", "password": "customer123"},
            headers={"X-Lab-Mode": "secure"},
        )
        t2 = self.client.get("/api/csrf-token").get_json()["csrf_token"]
        self.assertNotEqual(t1, t2)

        # Logout clears session & token
        self.client.get("/logout")
        after = self.client.get("/api/csrf-token")
        self.assertEqual(after.status_code, 401)

    def test_shared_auth_service_wired_to_ch07_adapter(self):
        self.assertIs(ch07_sqli.authenticate_user, auth_service.authenticate_user)


if __name__ == "__main__":
    unittest.main()
