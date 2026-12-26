"""Independent HTTP-level tests for Batch 1 modules:
- Chapter 07: Blind SQL Injection (boolean-based & bounded time-based)
- Chapter 08: Reflected, Stored, and DOM-based XSS
- Chapter 09: CSRF (account email update)
"""

import os
import tempfile
import unittest

from app import create_app


class Batch1ModulesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmpdir.name, "batch1_store.db")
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

    def _login_alex(self):
        resp = self.client.post(
            "/api/auth/login",
            json={"email": "alex@northstar.local", "password": "customer123"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(resp.status_code, 200)

    # --- Blind SQL Injection ---

    def test_blind_sqli_baseline_and_boolean_behavior(self):
        # Baseline valid/invalid lookups match in both modes
        for mode in ("vulnerable", "secure"):
            hit = self.client.get(
                "/api/orders/status?ref=NS-2026-1001",
                headers={"X-Lab-Mode": mode},
            )
            self.assertEqual(hit.status_code, 200)
            self.assertTrue(hit.get_json()["exists"])

            miss = self.client.get(
                "/api/orders/status?ref=NS-DOES-NOT-EXIST",
                headers={"X-Lab-Mode": mode},
            )
            self.assertEqual(miss.status_code, 200)
            self.assertFalse(miss.get_json()["exists"])

        # Boolean SQL condition diverges between Mode A and Mode B
        bool_query = "NS-NONE' OR '1'='1"
        r_vuln = self.client.get(
            "/api/orders/status",
            query_string={"ref": bool_query},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertTrue(r_vuln.get_json()["exists"])

        r_sec = self.client.get(
            "/api/orders/status",
            query_string={"ref": bool_query},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 200)
        self.assertFalse(r_sec.get_json()["exists"])

    def test_blind_sqli_bounded_time_based_behavior(self):
        delay_query = "NS-NONE' OR lab_sleep(0.25)=1 --"

        # Run 3 rounds to verify repeatability without relying on a brittle single-run ceiling
        vuln_times = []
        sec_times = []
        for _ in range(3):
            r_vuln = self.client.get(
                "/api/orders/status",
                query_string={"ref": delay_query},
                headers={"X-Lab-Mode": "vulnerable"},
            )
            self.assertEqual(r_vuln.status_code, 200)
            vuln_times.append(r_vuln.get_json()["elapsed_ms"])

            r_sec = self.client.get(
                "/api/orders/status",
                query_string={"ref": delay_query},
                headers={"X-Lab-Mode": "secure"},
            )
            self.assertEqual(r_sec.status_code, 200)
            self.assertFalse(r_sec.get_json()["exists"])
            sec_times.append(r_sec.get_json()["elapsed_ms"])

        self.assertGreaterEqual(min(vuln_times), 200.0)
        self.assertGreaterEqual(min(vuln_times) - max(sec_times), 150.0)

    def test_blind_sqli_boolean_repeatability(self):
        true_query = "NS-NONE' OR '1'='1"
        false_query = "NS-NONE' OR '1'='2"
        for _ in range(3):
            rt = self.client.get(
                "/api/orders/status",
                query_string={"ref": true_query},
                headers={"X-Lab-Mode": "vulnerable"},
            )
            rf = self.client.get(
                "/api/orders/status",
                query_string={"ref": false_query},
                headers={"X-Lab-Mode": "vulnerable"},
            )
            self.assertTrue(rt.get_json()["exists"])
            self.assertFalse(rf.get_json()["exists"])

    def test_blind_sqli_page_suppresses_raw_sql_errors(self):
        resp = self.client.get(
            "/orders/status",
            query_string={"ref": "NS'"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Order reference not found.", resp.data)
        self.assertNotIn(b"sqlite", resp.data.lower())

    # --- XSS (Reflected, Stored, DOM) ---

    def test_reflected_xss_vulnerable_vs_secure(self):
        sample = "<b data-test='ref'>Northstar</b>"

        r_vuln = self.client.get(
            "/lab/xss/reflected",
            query_string={"q": sample},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertIn(sample.encode(), r_vuln.data)
        self.assertNotIn("Content-Security-Policy", r_vuln.headers)

        r_sec = self.client.get(
            "/lab/xss/reflected",
            query_string={"q": sample},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 200)
        self.assertNotIn(sample.encode(), r_sec.data)
        self.assertIn(b"&lt;b data-test=&#39;ref&#39;&gt;Northstar&lt;/b&gt;", r_sec.data)
        self.assertIn("Content-Security-Policy", r_sec.headers)

    def test_stored_xss_vulnerable_vs_secure_and_reset(self):
        sample = "<em data-test='stored'>Saved note</em>"

        post = self.client.post(
            "/lab/xss/stored",
            data={"author_name": "Alex", "body": sample},
            follow_redirects=False,
        )
        self.assertEqual(post.status_code, 302)

        api_list = self.client.get("/api/lab/xss/comments")
        self.assertEqual(api_list.status_code, 200)
        self.assertEqual(len(api_list.get_json()["comments"]), 1)

        r_vuln = self.client.get(
            "/lab/xss/stored",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertIn(sample.encode(), r_vuln.data)
        self.assertNotIn("Content-Security-Policy", r_vuln.headers)

        r_sec = self.client.get(
            "/lab/xss/stored",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 200)
        self.assertNotIn(sample.encode(), r_sec.data)
        self.assertIn(b"&lt;em data-test=&#39;stored&#39;&gt;Saved note&lt;/em&gt;", r_sec.data)
        self.assertIn("Content-Security-Policy", r_sec.headers)

        # Reset clears stored XSS comments
        self.client.post("/api/lab/reset")
        api_after = self.client.get("/api/lab/xss/comments")
        self.assertEqual(len(api_after.get_json()["comments"]), 0)

    def test_dom_xss_sink_differs_by_mode(self):
        r_vuln = self.client.get(
            "/lab/xss/dom?note=hello",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertIn(b'data-mode="vulnerable"', r_vuln.data)
        self.assertIn(b"dom_preview.js", r_vuln.data)
        self.assertNotIn("Content-Security-Policy", r_vuln.headers)

        r_sec = self.client.get(
            "/lab/xss/dom?note=hello",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 200)
        self.assertIn(b'data-mode="secure"', r_sec.data)
        self.assertIn(b"dom_preview.js", r_sec.data)
        csp = r_sec.headers.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)

        # Confirm static JS contains both branches and no inline script remains in template
        js_resp = self.client.get("/static/js/dom_preview.js")
        self.assertEqual(js_resp.status_code, 200)
        self.assertIn(b"target.innerHTML = note;", js_resp.data)
        self.assertIn(b"target.textContent = note;", js_resp.data)
        js_resp.close()

    # --- CSRF ---

    def test_csrf_api_requires_auth(self):
        resp = self.client.post(
            "/api/account/email",
            json={"email": "unauth@northstar.local"},
        )
        self.assertEqual(resp.status_code, 401)

    def test_csrf_api_vulnerable_vs_secure(self):
        self._login_alex()

        # Mode A accepts state-changing request with no CSRF token
        r_vuln = self.client.post(
            "/api/account/email",
            json={"email": "alex.new1@northstar.local"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertEqual(r_vuln.get_json()["email"], "alex.new1@northstar.local")

        # Mode B rejects missing token
        r_missing = self.client.post(
            "/api/account/email",
            json={"email": "alex.blocked@northstar.local"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_missing.status_code, 403)
        self.assertEqual(r_missing.get_json()["error"], "invalid_csrf_token")

        # Mode B rejects wrong token
        r_wrong = self.client.post(
            "/api/account/email",
            json={"email": "alex.blocked@northstar.local", "csrf_token": "wrong-token"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_wrong.status_code, 403)

        # Fetch valid session token and retry in Mode B
        tok_resp = self.client.get("/api/csrf-token")
        self.assertEqual(tok_resp.status_code, 200)
        token = tok_resp.get_json()["csrf_token"]

        r_ok = self.client.post(
            "/api/account/email",
            json={"email": "alex.secure@northstar.local", "csrf_token": token},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.get_json()["email"], "alex.secure@northstar.local")

    def test_csrf_form_vulnerable_vs_secure(self):
        self._login_alex()

        cross_origin_headers = {
            "Origin": "http://evil.example.local",
            "Referer": "http://evil.example.local/submit",
        }

        # Mode A accepts cross-origin POST form without token
        r_vuln = self.client.post(
            "/account/email",
            data={"email": "alex.form1@northstar.local"},
            headers={**cross_origin_headers, "X-Lab-Mode": "vulnerable"},
            follow_redirects=False,
        )
        self.assertEqual(r_vuln.status_code, 302)
        me_after_vuln = self.client.get("/api/auth/me").get_json()["user"]["email"]
        self.assertEqual(me_after_vuln, "alex.form1@northstar.local")

        # Mode B rejects cross-origin POST form without token and leaves email unchanged
        r_block = self.client.post(
            "/account/email",
            data={"email": "alex.blocked-form@northstar.local"},
            headers={**cross_origin_headers, "X-Lab-Mode": "secure"},
            follow_redirects=False,
        )
        self.assertEqual(r_block.status_code, 403)
        me_after_block = self.client.get("/api/auth/me").get_json()["user"]["email"]
        self.assertEqual(me_after_block, "alex.form1@northstar.local")

        # Mode B rejects cross-origin POST form with invalid token
        r_bad_tok = self.client.post(
            "/account/email",
            data={"email": "alex.blocked-form2@northstar.local", "csrf_token": "bogus"},
            headers={**cross_origin_headers, "X-Lab-Mode": "secure"},
            follow_redirects=False,
        )
        self.assertEqual(r_bad_tok.status_code, 403)
        me_after_bad = self.client.get("/api/auth/me").get_json()["user"]["email"]
        self.assertEqual(me_after_bad, "alex.form1@northstar.local")

        # Mode B accepts form submission with valid session CSRF token
        token = self.client.get("/api/csrf-token").get_json()["csrf_token"]
        r_ok = self.client.post(
            "/account/email",
            data={"email": "alex.form-secure@northstar.local", "csrf_token": token},
            headers={"X-Lab-Mode": "secure"},
            follow_redirects=False,
        )
        self.assertEqual(r_ok.status_code, 302)
        me_after_ok = self.client.get("/api/auth/me").get_json()["user"]["email"]
        self.assertEqual(me_after_ok, "alex.form-secure@northstar.local")


if __name__ == "__main__":
    unittest.main()
