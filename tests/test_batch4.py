"""Independent HTTP-level tests for Batch 4 modules:
- Chapter 11: SSRF (in-process mock internal services only)
- Chapter 13: Insecure Deserialization (safe base64 JSON structured state parsing)
"""

import base64
import json
import os
import tempfile
import unittest

from app import create_app


def _encode_state(obj: dict) -> str:
    return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")


class Batch4ModulesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmpdir.name, "batch4_store.db")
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

    # --- SSRF (In-Process Mock Services) ---

    def test_ssrf_partner_host_allowed_in_both_modes(self):
        partner_url = "https://cdn.partner.example/badge.json"
        for mode in ("vulnerable", "secure"):
            resp = self.client.post(
                "/api/integrations/preview",
                json={"url": partner_url},
                headers={"X-Lab-Mode": mode},
            )
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertTrue(data["mock_only"])
            self.assertEqual(data["scope"], "public")

    def test_ssrf_mock_internal_services_mode_a_vs_mode_b(self):
        internal_urls = [
            "http://mock-inventory.internal/status",
            "http://mock-metadata.internal/latest/meta-data",
        ]
        for url in internal_urls:
            r_vuln = self.client.post(
                "/api/integrations/preview",
                json={"url": url},
                headers={"X-Lab-Mode": "vulnerable"},
            )
            self.assertEqual(r_vuln.status_code, 200)
            self.assertTrue(r_vuln.get_json()["mock_only"])
            self.assertEqual(r_vuln.get_json()["scope"], "internal")

            r_sec = self.client.post(
                "/api/integrations/preview",
                json={"url": url},
                headers={"X-Lab-Mode": "secure"},
            )
            self.assertEqual(r_sec.status_code, 403)
            self.assertEqual(r_sec.get_json()["error"], "blocked_destination")

        # External / unknown URL never triggers real outbound network calls
        ext = self.client.post(
            "/api/integrations/preview",
            json={"url": "https://example.org/test"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(ext.status_code, 404)
        self.assertTrue(ext.get_json()["mock_only"])

        status = self.client.get("/internal/mock/status")
        self.assertEqual(status.status_code, 200)
        self.assertTrue(status.get_json()["synthetic"])

    # --- Insecure Deserialization (Safe Structured State) ---

    def test_deserialization_tampered_state_mode_a_vs_mode_b(self):
        # Product 1 is Beacon Arc Desk Lamp ($129.00)
        tampered = _encode_state(
            {
                "items": [{"product_id": 1, "quantity": 1}],
                "role": "admin",
                "is_admin": True,
                "discount_percent": 90,
                "total_override": 1.00,
            }
        )

        # Mode A blindly trusts unvalidated deserialized attributes
        r_vuln = self.client.post(
            "/api/cart/import",
            json={"state": tampered},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        vuln_json = r_vuln.get_json()
        self.assertTrue(vuln_json["safe_parser"])
        self.assertEqual(vuln_json["effective_role"], "admin")
        self.assertTrue(vuln_json["is_admin"])
        self.assertEqual(vuln_json["total"], 1.00)

        # Mode B ignores privileged/override fields and recomputes total from SQLite
        r_sec = self.client.post(
            "/api/cart/import",
            json={"state": tampered},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 200)
        sec_json = r_sec.get_json()
        self.assertTrue(sec_json["safe_parser"])
        self.assertEqual(sec_json["effective_role"], "customer")
        self.assertEqual(sec_json["discount_percent"], 0)
        self.assertEqual(sec_json["total"], 129.00)
        self.assertIn("total_override", sec_json["ignored_fields"])
        self.assertIn("is_admin", sec_json["ignored_fields"])

    def test_deserialization_rejects_malformed_input(self):
        bad = self.client.post(
            "/api/cart/import",
            json={"state": "not-valid-base64!!!"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(bad.get_json()["error"], "invalid_encoded_state")

    # --- Focused Batch 4 Edge-Case Tests ---

    def test_ssrf_url_tricks_and_redirect_protection(self):
        blocked_urls = [
            "https://cdn.partner.example.evil.local/badge.json",
            "https://cdn.partner.example@mock-inventory.internal/status",
            "https://cdn.partner.example:8443/badge.json",
        ]
        for url in blocked_urls:
            resp = self.client.post(
                "/api/integrations/preview",
                json={"url": url},
                headers={"X-Lab-Mode": "secure"},
            )
            self.assertEqual(resp.status_code, 403, f"Expected 403 for {url}")
            self.assertEqual(resp.get_json()["error"], "blocked_destination")

        # Uppercase + trailing dot normalizes cleanly to allowlisted partner host
        norm = self.client.post(
            "/api/integrations/preview",
            json={"url": "HTTPS://CDN.PARTNER.EXAMPLE./badge.json"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(norm.status_code, 200)
        self.assertEqual(norm.get_json()["scope"], "public")

        # Redirect from allowed partner host to mock internal service
        redir_vuln = self.client.post(
            "/api/integrations/preview",
            json={"url": "https://cdn.partner.example/redirect-internal"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(redir_vuln.status_code, 200)
        self.assertEqual(redir_vuln.get_json()["scope"], "internal")

        redir_sec = self.client.post(
            "/api/integrations/preview",
            json={"url": "https://cdn.partner.example/redirect-internal"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(redir_sec.status_code, 403)
        self.assertEqual(redir_sec.get_json()["error"], "blocked_redirect_destination")

    def test_deserialization_edge_cases(self):
        # Negative discount, excessive discount, negative total override all ignored in Mode B
        for extra in (
            {"discount_percent": -50},
            {"discount_percent": 200},
            {"total_override": -10.0},
        ):
            state = _encode_state({"items": [{"product_id": 1, "quantity": 1}], **extra})
            resp = self.client.post(
                "/api/cart/import",
                json={"state": state},
                headers={"X-Lab-Mode": "secure"},
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["total"], 129.00)
            self.assertEqual(resp.get_json()["discount_percent"], 0)

        # Invalid product ID rejected
        invalid_pid = _encode_state({"items": [{"product_id": 9999, "quantity": 1}]})
        r_pid = self.client.post(
            "/api/cart/import",
            json={"state": invalid_pid},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_pid.status_code, 404)

        # Duplicate cart items accurately summed from authoritative DB prices
        dupes = _encode_state(
            {"items": [{"product_id": 1, "quantity": 1}, {"product_id": 1, "quantity": 2}]}
        )
        r_dup = self.client.post(
            "/api/cart/import",
            json={"state": dupes},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_dup.status_code, 200)
        self.assertEqual(r_dup.get_json()["total"], 387.00)

        # Malformed cart data rejected cleanly
        for bad_obj in (
            {"items": "not-a-list"},
            {"items": [123]},
            [1, 2, 3],
        ):
            raw = base64.b64encode(json.dumps(bad_obj).encode("utf-8")).decode("ascii")
            r_bad = self.client.post(
                "/api/cart/import",
                json={"state": raw},
                headers={"X-Lab-Mode": "secure"},
            )
            self.assertEqual(r_bad.status_code, 400)


if __name__ == "__main__":
    unittest.main()
