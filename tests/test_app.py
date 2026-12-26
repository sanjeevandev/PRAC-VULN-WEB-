"""Automated tests for Northstar Supply Co. core functionality and Mode A / Mode B SQL handling."""

import os
import tempfile
import unittest

from app import create_app


class NorthstarLabTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmpdir.name, "test_store.db")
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

    def test_public_pages_return_200(self):
        for path in ("/", "/products", "/search", "/orders/lookup", "/files", "/feedback", "/contact", "/login", "/register"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, f"Expected 200 for {path}")

    def test_api_health_and_products(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["status"], "ok")

        prod_resp = self.client.get("/api/products")
        self.assertEqual(prod_resp.status_code, 200)
        self.assertEqual(prod_resp.get_json()["count"], 12)

    def test_registration_login_cart_checkout_flow(self):
        reg = self.client.post(
            "/register",
            data={
                "full_name": "Test User",
                "username": "testuser",
                "email": "testuser@northstar.local",
                "password": "SafePassword1!",
            },
            follow_redirects=True,
        )
        self.assertEqual(reg.status_code, 200)
        self.assertIn(b"Welcome back, Test User", reg.data)

        add = self.client.post(
            "/cart/add",
            data={"product_id": 1, "quantity": 2},
            follow_redirects=True,
        )
        self.assertEqual(add.status_code, 200)
        self.assertIn(b"Beacon Arc Desk Lamp", add.data)

        checkout = self.client.post(
            "/checkout",
            data={"shipping_address": "123 Lab Lane, Test City"},
            follow_redirects=True,
        )
        self.assertEqual(checkout.status_code, 200)
        self.assertIn(b"confirmed!", checkout.data)

    def test_admin_requires_admin_role(self):
        resp = self.client.get("/admin", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)

        self.client.post(
            "/api/auth/login",
            json={"email": "admin@northstar.local", "password": "NorthstarAdmin!2026"},
        )
        admin_resp = self.client.get("/admin")
        self.assertEqual(admin_resp.status_code, 200)
        self.assertIn(b"Store Administration", admin_resp.data)

    def test_mode_toggle_and_reset(self):
        r1 = self.client.post("/api/lab/mode", json={"mode": "secure"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["mode"], "secure")

        r2 = self.client.get("/api/lab/mode")
        self.assertEqual(r2.get_json()["mode"], "secure")

        r3 = self.client.post("/api/lab/reset")
        self.assertEqual(r3.status_code, 200)
        self.assertEqual(r3.get_json()["status"], "reset")

    def test_search_syntax_error_differs_by_mode(self):
        # Single quote triggers raw SQLite error in Mode A, safe empty result in Mode B
        resp_a = self.client.get(
            "/api/products/search?q=desk'",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(resp_a.status_code, 500)
        self.assertEqual(resp_a.get_json()["error"], "database_error")

        resp_b = self.client.get(
            "/api/products/search?q=desk'",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(resp_b.status_code, 200)
        self.assertEqual(resp_b.get_json()["count"], 0)

    def test_order_lookup_differs_by_mode(self):
        ok = self.client.get("/api/orders/lookup?ref=NS-2026-1001")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["count"], 1)

        err_a = self.client.get(
            "/api/orders/lookup?ref=NS'",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(err_a.status_code, 500)

        err_b = self.client.get(
            "/api/orders/lookup?ref=NS'",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(err_b.status_code, 200)
        self.assertEqual(err_b.get_json()["count"], 0)

    def test_category_filter_and_download(self):
        cat_resp = self.client.get("/api/products?category=Lighting")
        self.assertEqual(cat_resp.status_code, 200)
        self.assertEqual(cat_resp.get_json()["count"], 2)

        dl = self.client.get("/files/download/product-catalog-2026.txt")
        self.assertEqual(dl.status_code, 200)
        self.assertIn(b"Northstar Supply Co.", dl.data)
        dl.close()


if __name__ == "__main__":
    unittest.main()
