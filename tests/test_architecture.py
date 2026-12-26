"""Tests for the modular 34-chapter vulnerability registry and chapter activation."""

import os
import tempfile
import unittest

from app import create_app
from app.modules.ch07_injection import sqli as ch07_sqli
from app.registry import (
    REGISTRY,
    VALID_IMPL_STATUSES,
    VALID_SECURE_STATUSES,
    VALID_VERIFY_STATUSES,
    list_chapter_ids,
)


class ModularArchitectureTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmpdir.name, "arch_store.db")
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

    def test_registry_covers_all_34_chapters_with_valid_statuses(self):
        chapter_ids = list_chapter_ids()
        self.assertEqual(len(chapter_ids), 34)
        self.assertEqual(chapter_ids[0], "00-prerequisites")
        self.assertEqual(chapter_ids[-1], "33-secure-development")

        for entry in REGISTRY:
            self.assertIn(entry.implementation_status, VALID_IMPL_STATUSES)
            self.assertIn(entry.verification_status, VALID_VERIFY_STATUSES)
            self.assertIn(entry.secure_status, VALID_SECURE_STATUSES)
            self.assertTrue(entry.chapter_id)
            self.assertTrue(entry.name)
            self.assertTrue(entry.module_location)
            self.assertTrue(entry.endpoint)

    def test_batch1_and_planned_chapters_are_honestly_tracked(self):
        resp = self.client.get("/api/lab/registry/07-injection")
        self.assertEqual(resp.status_code, 200)
        entries = resp.get_json()["entries"]
        by_subtopic = {e["subtopic"]: e for e in entries}

        sqli_entry = by_subtopic["02-sql-injection.md"]
        self.assertEqual(sqli_entry["implementation_status"], "implemented")
        self.assertEqual(sqli_entry["secure_status"], "implemented")
        self.assertEqual(sqli_entry["verification_status"], "verified")

        blind_entry = by_subtopic["03-blind-sql-injection.md"]
        self.assertEqual(blind_entry["implementation_status"], "implemented")
        self.assertEqual(blind_entry["secure_status"], "implemented")

        # Unimplemented chapter must stay planned & unverified
        gql_resp = self.client.get("/api/lab/registry/19-graphql")
        self.assertEqual(gql_resp.status_code, 200)
        gql_entry = gql_resp.get_json()["entries"][0]
        self.assertEqual(gql_entry["implementation_status"], "planned")
        self.assertEqual(gql_entry["verification_status"], "unverified")

    def test_registry_api_and_page(self):
        api_resp = self.client.get("/api/lab/registry")
        self.assertEqual(api_resp.status_code, 200)
        data = api_resp.get_json()
        self.assertEqual(data["summary"]["total_chapters"], 34)
        self.assertEqual(data["active_chapter"], "07-injection")

        unknown = self.client.get("/api/lab/registry/99-nonexistent")
        self.assertEqual(unknown.status_code, 404)

        page_resp = self.client.get("/lab/registry")
        self.assertEqual(page_resp.status_code, 200)
        self.assertIn(b"Chapter &amp; Vulnerability Registry", page_resp.data)

    def test_chapter_activation_does_not_hide_implemented_modules(self):
        bad = self.client.post("/api/lab/chapter", json={"chapter_id": "99-invalid"})
        self.assertEqual(bad.status_code, 400)

        # Switch highlight to an unimplemented chapter (e.g. 19-graphql)
        switch = self.client.post("/api/lab/chapter", json={"chapter_id": "19-graphql"})
        self.assertEqual(switch.status_code, 200)
        self.assertEqual(switch.get_json()["active_chapter"], "19-graphql")
        self.assertEqual(
            switch.get_json()["entries"][0]["implementation_status"], "planned"
        )

        # Existing SQL Injection endpoints remain live and unchanged
        search_a = self.client.get(
            "/api/products/search?q=desk'",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(search_a.status_code, 500)
        search_b = self.client.get(
            "/api/products/search?q=desk'",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(search_b.status_code, 200)

        # Core storefront still functions normally
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)

    def test_ch07_module_adapter_exports_match_existing_behavior(self):
        with self.app.app_context():
            rows_a, err_a = ch07_sqli.search_products("desk'", "vulnerable")
            self.assertEqual(rows_a, [])
            self.assertIsNotNone(err_a)

            rows_b, err_b = ch07_sqli.search_products("desk'", "secure")
            self.assertEqual(rows_b, [])
            self.assertIsNone(err_b)

            ok_rows, ok_err = ch07_sqli.search_products("Beacon", "secure")
            self.assertIsNone(ok_err)
            self.assertGreaterEqual(len(ok_rows), 1)


if __name__ == "__main__":
    unittest.main()
