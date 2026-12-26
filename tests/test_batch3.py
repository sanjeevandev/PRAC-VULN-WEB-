"""Independent HTTP-level tests for Batch 3 modules:
- Chapter 07: Command Injection (controlled parser simulation, no OS execution)
- Chapter 10: Path Traversal (synthetic in-memory virtual filesystem)
- Chapter 10: File Upload (controlled inert storage)
"""

import io
import os
import tempfile
import unittest

from app import create_app


class Batch3ModulesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmpdir.name, "batch3_store.db")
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

    # --- Command Injection (Simulated) ---

    def test_command_injection_simulation_mode_a_vs_mode_b(self):
        # Normal valid tracking code succeeds in both modes
        for mode in ("vulnerable", "secure"):
            ok = self.client.post(
                "/api/tools/shipping-check",
                json={"tracking_code": "NS-TRK-1001"},
                headers={"X-Lab-Mode": mode},
            )
            self.assertEqual(ok.status_code, 200)
            data = ok.get_json()
            self.assertTrue(data["simulation"])
            self.assertFalse(data["injected"])

        # Separator input triggers simulated parsing in Mode A, blocked in Mode B
        sep_input = "NS-TRK-1001; whoami"
        r_vuln = self.client.post(
            "/api/tools/shipping-check",
            json={"tracking_code": sep_input},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        vuln_json = r_vuln.get_json()
        self.assertTrue(vuln_json["simulation"])
        self.assertTrue(vuln_json["injected"])
        self.assertEqual(len(vuln_json["parsed_commands"]), 2)
        self.assertIn("[SIMULATED]", vuln_json["output"])

        r_sec = self.client.post(
            "/api/tools/shipping-check",
            json={"tracking_code": sep_input},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 400)
        self.assertEqual(r_sec.get_json()["error"], "invalid_tracking_code")

        page = self.client.get("/tools/shipping-check")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Controlled Lab Simulation", page.data)

    # --- Path Traversal (Synthetic Virtual Filesystem) ---

    def test_path_traversal_virtual_fs_mode_a_vs_mode_b(self):
        # Public virtual file works in both modes
        for mode in ("vulnerable", "secure"):
            ok = self.client.get(
                "/api/files/read?name=catalog-2026.txt",
                headers={"X-Lab-Mode": mode},
            )
            self.assertEqual(ok.status_code, 200)
            self.assertTrue(ok.get_json()["virtual_fs"])
            self.assertIn("Beacon Arc Desk Lamp", ok.get_json()["content"])

        # Relative traversal reads synthetic decoy in Mode A, blocked in Mode B
        r_vuln = self.client.get(
            "/api/files/read",
            query_string={"name": "../config/lab-dummy.env"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertEqual(r_vuln.get_json()["path"], "config/lab-dummy.env")
        self.assertIn("NORTHSTAR_VIRTUAL_CONFIG_OK", r_vuln.get_json()["content"])

        r_sec = self.client.get(
            "/api/files/read",
            query_string={"name": "../config/lab-dummy.env"},
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(r_sec.status_code, 403)
        self.assertEqual(r_sec.get_json()["error"], "access_denied")

        # Real host path attempt never resolves to host files
        host_attempt = self.client.get(
            "/api/files/read",
            query_string={"name": "../../../../etc/passwd"},
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(host_attempt.status_code, 404)

        viewer = self.client.get("/files/viewer")
        self.assertEqual(viewer.status_code, 200)
        self.assertIn(b"Synthetic Virtual Filesystem", viewer.data)

    # --- File Upload (Controlled Inert Storage) ---

    def test_file_upload_mode_a_vs_mode_b_and_inert_download(self):
        # Mode A accepts unvalidated .sh extension and preserves filename (stored inertly)
        r_vuln = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"echo hello"), "demo.sh")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(r_vuln.status_code, 201)
        vuln_json = r_vuln.get_json()
        self.assertTrue(vuln_json["inert_storage"])
        self.assertEqual(vuln_json["warning"], "unvalidated_upload")
        self.assertEqual(vuln_json["stored_name"], "demo.sh")

        # Served strictly as inert attachment with nosniff
        dl = self.client.get("/api/files/uploads/demo.sh")
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.mimetype, "application/octet-stream")
        self.assertEqual(dl.headers.get("X-Content-Type-Options"), "nosniff")
        dl.close()

        # Mode B rejects disallowed extension and double extension
        bad_ext = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"echo hello"), "demo.sh")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(bad_ext.status_code, 400)
        self.assertEqual(bad_ext.get_json()["error"], "extension_not_allowed")

        double_ext = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"hello"), "notes.php.txt")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(double_ext.status_code, 400)
        self.assertEqual(double_ext.get_json()["error"], "invalid_filename_or_double_extension")

        # Mode B accepts allowlisted .txt and renames to UUID
        good = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"clean spec note"), "spec.txt")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(good.status_code, 201)
        good_json = good.get_json()
        self.assertNotEqual(good_json["stored_name"], "spec.txt")
        self.assertTrue(good_json["stored_name"].endswith(".txt"))

        listing = self.client.get("/api/files/uploads")
        self.assertEqual(listing.status_code, 200)
        self.assertIn(good_json["stored_name"], listing.get_json()["files"])

    # --- Focused Batch 3 Edge-Case Tests ---

    def test_command_injection_secure_mode_edge_cases(self):
        bad_inputs = [
            "NS-TRK-1001%3Bwhoami",
            "NS-TRK-1001%26%26id",
            "NS-TRK-1001 || id",
            "NS-TRK-1001 | ls",
            "NS-TRK-1001 `id`",
            "NS-TRK-1001 $(whoami)",
            "NS-TRK-1001\nid",
        ]
        for val in bad_inputs:
            resp = self.client.post(
                "/api/tools/shipping-check",
                json={"tracking_code": val},
                headers={"X-Lab-Mode": "secure"},
            )
            self.assertEqual(resp.status_code, 400, f"Expected 400 for {val!r}")
            self.assertEqual(resp.get_json()["error"], "invalid_tracking_code")

    def test_path_traversal_secure_mode_edge_cases(self):
        bad_paths = [
            "%2e%2e%2fconfig%2flab-dummy.env",
            "..\\config\\lab-dummy.env",
            "/etc/passwd",
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "....//....//config/lab-dummy.env",
        ]
        for path in bad_paths:
            resp = self.client.get(
                "/api/files/read",
                query_string={"name": path},
                headers={"X-Lab-Mode": "secure"},
            )
            self.assertEqual(resp.status_code, 403, f"Expected 403 for {path!r}")
            self.assertEqual(resp.get_json()["error"], "access_denied")

    def test_file_upload_edge_cases_and_inert_retrieval(self):
        # Empty filename rejected
        empty_fn = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"data"), "")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(empty_fn.status_code, 400)

        # Oversized file (> 1 MB) rejected in Mode B
        big = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"x" * (1024 * 1024 + 10)), "big.txt")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(big.status_code, 400)
        self.assertEqual(big.get_json()["error"], "file_too_large")

        # Uppercase allowlisted extension (.TXT) accepted and lowercased to UUID .txt
        upper = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"upper ok"), "NOTE.TXT", "text/plain")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(upper.status_code, 201)
        self.assertTrue(upper.get_json()["stored_name"].endswith(".txt"))

        # MIME mismatch rejected in Mode B
        mismatch = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"<b>hi</b>"), "pic.png", "text/html")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "secure"},
        )
        self.assertEqual(mismatch.status_code, 400)
        self.assertEqual(mismatch.get_json()["error"], "mime_type_mismatch")

        # Active HTML/SVG uploaded in Mode A is served strictly as inert attachment + nosniff
        html_up = self.client.post(
            "/api/files/upload",
            data={"file": (io.BytesIO(b"<script>1</script>"), "page.html", "text/html")},
            content_type="multipart/form-data",
            headers={"X-Lab-Mode": "vulnerable"},
        )
        self.assertEqual(html_up.status_code, 201)
        dl = self.client.get("/api/files/uploads/page.html")
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.mimetype, "application/octet-stream")
        self.assertEqual(dl.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("attachment", dl.headers.get("Content-Disposition", "").lower())
        dl.close()


if __name__ == "__main__":
    unittest.main()
