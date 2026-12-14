"""Isolated functional & integration test suite for M7 Health.

Runs against temporary SQLite databases so real diabetes_app.db and clinic.db
are never modified. Safe to run anytime locally or during defense demo.
"""

import os
import tempfile
import unittest
import app as m7


class M7FunctionalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = m7.DB_PATH
        cls._orig_clinic_db = m7.CLINIC_DB_PATH
        cls._tmp_dir = tempfile.TemporaryDirectory(prefix="m7_func_test_")
        m7.DB_PATH = os.path.join(cls._tmp_dir.name, "test_diabetes_app.db")
        m7.CLINIC_DB_PATH = os.path.join(cls._tmp_dir.name, "test_clinic.db")
        m7.init_db()
        m7.init_clinic_db()

    @classmethod
    def tearDownClass(cls):
        m7.DB_PATH = cls._orig_db
        m7.CLINIC_DB_PATH = cls._orig_clinic_db
        cls._tmp_dir.cleanup()

    def setUp(self):
        self.client = m7.app.test_client()
        self.test_ip = "203.0.113.42"
        self.headers = {"X-Forwarded-For": self.test_ip}

    def _csrf(self):
        with self.client.session_transaction() as sess:
            tok = sess.get("_csrf_token")
            if not tok:
                tok = "functional_test_csrf_token"
                sess["_csrf_token"] = tok
            return tok

    def test_01_ml_inference_low_and_high_risk(self):
        csrf = self._csrf()
        low_payload = {
            "csrf_token": csrf,
            "Pregnancies": "0",
            "Glucose": "85",
            "BloodPressure": "72",
            "Insulin": "75",
            "BMI": "22.5",
            "Age": "24",
        }
        r_low = self.client.post("/", data=low_payload, headers=self.headers)
        self.assertEqual(r_low.status_code, 200)
        html_low = r_low.get_data(as_text=True)
        self.assertNotIn("valid physiological numbers", html_low)
        self.assertIn("%", html_low)

        high_payload = {
            "csrf_token": csrf,
            "Pregnancies": "5",
            "Glucose": "190",
            "BloodPressure": "92",
            "Insulin": "210",
            "BMI": "38.0",
            "Age": "56",
        }
        r_high = self.client.post("/", data=high_payload, headers=self.headers)
        self.assertEqual(r_high.status_code, 200)
        html_high = r_high.get_data(as_text=True)
        self.assertNotIn("valid physiological numbers", html_high)
        self.assertIn("%", html_high)

    def test_02_user_registration_and_login_flow(self):
        csrf = self._csrf()
        r_reg = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "username": "qa_patient_1",
                "password": "StrongPassword123!",
                "confirm_password": "StrongPassword123!",
            },
            headers=self.headers,
            follow_redirects=False,
        )
        self.assertEqual(r_reg.status_code, 302)

        self.client.get("/logout", headers=self.headers)
        csrf = self._csrf()
        r_login = self.client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": "qa_patient_1",
                "password": "StrongPassword123!",
            },
            headers=self.headers,
            follow_redirects=False,
        )
        self.assertEqual(r_login.status_code, 302)

        r_page = self.client.get("/my-readings", headers=self.headers)
        self.assertEqual(r_page.status_code, 200)
        self.assertIn("قياسات السكر المنزلية", r_page.get_data(as_text=True))

    def test_03_glucose_classification_thresholds(self):
        cases = [
            (48, "عشوائي", "critical_low", True),
            (65, "صائم", "critical_low", True),
            (88, "صائم", "normal", False),
            (118, "صائم", "elevated", False),
            (130, "فاطر", "normal", False),
            (175, "فاطر", "elevated", False),
            (265, "فاطر", "critical_high", True),
            (325, "عشوائي", "critical_high", True),
        ]
        for val, rtype, expected_level, expected_crit in cases:
            res = m7.classify_home_glucose(val, rtype)
            self.assertEqual(res["level"], expected_level, f"Failed level for {val} ({rtype})")
            self.assertEqual(res["is_critical"], expected_crit, f"Failed critical flag for {val}")

    def test_04_home_log_normal_and_critical_alerts(self):
        csrf = self._csrf()
        with self.client.session_transaction() as sess:
            sess["user_id"] = 501
            sess["username"] = "qa_glucose_user"

        # Normal fasting reading -> no alert
        r_norm = self.client.post(
            "/api/home-log",
            json={"glucose_value": 92, "reading_type": "صائم", "notes": "قبل الإفطار"},
            headers={**self.headers, "X-CSRF-Token": csrf},
        )
        self.assertEqual(r_norm.status_code, 200)
        d_norm = r_norm.get_json()
        self.assertTrue(d_norm["ok"])
        self.assertIsNone(d_norm["alert"])
        self.assertEqual(d_norm["status"]["level"], "normal")

        # Critical low reading -> hypoglycemia alert
        r_low = self.client.post(
            "/api/home-log",
            json={"glucose_value": 52, "reading_type": "عشوائي", "notes": "دوخة"},
            headers={**self.headers, "X-CSRF-Token": csrf},
        )
        self.assertEqual(r_low.status_code, 200)
        d_low = r_low.get_json()
        self.assertIsNotNone(d_low["alert"])
        self.assertEqual(d_low["alert"]["level"], "critical_low")
        self.assertIn("15", d_low["alert"]["guidance"])

        # Critical high reading -> hyperglycemia alert
        r_high = self.client.post(
            "/api/home-log",
            json={"glucose_value": 285, "reading_type": "فاطر", "notes": "بعد الغداء"},
            headers={**self.headers, "X-CSRF-Token": csrf},
        )
        self.assertEqual(r_high.status_code, 200)
        d_high = r_high.get_json()
        self.assertIsNotNone(d_high["alert"])
        self.assertEqual(d_high["alert"]["level"], "critical_high")

        # Rendered /my-readings page includes status pills
        html = self.client.get("/my-readings", headers=self.headers).get_data(as_text=True)
        self.assertIn("glucose-pill--critical_high", html)
        self.assertIn("glucose-pill--critical_low", html)

    def test_05_clinic_checkin_and_doctor_dashboard_integration(self):
        csrf = self._csrf()
        r_chk = self.client.post(
            "/checkin",
            data={
                "csrf_token": csrf,
                "name": "أحمد تجريبي",
                "phone": "01012345678",
                "Pregnancies": "0",
                "Glucose": "165",
                "BloodPressure": "85",
                "weight": "82",
                "height": "175",
                "Age": "45",
            },
            headers=self.headers,
        )
        self.assertEqual(r_chk.status_code, 200)
        self.assertIn("أحمد تجريبي", r_chk.get_data(as_text=True))

        # Fetch created patient_code from temp clinic DB
        conn = m7.get_clinic_db()
        row = conn.execute("SELECT id, patient_code FROM patients WHERE phone = ?", ("01012345678",)).fetchone()
        conn.close()
        self.assertIsNotNone(row)
        patient_id = row["id"]
        patient_code = row["patient_code"]

        # Patient logs a critical home reading linked to this patient_code
        with self.client.session_transaction() as sess:
            sess["user_id"] = 777
            sess["username"] = "linked_patient"
        r_log = self.client.post(
            "/api/home-log",
            json={
                "glucose_value": 310,
                "reading_type": "فاطر",
                "notes": "قراءة مرتفعة جدًا",
                "patient_code": str(patient_code),
            },
            headers={**self.headers, "X-CSRF-Token": csrf},
        )
        self.assertEqual(r_log.status_code, 200)

        # Doctor logs in with PIN and inspects queue + patient profile
        r_doc_login = self.client.post(
            "/doctor",
            data={"csrf_token": csrf, "pin": m7.DOCTOR_PIN},
            headers=self.headers,
            follow_redirects=False,
        )
        self.assertEqual(r_doc_login.status_code, 302)

        r_q = self.client.get("/api/queue", headers=self.headers)
        self.assertEqual(r_q.status_code, 200)
        queue_data = r_q.get_json()
        patients = queue_data["patients"] if isinstance(queue_data, dict) else queue_data
        self.assertTrue(any(p["id"] == patient_id for p in patients))

        r_prof = self.client.get(f"/api/doctor/patient/{patient_code}", headers=self.headers)
        self.assertEqual(r_prof.status_code, 200)
        prof = r_prof.get_json()
        self.assertEqual(prof["home_summary"]["critical_count"], 1)
        self.assertEqual(prof["home_summary"]["latest_critical"]["glucose_value"], 310.0)
        self.assertEqual(prof["home_summary"]["latest_critical"]["level"], "critical_high")

    def test_06_doctor_patient_status_update(self):
        csrf = self._csrf()
        conn = m7.get_clinic_db()
        row = conn.execute("SELECT id FROM patients ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        self.assertIsNotNone(row)
        pid = row["id"]

        with self.client.session_transaction() as sess:
            sess["doctor_auth"] = True

        r_upd = self.client.post(
            f"/api/patient/{pid}/status",
            json={"status": "Done"},
            headers={**self.headers, "X-CSRF-Token": csrf},
        )
        self.assertEqual(r_upd.status_code, 200)
        self.assertTrue(r_upd.get_json().get("ok"))

    def test_07_pwa_and_core_public_routes(self):
        for path in ("/manifest.json", "/sw.js", "/.well-known/assetlinks.json", "/login", "/register", "/checkin"):
            r = self.client.get(path, headers=self.headers)
            try:
                self.assertEqual(r.status_code, 200, f"Route {path} returned {r.status_code}")
            finally:
                r.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
