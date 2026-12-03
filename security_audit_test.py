"""Non-destructive security audit verification suite for M7 Health."""

import os
import unittest
import app as m7


class M7SecurityAuditTests(unittest.TestCase):
    def setUp(self):
        m7.init_db()
        m7.init_clinic_db()
        self.client = m7.app.test_client()
        self.test_ip = "198.51.100.77"
        self.headers = {"X-Forwarded-For": self.test_ip}

    def tearDown(self):
        conn = m7.get_db()
        conn.execute("DELETE FROM rate_limits WHERE bucket LIKE ?", (f"%:{self.test_ip}",))
        conn.commit()
        conn.close()

    def _get_csrf(self):
        with self.client.session_transaction() as sess:
            tok = sess.get("_csrf_token")
            if not tok:
                tok = "audit_test_csrf_token"
                sess["_csrf_token"] = tok
            return tok

    def test_01_access_control_and_rbac(self):
        self.assertEqual(self.client.get("/api/queue", headers=self.headers).status_code, 401)
        self.assertEqual(self.client.get("/api/doctor/patient/1200", headers=self.headers).status_code, 401)
        self.assertEqual(self.client.get("/my-readings", headers=self.headers).status_code, 302)
        self.assertEqual(self.client.get("/admin/export/users", headers=self.headers).status_code, 302)

        # Patient session must NOT access doctor or admin endpoints
        csrf = self._get_csrf()
        with self.client.session_transaction() as sess:
            sess["user_id"] = 99999
            sess["username"] = "audit_patient"
        self.assertEqual(self.client.get("/api/queue", headers=self.headers).status_code, 401)
        self.assertEqual(self.client.get("/api/doctor/patient/1200", headers=self.headers).status_code, 401)
        r_status = self.client.post(
            "/api/patient/1/status",
            json={"status": "Done"},
            headers={**self.headers, "X-CSRF-Token": csrf},
        )
        self.assertEqual(r_status.status_code, 401)

    def test_02_csrf_protection(self):
        self.assertEqual(
            self.client.post("/login", data={"username": "x", "password": "y"}, headers=self.headers).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/home-log", json={"glucose_value": 110}, headers=self.headers).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/patient/1/status", json={"status": "Done"}, headers=self.headers).status_code,
            403,
        )

    def test_03_ml_and_input_validation(self):
        csrf = self._get_csrf()
        for bad_glu in ("NaN", "inf", "-5", "9999"):
            r = self.client.post(
                "/",
                data={
                    "csrf_token": csrf,
                    "Pregnancies": "1",
                    "Glucose": bad_glu,
                    "BloodPressure": "80",
                    "Insulin": "80",
                    "BMI": "25",
                    "Age": "30",
                },
                headers=self.headers,
            )
            self.assertEqual(r.status_code, 200)
            self.assertIn("valid physiological numbers", r.get_data(as_text=True))

        # Invalid phone on /checkin must be rejected
        r_chk = self.client.post(
            "/checkin",
            data={
                "csrf_token": csrf,
                "name": "Test Patient",
                "phone": "not_a_phone",
                "Pregnancies": "0",
                "Glucose": "120",
                "BloodPressure": "80",
                "BMI": "25",
                "Age": "35",
            },
            headers=self.headers,
        )
        self.assertEqual(r_chk.status_code, 200)
        self.assertIn("بشكل صحيح", r_chk.get_data(as_text=True))

    def test_04_security_headers_and_cache_control(self):
        r_home = self.client.get("/", headers=self.headers)
        self.assertEqual(r_home.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r_home.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", r_home.headers.get("Content-Security-Policy", ""))
        self.assertIn("geolocation=()", r_home.headers.get("Permissions-Policy", ""))

        r_doc = self.client.get("/doctor", headers=self.headers)
        self.assertIn("no-store", r_doc.headers.get("Cache-Control", ""))

    def test_05_sensitive_file_exposure_blocked(self):
        for path in ("/static/../diabetes_app.db", "/static/../.secret_key", "/static/../diabetes_model.pkl"):
            self.assertEqual(self.client.get(path, headers=self.headers).status_code, 404)

    def test_06_rate_limiting_and_audit_log(self):
        csrf = self._get_csrf()
        last_status = None
        for _ in range(9):
            resp = self.client.post(
                "/doctor",
                data={"csrf_token": csrf, "pin": "0000_wrong_pin"},
                headers=self.headers,
            )
            last_status = resp.status_code
        self.assertEqual(last_status, 429)
        self.assertTrue(os.path.exists(m7.AUDIT_LOG_PATH))
        with open(m7.AUDIT_LOG_PATH, "r", encoding="utf-8") as lf:
            log_text = lf.read()
        self.assertIn("RATE_LIMIT", log_text)
        self.assertNotIn("0000_wrong_pin", log_text)

    def test_07_xff_spoofing_resistance(self):
        csrf = self._get_csrf()
        # Simulate attacker rotating leftmost X-Forwarded-For while real proxy appends 198.51.100.77
        statuses = []
        for i in range(9):
            spoofed_chain = f"203.0.113.{i + 1}, {self.test_ip}"
            resp = self.client.post(
                "/doctor",
                data={"csrf_token": csrf, "pin": "wrong"},
                headers={"X-Forwarded-For": spoofed_chain},
            )
            statuses.append(resp.status_code)
        self.assertEqual(statuses[-1], 429)

    def test_08_my_readings_idor_isolation(self):
        c_clinic = m7.get_clinic_db()
        cur = c_clinic.execute(
            "INSERT INTO home_readings (user_id, patient_code, glucose_value, reading_type, notes, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
            (888881, 999001, 145.0, "صائم", "SECRET_USER_A_NOTE", "2026-12-03 10:00"),
        )
        row_a_id = cur.lastrowid
        c_clinic.commit()
        c_clinic.close()

        try:
            csrf = self._get_csrf()
            with self.client.session_transaction() as sess:
                sess["user_id"] = 888882
                sess["username"] = "audit_user_b"

            r_page = self.client.get("/my-readings", headers=self.headers)
            self.assertEqual(r_page.status_code, 200)
            self.assertNotIn("SECRET_USER_A_NOTE", r_page.get_data(as_text=True))

            r_api = self.client.post(
                "/api/home-log",
                json={"glucose_value": 105, "reading_type": "عشوائي", "notes": "USER_B_NOTE", "patient_code": "999001"},
                headers={**self.headers, "X-CSRF-Token": csrf},
            )
            self.assertEqual(r_api.status_code, 200)
            body = r_api.get_data(as_text=True)
            self.assertIn("USER_B_NOTE", body)
            self.assertNotIn("SECRET_USER_A_NOTE", body)
        finally:
            c_clinic = m7.get_clinic_db()
            c_clinic.execute("DELETE FROM home_readings WHERE id = ? OR user_id = 888882", (row_a_id,))
            c_clinic.commit()
            c_clinic.close()

    def test_09_ajax_csrf_tight_csp_and_proxy_https(self):
        with self.client.session_transaction() as sess:
            sess["doctor_auth"] = True
            sess["user_id"] = 888882
            sess["_csrf_token"] = "valid_csrf_tok"

        # Missing or wrong CSRF token on AJAX endpoints must return 403
        for ep, payload in (
            ("/api/home-log", {"glucose_value": 110}),
            ("/api/patient/1/status", {"status": "Done"}),
            ("/api/doctor/patient/1/phone", {"phone": "01000000000"}),
        ):
            self.assertEqual(
                self.client.post(ep, json=payload, headers={**self.headers, "X-CSRF-Token": "wrong"}).status_code,
                403,
            )

        r = self.client.get("/", headers={**self.headers, "X-Forwarded-Proto": "https"})
        csp = r.headers.get("Content-Security-Policy", "")
        self.assertIn("https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js", csp)
        self.assertNotIn("https://cdn.jsdelivr.net;", csp)
        self.assertIn("max-age=31536000", r.headers.get("Strict-Transport-Security", ""))

    def test_10_signed_owner_ignore_cookie(self):
        ua_headers = {
            **self.headers,
            "User-Agent": "Mozilla/5.0 (Linux; Android 14) Chrome/125.0 Mobile",
        }
        try:
            # 1) Forged cookie must NOT bypass visit logging
            self.client.set_cookie("m7_owner_ignore", "1")
            self.client.get("/", headers=ua_headers)
            conn = m7.get_db()
            cnt_after_forged = conn.execute(
                "SELECT COUNT(*) FROM page_visits WHERE ip_address = ?", (self.test_ip,)
            ).fetchone()[0]
            conn.close()
            self.assertEqual(cnt_after_forged, 1)

            # 2) Admin activates device exclusion -> deletes past visits & sets signed cookie
            csrf = self._get_csrf()
            with self.client.session_transaction() as sess:
                sess["admin_id"] = 1
                sess["admin_user"] = "malek"
                sess["admin_role"] = "super"

            r_on = self.client.post("/admin/toggle_ignore_device", data={"csrf_token": csrf}, headers=ua_headers)
            self.assertEqual(r_on.status_code, 302)
            conn = m7.get_db()
            cnt_after_toggle = conn.execute(
                "SELECT COUNT(*) FROM page_visits WHERE ip_address = ?", (self.test_ip,)
            ).fetchone()[0]
            conn.close()
            self.assertEqual(cnt_after_toggle, 0)

            # 3) Logout admin, keep signed cookie -> visit must NOT be logged
            self.client.get("/admin/logout", headers=ua_headers)
            self.client.get("/", headers=ua_headers)
            conn = m7.get_db()
            cnt_after_ignored = conn.execute(
                "SELECT COUNT(*) FROM page_visits WHERE ip_address = ?", (self.test_ip,)
            ).fetchone()[0]
            conn.close()
            self.assertEqual(cnt_after_ignored, 0)
        finally:
            conn = m7.get_db()
            conn.execute("DELETE FROM page_visits WHERE ip_address = ?", (self.test_ip,))
            conn.commit()
            conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
