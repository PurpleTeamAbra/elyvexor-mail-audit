import unittest
import tempfile
import os
import importlib
import opt_in
from pathlib import Path
from unittest.mock import patch
from opt_in import create_verification, verify_token

from app import app
from email_validator import validate_email, validate_file


class EmailValidatorTests(unittest.TestCase):
    def test_health_endpoint(self):
        with app.test_client() as client:
            response = client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "ok")

    def test_valid_syntax_and_role_account(self):
        result = validate_email("support@example.com", check_mx=False)
        self.assertTrue(result.syntax_valid)
        self.assertTrue(result.role_account)

    def test_rejects_disposable_domain(self):
        result = validate_email("person@mailinator.com", check_mx=False)
        self.assertFalse(result.valid)
        self.assertTrue(result.disposable)

    def test_rejects_invalid_syntax(self):
        result = validate_email("bad..name@example.com", check_mx=False)
        self.assertFalse(result.valid)
        self.assertFalse(result.syntax_valid)

    def test_rejects_missing_at_sign(self):
        result = validate_email("not-an-email", check_mx=False)
        self.assertFalse(result.valid)

    def test_csv_duplicate_and_original_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "emails.csv"
            output_path = Path(directory) / "report.csv"
            input_path.write_text(
                "email\nPerson@Example.com\nperson@example.com\nbad-address\n",
                encoding="utf-8",
            )
            results = validate_file(input_path, output_path, check_mx=False)
            self.assertEqual(len(results), 3)
            self.assertTrue(results[1]["duplicate"])
            self.assertIn("original", results[0])
            self.assertTrue(output_path.exists())

    def test_txt_file_creates_csv_report(self):
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "addresses.txt"
            output_path = Path(directory) / "report.csv"
            input_path.write_text(
                "one@example.com, two@outlook.com\nbad-address\n",
                encoding="utf-8",
            )
            results = validate_file(input_path, output_path, check_mx=False)
            self.assertEqual(len(results), 3)
            self.assertTrue(output_path.exists())

    def test_microsoft_domain_typo_suggestion(self):
        result = validate_email("name@mirvosoft.com", check_mx=False)
        self.assertEqual(result.domain_typo_suggestion, "microsoft.com")

    def test_supported_provider_domains(self):
        for address in (
            "name@microsoft.com",
            "name@hotmail.com",
            "name@outlook.com",
            "name@gmail.com",
            "name@yahoo.com",
            "name@icloud.com",
            "name@proton.me",
        ):
            result = validate_email(address, check_mx=False)
            self.assertTrue(result.syntax_valid)
            self.assertFalse(result.opt_in_verified)

    def test_opt_in_verification(self):
        token, _ = create_verification("owner@gmail.com")
        self.assertTrue(verify_token(token, "owner@gmail.com"))
        self.assertFalse(verify_token(token, "owner@gmail.com"))

    def test_non_string_email_is_invalid(self):
        result = validate_email(123, check_mx=False)
        self.assertFalse(result.valid)
        self.assertFalse(result.syntax_valid)
        self.assertEqual(result.reason, "Email must be a string")

    def test_known_domain_typo_is_not_valid(self):
        result = validate_email("name@gmail.con", check_mx=False)
        self.assertFalse(result.valid)
        self.assertEqual(result.domain_typo_suggestion, "gmail.com")

    def test_api_rejects_non_string_email(self):
        with app.test_client() as client:
            response = client.post("/api/validate", json={"email": 123})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "email must be a string")

    def test_api_rejects_non_array_bulk_input(self):
        with app.test_client() as client:
            response = client.post("/api/validate/bulk", json={"emails": "name@example.com"})
        self.assertEqual(response.status_code, 400)

    def test_api_exports_csv_report(self):
        with app.test_client() as client:
            response = client.post(
                "/api/report/csv",
                json={"results": [{"email": "name@example.com", "valid": True}]},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/csv")
        self.assertIn("email-validation-report.csv", response.headers["Content-Disposition"])
        self.assertIn("name@example.com", response.get_data(as_text=True))

    def test_disposable_subdomain_is_detected(self):
        result = validate_email("person@sub.mailinator.com", check_mx=False)
        self.assertTrue(result.disposable)
        self.assertFalse(result.valid)

    def test_opt_in_api_requires_smtp_and_does_not_return_token(self):
        with patch("app.validate_email") as validate_mock:
            validate_mock.return_value.valid = True
            with app.test_client() as client:
                response = client.post(
                    "/api/opt-in/create",
                    json={"email": "owner@gmail.com"},
                )
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("verification_token", response.get_json())

    def test_opt_in_api_sends_email_without_returning_token(self):
        smtp_settings = {
            "SMTP_HOST": "smtp.example.com",
            "SMTP_PORT": "587",
            "SMTP_USER": "audit@example.com",
            "SMTP_PASSWORD": "test-password",
            "SMTP_FROM": "audit@example.com",
            "SMTP_STARTTLS": "true",
        }
        with patch.dict("os.environ", smtp_settings, clear=False):
            with patch("app.validate_email") as validate_mock:
                validate_mock.return_value.valid = True
                with patch("app.smtplib.SMTP") as smtp_mock:
                    smtp_mock.return_value.__enter__.return_value = smtp_mock.return_value
                    with app.test_client() as client:
                        response = client.post(
                            "/api/opt-in/create",
                            json={"email": "owner@gmail.com"},
                        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "pending")
        self.assertNotIn("verification_token", response.get_json())
        smtp_mock.return_value.send_message.assert_called_once()

    def test_session_cookie_flags_are_explicit(self):
        self.assertTrue(app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(app.config["SESSION_COOKIE_SAMESITE"], "Strict")

    def test_opt_in_requests_survive_module_reload_with_sqlite(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = os.path.join(directory, "opt-in.sqlite3")
            with patch.dict("os.environ", {"OPT_IN_DB": db_path}, clear=False):
                module = importlib.reload(opt_in)
                token, _ = module.create_verification("owner@example.com")
                module = importlib.reload(opt_in)
                self.assertTrue(module.verify_token(token, "owner@example.com"))
        importlib.reload(opt_in)

    def test_csv_input_is_capped_at_ten_thousand_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "emails.csv"
            input_path.write_text(
                "email\n" + "".join(f"user{i}@example.com\n" for i in range(10001)),
                encoding="utf-8",
            )
            results = validate_file(input_path, check_mx=False)
            self.assertEqual(len(results), 10000)


if __name__ == "__main__":
    unittest.main()
