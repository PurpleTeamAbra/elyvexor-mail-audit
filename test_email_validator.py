import unittest
import tempfile
from pathlib import Path
from opt_in import create_verification, verify_token

from email_validator import validate_email, validate_file


class EmailValidatorTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
