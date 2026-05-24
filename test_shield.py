"""
test_shield.py — Unit Tests for QueryShield
"""

import unittest
from shield import QueryShield


class TestQueryShield(unittest.TestCase):
    def setUp(self):
        self.shield = QueryShield()

    def test_pii_column_detection(self):
        query = "SELECT first_name, user_email, security_ssn FROM members"
        pii = self.shield.detect_pii_columns(query)
        self.assertIn("user_email", pii)
        self.assertIn("security_ssn", pii)
        self.assertEqual(pii["security_ssn"], "HIGH")
        self.assertEqual(pii["user_email"], "MEDIUM")

    def test_security_audit_sqli(self):
        sqli_query = "SELECT * FROM users WHERE username = 'admin' OR '1'='1'"
        warnings = self.shield.audit_security(sqli_query)
        self.assertTrue(len(warnings) > 0)
        self.assertEqual(warnings[0]["threat"], "TAUTOLOGY")

    def test_sanitize_masking(self):
        query = "INSERT INTO users (email, ssn) VALUES ('test@domain.com', '123-45-6789')"
        sanitized = self.shield.sanitize(query, strategy="mask")
        self.assertIn("'****@****.***'", sanitized)
        self.assertIn("'***-**-****'", sanitized)
        self.assertNotIn("test@domain.com", sanitized)

    def test_sanitize_redacting(self):
        query = "SELECT * FROM users WHERE email = 'jane@doe.com'"
        sanitized = self.shield.sanitize(query, strategy="redact")
        self.assertIn("'[REDACTED:EMAIL]'", sanitized)


if __name__ == "__main__":
    unittest.main()
