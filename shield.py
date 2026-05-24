"""
shield.py — QueryShield Core Logic
Parses, sanitizes, and audits SQL queries for data privacy and security.
"""

import re
import hashlib
from typing import List, Dict, Tuple, Optional

# Sensitive column names to flag as PII
PII_COLUMNS = {
    "ssn": "HIGH",
    "social_security": "HIGH",
    "credit_card": "HIGH",
    "card_num": "HIGH",
    "password": "HIGH",
    "passphrase": "HIGH",
    "email": "MEDIUM",
    "phone": "MEDIUM",
    "mobile": "MEDIUM",
    "birth_date": "MEDIUM",
    "dob": "MEDIUM",
    "salary": "MEDIUM",
    "address": "LOW",
    "ip_address": "LOW",
}

# Regex to detect literal values inside SQL (strings inside quotes, numbers)
STRING_LITERAL_PATTERN = re.compile(r"'(.*?)'")
NUMBER_LITERAL_PATTERN = re.compile(r"\b\d+\b")

# Regex pattern for PII identification in literal text
EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
SSN_REGEX = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD_REGEX = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
PHONE_REGEX = re.compile(r"\b(?:\+?\d{1,3}[\s-]?)?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}\b")

# Common SQL Injection patterns for auditing
SQLI_PATTERNS = {
    "tautology": re.compile(r"(?i)\bOR\b\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?"),
    "union_injection": re.compile(r"(?i)\bUNION\b\s+(?:\bALL\b\s+)?\bSELECT\b"),
    "comment_injection": re.compile(r"--|/\*|\*/|#"),
    "system_command": re.compile(r"(?i)\b(?:xp_cmdshell|exec|execute|sp_executesql)\b"),
}


class QueryShield:
    def __init__(self, key: str = "QueryShieldSalt"):
        self.salt = key.encode()

    def detect_pii_columns(self, query: str) -> Dict[str, str]:
        """
        Scan SQL identifiers (columns/aliases) for PII keywords.
        Returns a dictionary of found PII column names and their risk level.
        """
        # Tokenize by non-alphanumeric chars to grab column names
        tokens = set(re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b", query))
        found_pii = {}
        for token in tokens:
            token_lower = token.lower()
            # Match directly or by substrings
            for pii_col, risk in PII_COLUMNS.items():
                if pii_col in token_lower:
                    found_pii[token] = risk
        return found_pii

    def audit_security(self, query: str) -> List[Dict[str, str]]:
        """
        Audit a SQL query for potential SQL Injection patterns.
        """
        warnings = []
        for threat, pattern in SQLI_PATTERNS.items():
            if pattern.search(query):
                warnings.append({
                    "threat": threat.replace("_", " ").upper(),
                    "description": f"Potential {threat.replace('_', ' ')} detected in query structure."
                })
        return warnings

    def sanitize(self, query: str, strategy: str = "mask") -> str:
        """
        Anonymize sensitive literal values inside single quotes (strings).
        Supports: 'mask', 'redact', 'hash'.
        """
        def replace_match(match):
            val = match.group(1)
            # Detect what kind of PII the literal is
            if EMAIL_REGEX.search(val):
                return self._apply_strategy(val, "EMAIL", strategy)
            elif SSN_REGEX.search(val):
                return self._apply_strategy(val, "SSN", strategy)
            elif CARD_REGEX.search(val):
                return self._apply_strategy(val, "CREDIT_CARD", strategy)
            elif PHONE_REGEX.search(val):
                return self._apply_strategy(val, "PHONE", strategy)
            
            # General string masking if query looks like sensitive column assignment
            return f"'{self._apply_strategy(val, 'LITERAL', strategy)[1:-1]}'"

        return STRING_LITERAL_PATTERN.sub(replace_match, query)

    def _apply_strategy(self, val: str, label: str, strategy: str) -> str:
        if strategy == "redact":
            return f"'[REDACTED:{label}]'"
        elif strategy == "hash":
            h = hashlib.sha256(val.encode() + self.salt).hexdigest()[:8]
            return f"'[HASH:{h}]'"
        else:  # mask
            if label == "EMAIL":
                return "'****@****.***'"
            elif label == "SSN":
                return "'***-**-****'"
            elif label == "CREDIT_CARD":
                return "'**** **** **** ****'"
            elif label == "PHONE":
                return "'***-***-****'"
            return "'********'"


# Demo test
if __name__ == "__main__":
    shield = QueryShield()
    sample_query = (
        "SELECT id, user_email, ssn_number FROM members "
        "WHERE user_email = 'john.doe@gmail.com' AND ssn = '999-12-3456' "
        "OR 1=1 --"
    )
    print("=== QueryShield Demo ===\n")
    print(f"Query: {sample_query}\n")
    
    pii = shield.detect_pii_columns(sample_query)
    print("PII Columns Detected:")
    for col, risk in pii.items():
        print(f"  - {col} [{risk}]")
        
    security = shield.audit_security(sample_query)
    print("\nSecurity Audits:")
    for warn in security:
        print(f"  ⚠️  {warn['threat']}: {warn['description']}")
        
    print("\nSanitized Queries:")
    for strategy in ["mask", "redact", "hash"]:
        print(f"  {strategy.upper():7}: {shield.sanitize(sample_query, strategy)}")
