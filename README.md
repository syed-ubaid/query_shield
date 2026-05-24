# 🛡️ QueryShield

A robust Python CLI tool designed for Data Analysts and Database Administrators to audit, sanitize, and mask PII (Personally Identifiable Information) in SQL queries before they run on production databases.

## 🚀 Features

- **PII Detection**: Automatically flags potential PII columns (e.g., `ssn`, `email`, `credit_card`, `phone`) in `SELECT`, `UPDATE`, and `INSERT` statements.
- **SQL Sanitization & Masking**: Anonymizes literals and hardcoded sensitive values (like emails or passphrases) within query strings using masking, redacting, or cryptographic hashing.
- **SQL Injection Auditing**: Analyzes queries for common security threats, such as tautologies (`OR 1=1`), system function execution, and unauthorized comment injection.
- **AST-Based Parsing**: Powered by robust Abstract Syntax Tree parsing via `sqlglot` to inspect database identifiers without false-positive regex matches.
- **Dry-run Evaluation**: Runs sanitized queries on an in-memory SQLite database to confirm syntax validity.

## 🛠️ Installation

```bash
pip install -r requirements.txt
```

## 💻 Usage

```bash
# Scan a SQL query for PII columns and security warnings
python cli.py audit "SELECT first_name, email, ssn FROM users WHERE user_id = 42"

# Mask sensitive literals in a SQL query
python cli.py sanitize "INSERT INTO users (email, ssn) VALUES ('jane@doe.com', '123-45-6789')" --strategy redact
```
