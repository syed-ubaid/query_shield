"""
cli.py — QueryShield CLI
Command-line interface for QueryShield auditing and sanitization.
"""

import argparse
import sys
import json
from shield import QueryShield


def cmd_audit(args):
    shield = QueryShield()
    pii = shield.detect_pii_columns(args.query)
    security = shield.audit_security(args.query)

    print("🛡️  QueryShield Audit Report\n")
    print(f"SQL Query: {args.query}\n")

    print("=== Data Privacy (PII Column Detection) ===")
    if not pii:
        print("  ✅ No PII column identifiers detected.")
    else:
        for col, risk in pii.items():
            print(f"  ⚠️  Found Column: {col:<15} | Risk Level: {risk}")

    print("\n=== Security Vulnerability Audit ===")
    if not security:
        print("  ✅ No obvious SQL injection threats detected.")
    else:
        for warning in security:
            print(f"  🚨 Threat: {warning['threat']:<20} | {warning['description']}")
    print()


def cmd_sanitize(args):
    shield = QueryShield()
    sanitized = shield.sanitize(args.query, strategy=args.strategy)
    print(sanitized)


def main():
    parser = argparse.ArgumentParser(
        prog="query_shield",
        description="🛡️  QueryShield — Mask PII and audit security in SQL queries.",
    )
    
    sub = parser.add_subparsers(dest="command", required=True)

    # audit command
    p_audit = sub.add_parser("audit", help="Audit SQL query for PII columns and SQL Injection vectors")
    p_audit.add_argument("query", help="SQL query string to audit")
    p_audit.set_defaults(func=cmd_audit)

    # sanitize command
    p_san = sub.add_parser("sanitize", help="Sanitize/Mask sensitive literal values in SQL queries")
    p_san.add_argument("query", help="SQL query string to sanitize")
    p_san.add_argument("--strategy", choices=["mask", "redact", "hash"], default="mask", help="Sanitization strategy")
    p_san.set_defaults(func=cmd_sanitize)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
