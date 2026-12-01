"""Zero Trust Identity Audit Simulator.

Reads a user/role export (CSV), runs a set of identity and access checks,
and writes a findings report. All data in this repo is fictional.
"""
import csv
import sys
from datetime import date, datetime

AUDIT_DATE = date(2026, 12, 1)
STALE_DAYS = 90            # no login in this many days
REVIEW_DAYS = 180          # access review older than this is overdue
PRIVILEGED = {"Domain_Admin", "HR_Admin", "Backup_Operator"}
# Role pairs one person should not hold together (segregation of duties)
SOD_CONFLICTS = [
    ("AP_Create_Vendor", "AP_Approve_Payment"),
    ("GL_Post", "GL_Approve"),
    ("HR_Admin", "Payroll_Approve"),
    ("Helpdesk", "Domain_Admin"),
]


def parse(d):
    return datetime.strptime(d, "%Y-%m-%d").date() if d else None


def audit(rows):
    findings = []

    def add(sev, user, check, detail):
        findings.append((sev, user["user_id"], user["name"], check, detail))

    for u in rows:
        roles = set(u["roles"].split(";"))
        last_login = parse(u["last_login"])
        reviewed = parse(u["last_access_review"])

        if u["status"] == "terminated" and last_login and last_login > parse(u["termination_date"]):
            add("High", u, "Leaver access not removed",
                f"Logged in {last_login} after termination on {u['termination_date']}")
        elif u["status"] == "terminated":
            add("Medium", u, "Orphaned account", "Terminated user still has an enabled account")

        for a, b in SOD_CONFLICTS:
            if a in roles and b in roles:
                add("High", u, "Segregation of duties conflict", f"Holds both {a} and {b}")

        priv = roles & PRIVILEGED
        if priv and u["mfa"] != "yes":
            add("High", u, "Privileged account without MFA", ", ".join(sorted(priv)))

        if u["status"] == "active" and last_login and (AUDIT_DATE - last_login).days > STALE_DAYS:
            add("Low", u, "Stale account",
                f"No login for {(AUDIT_DATE - last_login).days} days")

        if u["status"] == "active" and reviewed and (AUDIT_DATE - reviewed).days > REVIEW_DAYS:
            add("Medium", u, "Access review overdue",
                f"Last certified {reviewed} ({(AUDIT_DATE - reviewed).days} days ago)")
    order = {"High": 0, "Medium": 1, "Low": 2}
    return sorted(findings, key=lambda f: (order[f[0]], f[1]))


def main(path="users.csv"):
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh))
    findings = audit(rows)
    print(f"# Identity Audit Report ({AUDIT_DATE})\n")
    print(f"Accounts reviewed: {len(rows)} | Findings: {len(findings)}\n")
    print("| Severity | User | Check | Detail |\n|---|---|---|---|")
    for sev, uid, name, check, detail in findings:
        print(f"| {sev} | {uid} ({name}) | {check} | {detail} |")


if __name__ == "__main__":
    main(*sys.argv[1:])
