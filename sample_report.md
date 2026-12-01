# Identity Audit Report (2026-12-01)

Accounts reviewed: 10 | Findings: 11

| Severity | User | Check | Detail |
|---|---|---|---|
| High | u001 (Ana Ruiz) | Segregation of duties conflict | Holds both AP_Create_Vendor and AP_Approve_Payment |
| High | u003 (Carla Diaz) | Privileged account without MFA | Domain_Admin |
| High | u005 (Eli Stone) | Leaver access not removed | Logged in 2026-10-02 after termination on 2026-09-30 |
| High | u006 (Faye Kim) | Segregation of duties conflict | Holds both HR_Admin and Payroll_Approve |
| High | u008 (Hana Cho) | Segregation of duties conflict | Holds both GL_Post and GL_Approve |
| High | u009 (Ivan Cruz) | Segregation of duties conflict | Holds both Helpdesk and Domain_Admin |
| High | u010 (svc_backup) | Privileged account without MFA | Backup_Operator |
| Medium | u003 (Carla Diaz) | Access review overdue | Last certified 2026-03-01 (275 days ago) |
| Medium | u008 (Hana Cho) | Access review overdue | Last certified 2026-02-12 (292 days ago) |
| Medium | u010 (svc_backup) | Access review overdue | Last certified 2025-12-01 (365 days ago) |
| Low | u007 (Gus Lee) | Stale account | No login for 140 days |
