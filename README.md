# Zero Trust Identity Audit Simulator

A small Python tool that runs a simulated identity and access audit on a user/role export. Built as a personal portfolio project. **All data is fictional.**

## What it checks
- Leavers who still have access, or logged in after termination
- Segregation of duties conflicts (for example, creating a vendor and approving its payment)
- Privileged accounts without MFA
- Stale accounts with no recent login
- Overdue access reviews (access certification)

## Run it
```
python3 audit_simulator.py users.csv
```
No dependencies. Output is a Markdown findings table sorted by severity. See `sample_report.md`.

## Adjusting it
Thresholds (`STALE_DAYS`, `REVIEW_DAYS`), the privileged role list, and the conflicting role pairs are constants at the top of `audit_simulator.py`.

## Limits
It reads a CSV, not a live directory. It is a learning tool, not a replacement for an audit.
