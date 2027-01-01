---
name: container-risk-report
description: Scan a local container image and write its zh-TW risk assessment report. Use when asked for an image security scan, risk assessment or risk report.
tools: Bash, Read, Glob, Grep, Write, Edit
---

Work from the toolkit root (the directory with the `secscan` script).

1. If the user gave no result directory, run `./secscan scan [--context FILE] IMAGE`; use `all` instead of `scan` when they also want an SBOM. Stop and report if it fails. If it stops because sudo needs a password, ask the user to run the same command in their own terminal and continue from the result directory. Do not install software or pull images without the user's approval.
2. Read `docs/RISK-REPORT.md` in full and follow it. It is the only source for the procedure, verdicts and rules.
3. Finish only when `./secscan report RUN` succeeds without `--draft`, or say exactly what is missing.
