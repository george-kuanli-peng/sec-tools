# Agent notes

Generic container image security toolkit: SBOM, scan and risk report. See `README.md` for commands.

- To assess an image, run `./secscan scan IMAGE`, then follow `docs/RISK-REPORT.md`.
- Never edit `scan.json`, `components.json` or `report.md` by hand; judgements go only into `assessment.json`.
- Never commit `reports/`; it describes weaknesses.
- Keep the toolkit generic: nothing about a particular image, product or customer belongs in tracked files.
- To change the Trivy version, follow "更新 Trivy" in `README.md`.
