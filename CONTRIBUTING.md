# Contributing

1. Copy `templates/hunt.yml` into `hunts/<tactic>/TH-xxx-short-name.yml`, using the next free ID.
2. Write the hypothesis first, then the queries. Each hunt needs at least `qradar_aql` and `elastic_kql`.
3. Use ECS field names for Elastic (or `winlog.*` for raw Windows fields). For QRadar, list any new custom property in `docs/qradar-custom-properties.md`.
4. Run the checks and regenerate the docs:

   ```bash
   pip install -r requirements-dev.txt
   python scripts/validate.py
   python scripts/build.py
   ```

5. Commit the YAML together with the regenerated files. CI runs `validate.py` and `build.py --check`.

Style notes:

- AQL: use `OR` chains rather than `IN (...)`, use `%` wildcards instead of backslashes, and end with a time clause.
- Keep the triage notes actionable: what to pivot to, and what makes a result benign.
