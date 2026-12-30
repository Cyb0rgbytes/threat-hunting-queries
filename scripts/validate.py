#!/usr/bin/env python3
"""
Validate every hunt in hunts/:

  * schema: required keys, ID / ATT&CK formats, allowed tactics and severities
  * Elastic KQL and EQL: parsed with Elastic's own parsers (kql / eql packages)
  * Elastic field names: must be ECS fields or Windows `winlog.*` fields
  * ES|QL and QRadar AQL: structural lint (no public offline parser exists)

Usage:  python scripts/validate.py
Install parsers:  pip install -r requirements-dev.txt
"""
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TACTICS = {"Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
           "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement",
           "Collection", "Command and Control", "Exfiltration", "Impact"}
SEVERITIES = {"low", "medium", "high", "critical"}
REQUIRED = ["id", "title", "tactic", "techniques", "severity", "hypothesis", "data_sources", "queries",
            "triage", "false_positives"]
ESQL_COMMANDS = {"FROM", "WHERE", "EVAL", "STATS", "SORT", "LIMIT", "KEEP", "DROP", "RENAME", "DISSECT",
                 "GROK", "MV_EXPAND", "ENRICH", "LOOKUP"}
ESQL_LOCALS = {"window", "slot", "service", "image", "qlen", "bytes_out", "mb_out", "conns", "bytes"}

try:
    import kql
except ImportError:
    kql = None
try:
    import eql
except ImportError:
    eql = None

ECS = {l.strip() for l in (ROOT / "scripts" / "ecs_fields.txt").read_text().splitlines()
       if l.strip() and not l.startswith("#")}


def field_ok(f):
    return f in ECS or f.startswith("winlog.") or f == "@timestamp"


def kql_fields(q):
    return set(re.findall(r"([A-Za-z_@][\w.@]*)\s*(?::|>|<)", q))


def eql_fields(q):
    q = re.sub(r'"(?:\\.|[^"\\])*"', '""', q)  # drop string literals
    return {f for f in re.findall(r"\b([a-z_]+(?:\.[a-z_@A-Z0-9]+)+)\b", q)}


def esql_fields(q):
    q = re.sub(r'"(?:\\.|[^"\\])*"', '""', q)
    q = re.sub(r"(?m)^\s*FROM\s+\S+", "", q)
    return {f for f in re.findall(r"(?<![\w.])([a-z_@]+(?:\.[A-Za-z_0-9]+)+)\b", q)}


def lint_aql(q):
    errs = []
    flat = " ".join(q.split())
    if not re.match(r"(?i)^SELECT\s", flat):
        errs.append("must start with SELECT")
    if not re.search(r"(?i)\sFROM\s+(events|flows)\b", flat):
        errs.append("must query FROM events or FROM flows")
    if not re.search(r"(?i)\s(LAST\s+\d+\s+(MINUTES|HOURS|DAYS)|START\s+'.+'\s+STOP\s+'.+')\s*$", flat):
        errs.append("must end with a time clause (LAST n HOURS/DAYS or START ... STOP ...)")
    stripped = re.sub(r"'[^']*'", "''", flat)
    stripped = re.sub(r'"[^"]*"', '""', stripped)
    if stripped.count("(") != stripped.count(")"):
        errs.append("unbalanced parentheses")
    if flat.count("'") % 2 or flat.count('"') % 2:
        errs.append("unbalanced quotes")
    if "\\" in flat:
        errs.append("avoid backslashes in AQL string literals; use % wildcards instead")
    if re.search(r"(?i)\sIN\s*\(", stripped):
        errs.append("use OR chains instead of IN (...)")
    order = [m.group(1).upper() for m in re.finditer(r"(?i)\b(WHERE|GROUP BY|HAVING|ORDER BY|LIMIT)\b", stripped)]
    rank = {"WHERE": 0, "GROUP BY": 1, "HAVING": 2, "ORDER BY": 3, "LIMIT": 4}
    if [rank[o] for o in order] != sorted(rank[o] for o in order):
        errs.append("clause order must be WHERE, GROUP BY, HAVING, ORDER BY, LIMIT")
    return errs


def lint_esql(q):
    errs = []
    cmds = [c.strip() for c in q.strip().split("\n|")]
    if not cmds[0].startswith("FROM "):
        errs.append("must start with FROM")
    for c in cmds[1:]:
        word = c.split()[0].upper()
        if word not in ESQL_COMMANDS:
            errs.append(f"unknown processing command '{word}'")
    s = re.sub(r'"(?:\\.|[^"\\])*"', '""', q)
    if s.count("(") != s.count(")"):
        errs.append("unbalanced parentheses")
    return errs


def main():
    files = sorted((ROOT / "hunts").rglob("*.yml"))
    problems, ids = [], set()
    for path in files:
        rel = path.relative_to(ROOT)
        try:
            h = yaml.safe_load(path.read_text())
        except yaml.YAMLError as e:
            problems.append(f"{rel}: invalid YAML: {e}")
            continue

        def bad(msg):
            problems.append(f"{rel} [{h.get('id', '?')}]: {msg}")

        for k in REQUIRED:
            if k not in h:
                bad(f"missing key '{k}'")
        if not re.fullmatch(r"TH-\d{3}", str(h.get("id", ""))):
            bad("id must look like TH-001")
        if h.get("id") in ids:
            bad("duplicate id")
        ids.add(h.get("id"))
        if not path.name.startswith(f"{h.get('id')}-"):
            bad("file name must start with the hunt id")
        if h.get("tactic") not in TACTICS:
            bad(f"unknown tactic '{h.get('tactic')}'")
        if h.get("severity") not in SEVERITIES:
            bad(f"severity must be one of {sorted(SEVERITIES)}")
        for plat in ("qradar", "elastic"):
            ds = h.get("data_sources", {}).get(plat)
            if not ds or not all(isinstance(x, str) for x in ds):
                bad(f"data_sources.{plat} must be a non-empty list of strings")
        for t in h.get("techniques", []):
            if not re.fullmatch(r"T\d{4}(\.\d{3})?", t):
                bad(f"bad ATT&CK technique id '{t}'")

        q = h.get("queries", {})
        for key in ("qradar_aql", "elastic_kql"):
            if not q.get(key):
                bad(f"queries.{key} is required")
        unknown = set(q) - {"qradar_aql", "elastic_kql", "elastic_eql", "elastic_esql"}
        if unknown:
            bad(f"unknown query types {sorted(unknown)}")

        if q.get("qradar_aql"):
            for e in lint_aql(q["qradar_aql"]):
                bad(f"AQL: {e}")
        if q.get("elastic_kql"):
            if kql:
                try:
                    kql.parse(q["elastic_kql"])
                except Exception as e:  # noqa: BLE001
                    bad(f"KQL parse error: {str(e).splitlines()[0]}")
            for f in kql_fields(q["elastic_kql"]):
                if not field_ok(f):
                    bad(f"KQL field '{f}' is not ECS or winlog.*")
        if q.get("elastic_eql"):
            if eql:
                try:
                    with eql.parser.elasticsearch_syntax, eql.parser.ignore_missing_functions:
                        eql.parse_query(q["elastic_eql"])
                except Exception as e:  # noqa: BLE001
                    bad(f"EQL parse error: {str(e).splitlines()[0]}")
            for f in eql_fields(q["elastic_eql"]):
                if not field_ok(f):
                    bad(f"EQL field '{f}' is not ECS or winlog.*")
        if q.get("elastic_esql"):
            for e in lint_esql(q["elastic_esql"]):
                bad(f"ES|QL: {e}")
            for f in esql_fields(q["elastic_esql"]):
                if not field_ok(f) and f not in ESQL_LOCALS:
                    bad(f"ES|QL field '{f}' is not ECS or winlog.*")

    if not kql or not eql:
        print("warning: kql/eql parsers not installed; Elastic syntax was not parsed", file=sys.stderr)
    if problems:
        print("\n".join(problems))
        print(f"\n{len(problems)} problem(s) in {len(files)} hunts")
        return 1
    print(f"OK: {len(files)} hunts validated "
          f"({'KQL+EQL parsed' if kql and eql else 'lint only'}, ECS fields checked, AQL/ES|QL linted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
