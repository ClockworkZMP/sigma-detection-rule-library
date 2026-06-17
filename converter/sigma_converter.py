#!/usr/bin/env python3
"""
Sigma Rule Converter
====================
Converts Sigma detection rules to Splunk SPL and Elasticsearch/OpenSearch
query syntax. Supports field mapping per log source type.

Usage:
    python converter/sigma_converter.py rules/execution/T1059_powershell_encoded.yml --target splunk
    python converter/sigma_converter.py rules/ --target elastic --output converted/
    python converter/sigma_converter.py rules/ --target splunk --validate
"""

import argparse
import sys
import json
import re
from pathlib import Path
from typing import Optional

try:
    import yaml
except ImportError:
    print("[ERROR] pyyaml required: pip install pyyaml")
    sys.exit(1)


# Field mappings: Sigma field name -> target platform field name
SPLUNK_FIELD_MAP = {
    "Image": "process_path",
    "CommandLine": "process_command_line",
    "ParentImage": "parent_process_path",
    "ParentCommandLine": "parent_process_command_line",
    "User": "user",
    "EventID": "EventCode",
    "TargetObject": "registry_key_path",
    "Details": "registry_value_data",
    "TargetImage": "target_process_path",
    "SourceImage": "source_process_path",
    "GrantedAccess": "granted_access",
    "LogonType": "Logon_Type",
    "IpAddress": "src_ip",
    "TargetUserName": "dest_user",
    "eventSource": "eventSource",
    "eventName": "eventName",
    "userIdentity.type": "userIdentity.type",
    "userIdentity.arn": "userIdentity.arn",
    "sourceIPAddress": "sourceIPAddress",
    "outcome.result": "outcome.result",
    "eventType": "eventType",
    "actor.alternateId": "actor.alternateId",
}

ELASTIC_FIELD_MAP = {
    "Image": "process.executable",
    "CommandLine": "process.command_line",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "User": "user.name",
    "EventID": "winlog.event_id",
    "TargetObject": "registry.path",
    "Details": "registry.data.strings",
    "TargetImage": "winlog.event_data.TargetImage",
    "SourceImage": "winlog.event_data.SourceImage",
    "GrantedAccess": "winlog.event_data.GrantedAccess",
    "LogonType": "winlog.event_data.LogonType",
    "IpAddress": "source.ip",
    "TargetUserName": "winlog.event_data.TargetUserName",
    "eventSource": "aws.cloudtrail.event_source",
    "eventName": "event.action",
    "userIdentity.type": "aws.cloudtrail.user_identity.type",
    "userIdentity.arn": "aws.cloudtrail.user_identity.arn",
    "sourceIPAddress": "source.ip",
    "outcome.result": "event.outcome",
    "eventType": "event.action",
    "actor.alternateId": "user.email",
}


class SigmaConverter:
    def __init__(self, target: str):
        self.target = target
        self.field_map = SPLUNK_FIELD_MAP if target == "splunk" else ELASTIC_FIELD_MAP

    def load_rule(self, path: Path) -> Optional[dict]:
        try:
            with open(path) as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"[ERROR] Failed to load {path}: {e}")
            return None

    def map_field(self, field: str) -> str:
        return self.field_map.get(field, field)

    def _parse_condition_value(self, field: str, modifiers: list, values) -> str:
        """Convert a Sigma field+modifier+value into a platform query fragment."""
        mapped_field = self.map_field(field)
        if isinstance(values, (str, int, bool)):
            values = [values]

        parts = []
        for val in values:
            val_str = str(val)
            if self.target == "splunk":
                if "endswith" in modifiers:
                    parts.append(f'{mapped_field}="*{val_str}"')
                elif "startswith" in modifiers:
                    parts.append(f'{mapped_field}="{val_str}*"')
                elif "contains" in modifiers:
                    parts.append(f'{mapped_field}="*{val_str}*"')
                elif "re" in modifiers:
                    parts.append(f'{mapped_field}=~"{val_str}"')
                else:
                    parts.append(f'{mapped_field}="{val_str}"')
            else:  # elastic
                if "endswith" in modifiers:
                    parts.append(f'{mapped_field}: "*{val_str}"')
                elif "startswith" in modifiers:
                    parts.append(f'{mapped_field}: "{val_str}*"')
                elif "contains" in modifiers:
                    parts.append(f'{mapped_field}: "*{val_str}*"')
                elif "re" in modifiers:
                    parts.append(f'{mapped_field}: /{val_str}/')
                else:
                    parts.append(f'{mapped_field}: "{val_str}"')

        joiner = " AND " if "all" in modifiers else " OR "
        if len(parts) > 1:
            return f"({joiner.join(parts)})"
        return parts[0] if parts else ""

    def _parse_selection(self, selection: dict) -> str:
        """Convert a detection selection dict to a query string."""
        clauses = []
        for key, values in selection.items():
            parts = key.split("|")
            field = parts[0]
            modifiers = parts[1:] if len(parts) > 1 else []
            clause = self._parse_condition_value(field, modifiers, values)
            if clause:
                clauses.append(clause)

        if self.target == "splunk":
            return " AND ".join(clauses)
        else:
            return " AND ".join(clauses)

    def convert(self, rule: dict) -> str:
        detection = rule.get("detection", {})
        condition_str = detection.get("condition", "")
        title = rule.get("title", "Unknown Rule")
        level = rule.get("level", "medium")
        tags = rule.get("tags", [])

        # Build named selection queries
        selection_queries = {}
        for key, val in detection.items():
            if key in ("condition", "timeframe"):
                continue
            if isinstance(val, dict):
                selection_queries[key] = self._parse_selection(val)

        if self.target == "splunk":
            return self._build_splunk(title, level, tags, selection_queries, condition_str, detection)
        else:
            return self._build_elastic(title, level, tags, selection_queries, condition_str, detection)

    def _build_splunk(self, title, level, tags, selections, condition, detection) -> str:
        lines = [f"| `comment(\"{title} | Level: {level}\")`"]

        # Simplify condition to combine selections
        query_parts = []
        for sel_name, sel_query in selections.items():
            if sel_query and "filter" not in sel_name.lower():
                query_parts.append(sel_query)

        filter_parts = []
        for sel_name, sel_query in selections.items():
            if sel_query and "filter" in sel_name.lower():
                filter_parts.append(sel_query)

        if "1 of selection_*" in condition or "selection" in condition:
            base = " OR ".join(f"({q})" for q in query_parts if q)
        else:
            base = " AND ".join(f"({q})" for q in query_parts if q)

        spl = f"index=* ({base})"
        if filter_parts:
            spl += f" NOT ({' OR '.join(f'({f})' for f in filter_parts)})"

        # Add timeframe if present
        timeframe = detection.get("timeframe")
        if timeframe:
            spl += f"\n| bin _time span={timeframe}\n| stats count by _time, *"

        mitre = [t for t in tags if t.startswith("attack.t")]
        if mitre:
            lines.append(f"| `comment(\"MITRE: {', '.join(mitre)}\")`")

        lines.append(spl)
        return "\n".join(lines)

    def _build_elastic(self, title, level, tags, selections, condition, detection) -> str:
        query_parts = []
        for sel_name, sel_query in selections.items():
            if sel_query and "filter" not in sel_name.lower():
                query_parts.append(sel_query)

        filter_parts = []
        for sel_name, sel_query in selections.items():
            if sel_query and "filter" in sel_name.lower():
                filter_parts.append(sel_query)

        if "1 of selection_*" in condition or "selection" in condition:
            must_clause = " OR ".join(f"({q})" for q in query_parts if q)
        else:
            must_clause = " AND ".join(f"({q})" for q in query_parts if q)

        kql = must_clause
        if filter_parts:
            kql += f" AND NOT ({' OR '.join(f'({f})' for f in filter_parts)})"

        mitre = [t for t in tags if t.startswith("attack.t")]
        header = f"// {title} | Level: {level} | MITRE: {', '.join(mitre)}"
        return f"{header}\n{kql}"


def validate_rule(rule: dict) -> list:
    errors = []
    required = ["title", "description", "logsource", "detection", "level"]
    for field in required:
        if field not in rule:
            errors.append(f"Missing required field: {field}")
    if "detection" in rule:
        if "condition" not in rule["detection"]:
            errors.append("detection.condition is required")
    if rule.get("level") not in ("critical", "high", "medium", "low", "informational", None):
        errors.append(f"Invalid level: {rule.get('level')}")
    return errors


def main():
    parser = argparse.ArgumentParser(description="Convert Sigma rules to Splunk SPL or Elasticsearch KQL.")
    parser.add_argument("input", help="Rule file or directory of .yml files")
    parser.add_argument("--target", "-t", choices=["splunk", "elastic"], default="splunk")
    parser.add_argument("--output", "-o", help="Output directory (default: print to stdout)")
    parser.add_argument("--validate", action="store_true", help="Validate rules without converting")
    args = parser.parse_args()

    input_path = Path(args.input)
    if input_path.is_file():
        rule_files = [input_path]
    elif input_path.is_dir():
        rule_files = list(input_path.rglob("*.yml"))
    else:
        print(f"[ERROR] Path not found: {args.input}")
        sys.exit(1)

    converter = SigmaConverter(args.target)
    error_count = 0

    for rule_file in sorted(rule_files):
        rule = converter.load_rule(rule_file)
        if not rule:
            continue

        if args.validate:
            errors = validate_rule(rule)
            if errors:
                print(f"[FAIL] {rule_file.name}: {'; '.join(errors)}")
                error_count += 1
            else:
                print(f"[PASS] {rule_file.name}: {rule.get('title')}")
            continue

        query = converter.convert(rule)

        if args.output:
            out_dir = Path(args.output)
            out_dir.mkdir(parents=True, exist_ok=True)
            ext = "spl" if args.target == "splunk" else "kql"
            out_file = out_dir / f"{rule_file.stem}.{ext}"
            out_file.write_text(query)
            print(f"[+] {rule_file.name} -> {out_file}")
        else:
            print(f"\n{'=' * 60}")
            print(f"Rule: {rule.get('title')}")
            print(f"File: {rule_file.name}")
            print(f"{'=' * 60}")
            print(query)

    if args.validate:
        total = len(rule_files)
        passed = total - error_count
        print(f"\nValidation: {passed}/{total} passed")
        if error_count:
            sys.exit(1)


if __name__ == "__main__":
    main()
