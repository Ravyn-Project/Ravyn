"""Validate the Ravyn contracts folder.

Checks, in order:
  1. Every file contracts/<name>.schema.json is valid JSON and a valid JSON Schema
     (the draft is taken from its "$schema" field; Draft 2020-12 if missing).
  2. Every sample in contracts/samples/<name>/ (any depth, *.json) is valid
     against contracts/<name>.schema.json.
  3. Every samples folder has a matching schema, so no sample goes unchecked.

Exit code 0 when everything passes, 1 otherwise.

Usage:
  python validate_contracts.py [path/to/contracts]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from jsonschema.validators import validator_for

SCHEMA_SUFFIX = ".schema.json"


def load_json(path: Path, errors: list[str]):
    try:
        with path.open(encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        errors.append(f"{path}: not valid JSON ({e})")
    except OSError as e:
        errors.append(f"{path}: cannot read ({e})")
    return None


def main(contracts_dir: Path) -> int:
    errors: list[str] = []
    checked_samples = 0

    if not contracts_dir.is_dir():
        print(f"ERROR: {contracts_dir} is not a folder")
        return 1

    # 1. Load and check every schema.
    validators = {}
    for schema_path in sorted(contracts_dir.glob(f"*{SCHEMA_SUFFIX}")):
        name = schema_path.name[: -len(SCHEMA_SUFFIX)]
        schema = load_json(schema_path, errors)
        if schema is None:
            continue
        cls = validator_for(schema, default=Draft202012Validator)
        try:
            cls.check_schema(schema)
        except SchemaError as e:
            errors.append(f"{schema_path}: invalid JSON Schema: {e.message}")
            continue
        validators[name] = cls(schema)
        print(f"schema ok   {schema_path.name}")

    # 2 and 3. Check every samples folder against its schema.
    samples_root = contracts_dir / "samples"
    if samples_root.is_dir():
        for message_dir in sorted(p for p in samples_root.iterdir() if p.is_dir()):
            name = message_dir.name
            sample_files = sorted(message_dir.rglob("*.json"))
            if name not in validators:
                if sample_files:
                    errors.append(
                        f"{message_dir}: has samples but no contracts/{name}{SCHEMA_SUFFIX}"
                    )
                continue
            validator = validators[name]
            for sample_path in sample_files:
                sample = load_json(sample_path, errors)
                if sample is None:
                    continue
                sample_errors = sorted(
                    validator.iter_errors(sample), key=lambda e: list(e.path)
                )
                if sample_errors:
                    for err in sample_errors:
                        where = "/".join(str(p) for p in err.path) or "(root)"
                        errors.append(f"{sample_path}: at {where}: {err.message}")
                else:
                    print(f"sample ok   {sample_path.relative_to(contracts_dir)}")
                checked_samples += 1

    print()
    print(f"{len(validators)} schema(s), {checked_samples} sample(s) checked")
    if not validators:
        print("Note: no schemas in contracts/ yet; nothing to validate.")

    if errors:
        print(f"\n{len(errors)} problem(s):")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("All contracts valid.")
    return 0


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("contracts")
    sys.exit(main(target))
