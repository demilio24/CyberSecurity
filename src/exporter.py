"""Export combined results to JSON and CSV."""
import json
from typing import Any, Dict, List

import pandas as pd

from .utils import now_iso


def export_json(results: Dict[str, Any], path: str) -> None:
    """Pretty-print full results to a JSON file with an ISO 8601 timestamp."""
    payload = dict(results)
    payload.setdefault("_exported_at", now_iso())
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True, default=str)


def export_csv(results: Dict[str, Any], path: str) -> None:
    """Flatten results into a CSV with columns source, field, value (one row per data point)."""
    rows: List[Dict[str, str]] = []
    for source_name, payload in results.items():
        if source_name.startswith("_"):
            continue
        if isinstance(payload, dict):
            for field, value in payload.items():
                if field == "raw":
                    continue
                rows.append({
                    "source": source_name,
                    "field": field,
                    "value": _stringify(value),
                })
        else:
            rows.append({"source": source_name, "field": "value", "value": _stringify(payload)})

    rows.append({
        "source": "_meta",
        "field": "exported_at",
        "value": results.get("_exported_at") or now_iso(),
    })
    pd.DataFrame(rows, columns=["source", "field", "value"]).to_csv(path, index=False)


def _stringify(value: Any) -> str:
    """Convert any value to a stable string representation for CSV output."""
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return json.dumps(list(value), default=str, ensure_ascii=False)
    if isinstance(value, dict):
        return json.dumps(value, default=str, ensure_ascii=False, sort_keys=True)
    return str(value)
