"""condense.py must give the same output whatever order and timezone the tools emit."""

from __future__ import annotations

import importlib.util
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("condense", ROOT / "scripts" / "real_world" / "condense.py")
condense = importlib.util.module_from_spec(_spec)
sys.modules["condense"] = condense
_spec.loader.exec_module(condense)


def _eve(i: int, tz: str) -> dict:
    # Same instants written in two timezones, as Suricata does on machines set differently.
    hour = 0 if tz == "+0000" else 5
    minute = i if tz == "+0000" else 30 + i
    return {"timestamp": f"2020-04-30T{hour:02d}:{minute:02d}:00.000001{tz}", "event_type": "alert",
            "src_ip": "10.0.0.1", "src_port": 1000 + i, "dest_ip": "10.0.0.2", "dest_port": 445, "proto": "TCP",
            "alert": {"signature_id": 2010781, "gid": 1, "rev": 2, "signature": "ET INFO PsExec service created",
                      "category": "Misc activity", "severity": 3}}


def _run(tmp_path: Path, events: list[dict]) -> list[dict]:
    f = tmp_path / "eve.json"
    f.write_text("\n".join(json.dumps(e) for e in events) + "\n")
    groups, _ = condense.condense_suricata(f, "net/x", "src")
    return groups


def test_order_and_timezone_do_not_change_output(tmp_path):
    utc = [_eve(i, "+0000") for i in range(10)]
    ist = [_eve(i, "+0530") for i in range(10)]
    random.Random(1).shuffle(ist)
    a, b = _run(tmp_path, utc), _run(tmp_path, ist)
    assert a == b
    g = a[0]
    assert g["count"] == 10
    assert g["first_ts"] == "2020-04-30T00:00:00.000001Z" and g["last_ts"] == "2020-04-30T00:09:00.000001Z"
    assert [s["src_port"] for s in g["samples"]] == [1000, 1001, 1002]  # earliest three


def test_utc_normalisation():
    assert condense._utc("2023-07-19T09:03:40.710Z") == "2023-07-19T09:03:40.710000Z"
    assert condense._utc("2020-04-30T06:03:27.768598+0530") == "2020-04-30T00:33:27.768598Z"
    assert condense._utc("") == "" and condense._utc("not a time") == "not a time"
