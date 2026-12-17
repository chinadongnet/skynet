"""Exercise the interval and coverage calculation with synthetic data only."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory


def report(db):
    return subprocess.check_output([
        sys.executable, str(Path(__file__).with_name("identity-report.py")),
        "--since", "1970-01-01T00:00:01+00:00", "--until", "1970-01-01T00:00:02+00:00",
        "--db", str(db)
    ], text=True)


with TemporaryDirectory() as folder:
    path = Path(folder) / "connections.sqlite"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE flows(started REAL, payload BLOB)")

    def add(at=1, direction="出站", **attrs):
        app = dict(name="Example", path="/test/Example", key="", source="hostPath")
        app.update(attrs)
        flow = dict(direction=direction, app=app)
        conn.execute("INSERT INTO flows VALUES (?,?)", (at, json.dumps(flow).encode()))

    add(at=0)
    add(at=2)
    add(direction="未知")
    for i in range(98):
        add()
    add(direction="入站", source="signingID", path="", key="team:example")
    add(name="来源未知", path="", source="unknown", relay="代理")
    conn.commit()
    result = report(path)
    assert "named=99/100" in result and "verified=1/100" in result
    assert "coverage >= 99%: True" in result and "Example" not in result
    add(processOnly=True)
    conn.commit()
    result = report(path)
    assert "named=99/101" in result and "coverage >= 99%: False" in result
    add(source="legacy")
    conn.commit()
    assert "baseline only" in report(path)
    conn.close()
    print("PASS report intervals, threshold, process-only, legacy and privacy")
