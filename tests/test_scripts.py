"""Script di attacks/ harus selesai dengan exit code 0 (hasil serangan sesuai harapan),
dan benchmark.py harus menghasilkan CSV + grafik."""

import csv
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("script", ["mitm", "tamper", "replay", "invalid_point", "nonce_reuse"])
def test_attack_script(script, tmp_path):
    # Dijalankan dari folder lain untuk memastikan script tidak bergantung pada working directory
    result = subprocess.run(
        [sys.executable, str(ROOT / "attacks" / f"{script}.py")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "KESIMPULAN" in result.stdout


def test_benchmark_writes_csv_and_chart(tmp_path):
    result = subprocess.run(
        [sys.executable, str(ROOT / "benchmark.py"), "--seconds", "0.01"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    with (tmp_path / "results" / "benchmark.csv").open() as file:
        rows = list(csv.DictReader(file))
    assert [row["operasi"] for row in rows] == ["Key generation", "ECDH", "ECDSA sign", "ECDSA verify"]
    assert all(float(row["ecc_kita_ms"]) > 0 and float(row["cryptography_ms"]) > 0 for row in rows)
    assert (tmp_path / "results" / "benchmark.png").stat().st_size > 10_000
