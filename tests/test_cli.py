"""Kiem thu giao dien dong lenh (CLI), ma thoat 0/1/2 va JSON schema."""

import json
from datetime import timedelta

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding

import main as cli_main
from simulation.pki_factory import create_server_cert, export_chain_pem, generate_key

EXPECTED_KEYS = {
    "decision",
    "accept",
    "flags",
    "primary_error",
    "error_codes",
    "target_hostname",
    "eval_time_utc",
    "clock_skew_seconds",
    "latency_ms",
    "details",
}


def test_cli_valid_chain_exit_0(pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "trust.pem"
    chain_path.write_bytes(export_chain_pem([pki.leaf(), pki.intermediate]))
    root_path.write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.main([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
        "--eval-time", "2030-01-15T12:00:00Z",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["decision"] == "ACCEPT"
    assert set(payload) == EXPECTED_KEYS


def test_cli_missing_chain_file_exit_2(pki, tmp_path, capsys):
    root_path = tmp_path / "trust.pem"
    root_path.write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.main([
        "--chain", str(tmp_path / "missing.pem"),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
    ])

    out = capsys.readouterr().out
    assert code == 2
    assert "ERR_CERT_FILE_NOT_FOUND" in out
    assert '"decision": "REJECT"' in out


def test_cli_naive_eval_time_exit_2(pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "trust.pem"
    chain_path.write_bytes(export_chain_pem([pki.leaf(), pki.intermediate]))
    root_path.write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.main([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
        "--eval-time", "2030-01-15T12:00:00",
    ])

    assert code == 2
    assert "ERR_INVALID_CONFIGURATION" in capsys.readouterr().out


def test_cli_clock_skew_over_limit_exit_2(pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "trust.pem"
    chain_path.write_bytes(export_chain_pem([pki.leaf(), pki.intermediate]))
    root_path.write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.main([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
        "--clock-skew", "301",
    ])

    assert code == 2
    assert "ERR_INVALID_CONFIGURATION" in capsys.readouterr().out


def test_cli_invalid_trust_store_exit_2(pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "trust.pem"
    chain_path.write_bytes(export_chain_pem([pki.leaf(), pki.intermediate]))
    root_path.write_bytes(b"not a PEM certificate")

    code = cli_main.main([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
    ])

    assert code == 2
    assert "ERR_TRUST_STORE_INVALID" in capsys.readouterr().out


def test_cli_empty_trust_store_exit_2(pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "empty-trust.pem"
    chain_path.write_bytes(export_chain_pem([pki.leaf(), pki.intermediate]))
    root_path.write_bytes(b"\n  \t  ")

    code = cli_main.main([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["primary_error"] == "ERR_TRUST_STORE_EMPTY"
    assert payload["error_codes"] == ["ERR_TRUST_STORE_EMPTY"]
    assert payload["decision"] == "REJECT"
    assert payload["accept"] is False
    assert payload["flags"] == {
        "chain_ok": False,
        "time_ok": False,
        "name_ok": False,
        "usage_ok": False,
    }
    assert payload["details"]["cli"]["ok"] is False
    assert "error_code" not in payload


def test_cli_error_matches_result_schema(pki, tmp_path, capsys):
    root_path = tmp_path / "trust.pem"
    root_path.write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.main([
        "--chain", str(tmp_path / "missing-chain.pem"),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert set(payload) == EXPECTED_KEYS
    assert payload["primary_error"] == "ERR_CERT_FILE_NOT_FOUND"
    assert payload["details"]["cli"]["messages"]


def test_cli_single_der_leaf_accepted(pki, tmp_path, capsys):
    leaf = create_server_cert(
        "api.demo.local", generate_key("ecdsa-p256"), pki.root, pki.root_key,
        dns_names=["api.demo.local"],
        not_before=pki.now - timedelta(days=1), not_after=pki.now + timedelta(days=10),
    )
    chain_path = tmp_path / "leaf.der"
    trust_path = tmp_path / "root.pem"
    chain_path.write_bytes(leaf.public_bytes(Encoding.DER))
    trust_path.write_bytes(pki.root.public_bytes(Encoding.PEM))

    code = cli_main.main([
        "--chain", str(chain_path),
        "--trust-store", str(trust_path),
        "--hostname", "api.demo.local",
        "--eval-time", "2030-01-15T12:00:00Z",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["decision"] == "ACCEPT"
    assert payload["flags"]["chain_ok"] is True


def test_cli_error_keeps_valid_eval_time(pki, tmp_path, capsys):
    trust_path = tmp_path / "root.pem"
    trust_path.write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.main([
        "--chain", str(tmp_path / "missing.pem"),
        "--trust-store", str(trust_path),
        "--hostname", "api.demo.local",
        "--eval-time", "2030-01-15T12:00:00Z",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["eval_time_utc"] == "2030-01-15T12:00:00+00:00"
