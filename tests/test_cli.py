"""Kiểm thử giao diện dòng lệnh (CLI), mã thoát 0/1/2 và JSON schema."""

import json
from datetime import timedelta

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding

import main as cli_main
from simulation.pki_factory import (
    tao_cap_khoa,
    tao_chung_chi_may_chu,
    xuat_chuoi_chung_chi_pem,
)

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


def test_cli_chuoi_hop_le_ma_thoat_0(he_thong_pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "trust.pem"
    chain_path.write_bytes(
        xuat_chuoi_chung_chi_pem([he_thong_pki.tao_leaf(), he_thong_pki.intermediate])
    )
    root_path.write_bytes(he_thong_pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.chay_cli([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
        "--eval-time", "2030-01-15T12:00:00Z",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["decision"] == "ACCEPT"
    assert set(payload) == EXPECTED_KEYS


def test_cli_thieu_file_chain_ma_thoat_2(he_thong_pki, tmp_path, capsys):
    root_path = tmp_path / "trust.pem"
    root_path.write_bytes(he_thong_pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.chay_cli([
        "--chain", str(tmp_path / "missing.pem"),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
    ])

    out = capsys.readouterr().out
    assert code == 2
    assert "ERR_CERT_FILE_NOT_FOUND" in out
    assert '"decision": "REJECT"' in out


def test_cli_eval_time_thieu_mui_gio_ma_thoat_2(he_thong_pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "trust.pem"
    chain_path.write_bytes(
        xuat_chuoi_chung_chi_pem([he_thong_pki.tao_leaf(), he_thong_pki.intermediate])
    )
    root_path.write_bytes(he_thong_pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.chay_cli([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
        "--eval-time", "2030-01-15T12:00:00",
    ])

    assert code == 2
    assert "ERR_INVALID_CONFIGURATION" in capsys.readouterr().out


def test_cli_clock_skew_vuot_gioi_han_ma_thoat_2(he_thong_pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "trust.pem"
    chain_path.write_bytes(
        xuat_chuoi_chung_chi_pem([he_thong_pki.tao_leaf(), he_thong_pki.intermediate])
    )
    root_path.write_bytes(he_thong_pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.chay_cli([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
        "--clock-skew", "301",
    ])

    assert code == 2
    assert "ERR_INVALID_CONFIGURATION" in capsys.readouterr().out


def test_cli_trust_store_sai_dinh_dang_ma_thoat_2(he_thong_pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "trust.pem"
    chain_path.write_bytes(
        xuat_chuoi_chung_chi_pem([he_thong_pki.tao_leaf(), he_thong_pki.intermediate])
    )
    root_path.write_bytes(b"not a PEM certificate")

    code = cli_main.chay_cli([
        "--chain", str(chain_path),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
    ])

    assert code == 2
    assert "ERR_TRUST_STORE_INVALID" in capsys.readouterr().out


def test_cli_trust_store_rong_ma_thoat_2(he_thong_pki, tmp_path, capsys):
    chain_path = tmp_path / "chain.pem"
    root_path = tmp_path / "empty-trust.pem"
    chain_path.write_bytes(
        xuat_chuoi_chung_chi_pem([he_thong_pki.tao_leaf(), he_thong_pki.intermediate])
    )
    root_path.write_bytes(b"\n  \t  ")

    code = cli_main.chay_cli([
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


def test_cli_loi_khop_json_schema_ket_qua(he_thong_pki, tmp_path, capsys):
    root_path = tmp_path / "trust.pem"
    root_path.write_bytes(he_thong_pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.chay_cli([
        "--chain", str(tmp_path / "missing-chain.pem"),
        "--trust-store", str(root_path),
        "--hostname", "api.demo.local",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert set(payload) == EXPECTED_KEYS
    assert payload["primary_error"] == "ERR_CERT_FILE_NOT_FOUND"
    assert payload["details"]["cli"]["messages"]


def test_cli_chap_nhan_leaf_der_don_le(he_thong_pki, tmp_path, capsys):
    leaf = tao_chung_chi_may_chu(
        "api.demo.local",
        tao_cap_khoa("ecdsa-p256"),
        he_thong_pki.root,
        he_thong_pki.root_key,
        dns_names=["api.demo.local"],
        not_before=he_thong_pki.now - timedelta(days=1),
        not_after=he_thong_pki.now + timedelta(days=10),
    )
    chain_path = tmp_path / "leaf.der"
    trust_path = tmp_path / "root.pem"
    chain_path.write_bytes(leaf.public_bytes(Encoding.DER))
    trust_path.write_bytes(he_thong_pki.root.public_bytes(Encoding.PEM))

    code = cli_main.chay_cli([
        "--chain", str(chain_path),
        "--trust-store", str(trust_path),
        "--hostname", "api.demo.local",
        "--eval-time", "2030-01-15T12:00:00Z",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["decision"] == "ACCEPT"
    assert payload["flags"]["chain_ok"] is True


def test_cli_loi_van_giu_eval_time_hop_le(he_thong_pki, tmp_path, capsys):
    trust_path = tmp_path / "root.pem"
    trust_path.write_bytes(he_thong_pki.root.public_bytes(serialization.Encoding.PEM))

    code = cli_main.chay_cli([
        "--chain", str(tmp_path / "missing.pem"),
        "--trust-store", str(trust_path),
        "--hostname", "api.demo.local",
        "--eval-time", "2030-01-15T12:00:00Z",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["eval_time_utc"] == "2030-01-15T12:00:00+00:00"
