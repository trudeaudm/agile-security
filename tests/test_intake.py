import shutil

import pytest

from agile_audit.intake import TierMismatch, check_tier, intake
from agile_audit.intake.project import analyze, detect_framework, prepare_for_foundry
from agile_audit.intake.source import IntakeError, parse_spec
from agile_audit.tiers import load_tier


def test_parse_spec():
    assert parse_spec("https://github.com/o/r@abc123") == ("https://github.com/o/r", "abc123")
    assert parse_spec("https://github.com/o/r") == ("https://github.com/o/r", None)
    assert parse_spec("git@github.com:o/r.git") == ("git@github.com:o/r.git", None)
    assert parse_spec("git@github.com:o/r.git@v1") == ("git@github.com:o/r.git", "v1")
    assert parse_spec("./local/dir") == ("./local/dir", None)


def test_analyze_foundry_fixture(fixtures):
    info = analyze(fixtures / "simple-vault")
    assert info.framework == "foundry"
    assert info.in_scope == ["src/SimpleVault.sol"]
    assert 15 < info.nsloc < 30
    assert info.solc_versions == ["^0.8.20"]
    assert len(info.code_hash) == 64


def _hardhat_project(tmp_path):
    (tmp_path / "contracts" / "mocks").mkdir(parents=True)
    (tmp_path / "contracts" / "interfaces").mkdir()
    (tmp_path / "hardhat.config.js").write_text("module.exports = {}")
    (tmp_path / "contracts" / "Token.sol").write_text("pragma solidity 0.8.19;\ncontract T {}\n")
    (tmp_path / "contracts" / "interfaces" / "IT.sol").write_text("interface IT {}\n")
    (tmp_path / "contracts" / "mocks" / "MockT.sol").write_text("contract M {}\n")
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "T.t.sol").write_text("contract X {}\n")
    return tmp_path


def test_hardhat_default_scope_excludes_mocks_and_tests(tmp_path):
    root = _hardhat_project(tmp_path)
    assert detect_framework(root) == "hardhat"
    info = analyze(root)
    assert info.in_scope == ["contracts/Token.sol", "contracts/interfaces/IT.sol"]
    assert prepare_for_foundry(root, info)
    assert 'src = "contracts"' in (root / "foundry.toml").read_text()


def test_scope_txt_and_explicit_scope(tmp_path):
    root = _hardhat_project(tmp_path)
    (root / "scope.txt").write_text("./contracts/Token.sol\n")
    assert analyze(root).in_scope == ["contracts/Token.sol"]
    assert analyze(root, scope=["contracts/interfaces/*.sol"]).in_scope == [
        "contracts/interfaces/IT.sol"
    ]
    with pytest.raises(IntakeError):
        analyze(root, scope=["contracts/Missing.sol"])


def test_code_hash_changes_with_content(fixtures, tmp_path):
    root = tmp_path / "p"
    shutil.copytree(fixtures / "simple-vault", root)
    h1 = analyze(root).code_hash
    (root / "src" / "SimpleVault.sol").write_text("pragma solidity ^0.8.20;\ncontract S {}\n")
    assert analyze(root).code_hash != h1


def test_tier_check_suggests_next_tier(fixtures):
    info = analyze(fixtures / "simple-vault")
    check_tier(info, load_tier("starter"))
    big = info.model_copy(update={"nsloc": 2500})
    with pytest.raises(TierMismatch) as e:
        check_tier(big, load_tier("starter"))
    assert e.value.suggestion.name == "standard"
    with pytest.raises(TierMismatch) as e:
        check_tier(info.model_copy(update={"nsloc": 50_000}), load_tier("deep"))
    assert e.value.suggestion is None


def test_intake_local_copy_adds_forge_std(fixtures, tmp_path):
    ws = tmp_path / "ws"
    info = intake(str(fixtures / "simple-vault"), ws)
    assert (ws / "lib" / "forge-std" / "src" / "Test.sol").exists()
    assert info.in_scope == ["src/SimpleVault.sol"]
