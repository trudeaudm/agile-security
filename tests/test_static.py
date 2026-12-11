import json

from conftest import requires_docker

from agile_audit.intake.project import analyze
from agile_audit.models import Severity
from agile_audit.static.slither import parse_slither


def test_parse_slither_output(fixtures):
    info = analyze(fixtures / "simple-vault")
    data = json.loads((fixtures / "slither-simple-vault.json").read_text())
    signals = parse_slither(data, info)
    reentrancy = [s for s in signals if s.detector == "reentrancy-eth"]
    assert reentrancy and reentrancy[0].severity == Severity.HIGH
    loc = reentrancy[0].locations[0]
    assert (loc.file, loc.contract, loc.function) == (
        "src/SimpleVault.sol",
        "SimpleVault",
        "withdraw",
    )


def test_out_of_scope_locations_dropped(fixtures):
    info = analyze(fixtures / "simple-vault").model_copy(update={"in_scope": ["src/Other.sol"]})
    data = json.loads((fixtures / "slither-simple-vault.json").read_text())
    assert parse_slither(data, info) == []


@requires_docker
def test_sandbox_build_and_slither(fixtures, tmp_path):
    from agile_audit.intake import intake
    from agile_audit.sandbox import DockerSandbox
    from agile_audit.static import compile_project, run_static

    ws = tmp_path / "ws"
    info = intake(str(fixtures / "simple-vault"), ws)
    sb = DockerSandbox(ws)
    assert compile_project(sb).ok
    signals, _ = run_static(sb, info)
    assert any(s.detector == "reentrancy-eth" for s in signals)


@requires_docker
def test_sandbox_has_no_network(tmp_path):
    from agile_audit.sandbox import DockerSandbox

    res = DockerSandbox(tmp_path).run(
        "python3 -c \"import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)\"",
        timeout=60,
    )
    assert not res.ok
