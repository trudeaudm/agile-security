from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


def docker_ready() -> bool:
    from agile_audit.sandbox.docker import docker_available

    try:
        return docker_available()
    except Exception:
        return False


_skip_no_docker = pytest.mark.skipif(
    not docker_ready(), reason="docker sandbox image not available"
)


def requires_docker(fn):
    """Mark a test as needing the Docker sandbox; skipped when it is not available."""
    return pytest.mark.docker(_skip_no_docker(fn))
