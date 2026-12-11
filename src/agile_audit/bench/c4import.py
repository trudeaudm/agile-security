"""Turn a published Code4rena findings report into a benchmark case.

Code4rena publishes each contest's judged report as report.md in a
`code-423n4/<contest>-findings` repository. High and Medium findings carry links to the
exact code lines, which become the ground-truth locations.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from ..models import Location, Severity
from .dataset import Case, KnownFinding

_HEADING = re.compile(r"^## \[\[(?P<id>[HM]-\d+)\]\s*(?P<title>.+?)\]\((?P<url>[^)]+)\)\s*$")
_SECTION = re.compile(r"^# (High|Medium) Risk Findings", re.IGNORECASE)
_CODE_LINK = re.compile(
    r"https://github\.com/code-423n4/(?P<repo>[\w.-]+)/blob/(?P<ref>[\w.-]+)/"
    r"(?P<path>[^#)\s>]+\.sol)(?:#L(?P<a>\d+)(?:-L(?P<b>\d+))?)?"
)
_REPO_LINK = re.compile(r"\((https://github\.com/code-423n4/[\w.-]+?)\)")


def _clean(text: str, limit: int = 1500) -> str:
    text = re.sub(r"^\*Submitted by.*$", "", text, flags=re.MULTILINE)
    text = re.sub(r"<details>.*?</details>", "", text, flags=re.DOTALL)
    text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"<https?://[^>]+>", "", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text[:limit]


def parse_report(md: str, code_repo: str | None = None) -> tuple[list[KnownFinding], str | None]:
    """Returns (High and Medium findings, the contest code repository URL)."""
    if code_repo is None:
        scope = md.split("# Scope", 1)[1][:2000] if "# Scope" in md else md
        m = _REPO_LINK.search(scope)
        code_repo = m.group(1) if m else None
    repo_name = code_repo.rstrip("/").rsplit("/", 1)[-1] if code_repo else None

    findings: list[KnownFinding] = []
    current: dict | None = None
    body: list[str] = []
    in_section = False

    def flush() -> None:
        if not current:
            return
        text = "\n".join(body)
        locs: dict[tuple[str, int | None, int | None], Location] = {}
        for m in _CODE_LINK.finditer(text):
            if repo_name and m.group("repo") != repo_name:
                continue
            a = int(m.group("a")) if m.group("a") else None
            b = int(m.group("b")) if m.group("b") else a
            locs.setdefault(
                (m.group("path"), a, b), Location(file=m.group("path"), start_line=a, end_line=b)
            )
        if not locs:
            # No line links: fall back to the files the write-up names.
            for name in dict.fromkeys(re.findall(r"\b(\w+\.sol)\b", text)):
                locs[(name, None, None)] = Location(file=name)
        findings.append(
            KnownFinding(
                id=current["id"],
                severity=Severity.HIGH if current["id"].startswith("H") else Severity.MEDIUM,
                title=current["title"].strip(),
                url=current["url"],
                locations=list(locs.values())[:8],
                description=_clean(text),
            )
        )

    for line in md.splitlines():
        if line.startswith("# "):
            flush()
            current, body = None, []
            in_section = bool(_SECTION.match(line))
            continue
        h = _HEADING.match(line)
        if in_section and h:
            flush()
            current, body = h.groupdict(), []
            continue
        if current is not None:
            body.append(line)
    flush()
    return findings, code_repo


def pin_commit(repo_url: str) -> str:
    out = subprocess.run(
        ["git", "ls-remote", repo_url, "HEAD"], capture_output=True, text=True, timeout=60
    )
    if out.returncode != 0 or not out.stdout:
        raise RuntimeError(f"cannot resolve HEAD of {repo_url}: {out.stderr.strip()}")
    return out.stdout.split()[0]


def scope_from_repo(repo_dir: Path) -> list[str] | None:
    """In-scope files from scope.txt, or from the Scope section of the contest README."""
    scope_txt = repo_dir / "scope.txt"
    if scope_txt.exists():
        files = [ln.strip().lstrip("./") for ln in scope_txt.read_text().splitlines()]
        files = [f for f in files if f.endswith(".sol") and (repo_dir / f).exists()]
        if files:
            return files
    readme = repo_dir / "README.md"
    if not readme.exists():
        return None
    text = readme.read_text(errors="replace")
    m = re.search(
        r"^#+\s*(?:in )?scope\b.*?$(.*?)(?=^#+\s*out of scope|^#\s)",
        text,
        re.IGNORECASE | re.MULTILINE | re.DOTALL,
    )
    section = m.group(1) if m else text
    found = []
    for path in re.findall(r"\[?`?((?:[\w.-]+/)*[\w.-]+\.sol)`?\]?", section):
        path = path.lstrip("./")
        if (repo_dir / path).exists() and path not in found:
            found.append(path)
    return found or None


def fetch_scope(repo: str, commit: str) -> list[str] | None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            ["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", repo, tmp],
            check=True,
            timeout=600,
        )
        subprocess.run(["git", "checkout", "--quiet", commit], cwd=tmp, check=True, timeout=600)
        return scope_from_repo(Path(tmp))


def import_contest(
    findings_md: Path,
    case_id: str,
    code_repo: str | None = None,
    commit: str | None = None,
    tier: str = "standard",
    subdir: str | None = None,
) -> Case:
    md = Path(findings_md).read_text()
    findings, repo = parse_report(md, code_repo)
    if not repo:
        raise ValueError("could not find the contest code repository; pass code_repo")
    commit = commit or pin_commit(repo)
    scope = fetch_scope(repo, commit)
    if scope and subdir:
        prefix = subdir.rstrip("/") + "/"
        scope = [f[len(prefix) :] if f.startswith(prefix) else f for f in scope]
    return Case(
        id=case_id,
        source=f"{repo}@{commit}",
        subdir=subdir,
        scope=scope,
        tier=tier,
        reference=repo + "-findings",
        findings=findings,
    )
