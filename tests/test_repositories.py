from pathlib import Path

import pytest

from codeproof import repositories
from codeproof.process import BoundedRun


def test_parse_github_url_accepts_repo_root_and_branch_links():
    root = repositories.parse_github_url("github.com/PeaBox-Lab/CodeProof-AI.git")
    assert root.owner == "PeaBox-Lab"
    assert root.repo == "CodeProof-AI"
    assert root.branch is None
    assert root.clone_url == "https://github.com/PeaBox-Lab/CodeProof-AI.git"
    assert root.destination_name == "PeaBox-Lab--CodeProof-AI"

    branch = repositories.parse_github_url(
        "https://github.com/PeaBox-Lab/CodeProof-AI/tree/release/1.5"
    )
    assert branch.branch == "release/1.5"
    assert branch.destination_name == "PeaBox-Lab--CodeProof-AI-release-1.5"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "ssh://git@github.com/owner/repo.git",
        "http://github.com/owner/repo",
        "https://gitlab.com/owner/repo",
        "https://github.com/owner",
        "https://github.com/owner/repo/blob/main/app.py",
        "https://github.com/owner/repo?x=1",
        "https://user:pass@github.com/owner/repo",
        "https://github.com/owner/repo/tree/../main",
        "https://github.com/owner/../../etc",
    ],
)
def test_parse_github_url_rejects_unsafe_or_unsupported_urls(value):
    with pytest.raises(ValueError):
        repositories.parse_github_url(value)


def test_resolve_local_path_is_strict_and_bounded(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    nested = root / "nested"
    nested.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    roots = (root,)
    assert repositories.resolve_local_path(str(other / ".." / "repo"), roots) == root
    assert (
        repositories.resolve_local_path("nested", roots, base=root) == nested
    )
    with pytest.raises(ValueError, match="allowed root"):
        repositories.resolve_local_path("../other", roots, base=root)
    with pytest.raises(ValueError, match="does not exist"):
        repositories.resolve_local_path(str(tmp_path / "missing"), roots)
    with pytest.raises(ValueError, match="allowed root"):
        repositories.resolve_local_path(str(other), roots)
    with pytest.raises(ValueError, match="invalid characters"):
        repositories.resolve_local_path("ok\nrm -rf /", roots)


def test_clone_is_bounded_and_never_uses_a_shell(tmp_path, monkeypatch):
    seen = {}

    def fake_which(name):
        seen["which"] = name
        return "/usr/bin/git"

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        target = Path(argv[-1])
        (target / ".git").mkdir(parents=True)
        return BoundedRun(stdout="done", stderr="", returncode=0)

    monkeypatch.setattr(repositories.shutil, "which", fake_which)
    monkeypatch.setattr(repositories, "run_bounded", fake_run)
    clone = repositories.clone_github_repository(
        "https://github.com/owner/repo/tree/main", tmp_path
    )
    assert seen["which"] == "git"
    assert seen["argv"] == [
        "/usr/bin/git",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--branch",
        "main",
        "--",
        "https://github.com/owner/repo.git",
        str(clone.path),
    ]
    assert seen["kwargs"]["timeout"] == repositories.MAX_CLONE_SECONDS
    assert seen["kwargs"]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert clone.output == "done"
    assert clone.spec.repo == "repo"
