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
    assert repositories.resolve_local_path("nested", roots, base=root) == nested
    with pytest.raises(ValueError, match="allowed root"):
        repositories.resolve_local_path("../other", roots, base=root)
    with pytest.raises(ValueError, match="does not exist"):
        repositories.resolve_local_path(str(tmp_path / "missing"), roots)
    with pytest.raises(ValueError, match="allowed root"):
        repositories.resolve_local_path(str(other), roots)
    with pytest.raises(ValueError, match="invalid characters"):
        repositories.resolve_local_path("ok\nrm -rf /", roots)


def test_browse_directory_lists_only_allowed_subfolders(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "notes.txt").write_text("ignore me")
    other = tmp_path / "other"
    other.mkdir()

    data = repositories.browse_directory(str(root), (root,))
    assert [child["name"] for child in data["children"]] == ["src"]
    assert data["path"] == str(root)
    assert data["parent"] is None
    nested = repositories.browse_directory(str(root / "src"), (root,))
    assert nested["parent"] == str(root)
    with pytest.raises(ValueError, match="allowed root"):
        repositories.browse_directory(str(other), (root,))


def test_preview_local_path_reads_policy_files_and_git(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "src" / "app.py").write_text("x = 1\n")
    (root / "tests" / "test_app.py").write_text("def test_ok(): pass\n")
    (root / ".codeproof.yml").write_text(
        "fail_under: 82\nrequired_tools: [ruff]\nsource_paths: [src]\ntest_paths: [tests]\n"
    )
    seen = []

    def fake_run(argv, **kwargs):
        seen.append(argv[1:])
        if argv[1:] == ["rev-parse", "--abbrev-ref", "HEAD"]:
            return BoundedRun(stdout="main\n", stderr="", returncode=0)
        if argv[1:] == ["rev-parse", "--short", "HEAD"]:
            return BoundedRun(stdout="abc1234\n", stderr="", returncode=0)
        return BoundedRun(stdout="", stderr="", returncode=1)

    monkeypatch.setattr(repositories.shutil, "which", lambda name: "/usr/bin/git")
    monkeypatch.setattr(repositories, "run_bounded", fake_run)
    data = repositories.preview_local_path(str(root), (root,))

    assert data["kind"] == "local"
    assert data["name"] == "repo"
    assert data["git"] == {"branch": "main", "commit": "abc1234"}
    assert data["policy"]["fail_under"] == 82
    assert data["policy"]["required_tools"] == ["ruff"]
    assert data["files"] == {"source": 1, "tests": 1, "truncated": False}
    assert data["policy_file"] == str(root / ".codeproof.yml")
    assert seen == [
        ["rev-parse", "--abbrev-ref", "HEAD"],
        ["rev-parse", "--short", "HEAD"],
    ]


def test_preview_github_url_is_parse_only(tmp_path):
    clones = tmp_path / "clones"
    data = repositories.preview_github_url(
        "https://github.com/owner/repo/tree/main", clones
    )
    assert data["kind"] == "github"
    assert data["name"] == "owner/repo"
    assert data["branch"] == "main"
    assert data["destination"] == str(clones / "owner--repo-main")
    assert data["requires_network"] is True
    assert not clones.exists()


def test_clone_reports_github_not_found_without_shell(tmp_path, monkeypatch):
    def fake_run(argv, **kwargs):
        Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        return BoundedRun(
            stdout="", stderr="fatal: repository 'x' not found", returncode=128
        )

    monkeypatch.setattr(repositories.shutil, "which", lambda name: "/usr/bin/git")
    monkeypatch.setattr(repositories, "run_bounded", fake_run)
    with pytest.raises(ValueError, match="not found or private"):
        repositories.clone_github_repository("https://github.com/owner/repo", tmp_path)
    assert not list(tmp_path.iterdir())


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
