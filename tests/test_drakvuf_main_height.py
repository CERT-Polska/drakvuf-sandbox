import importlib.util
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "drakvuf_main_height.py"
spec = importlib.util.spec_from_file_location("drakvuf_main_height", SCRIPT)
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)


def _git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "PATH": "/usr/bin:/bin",
        },
    ).stdout.strip()


@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    """
    main: c1 - c2 - c3 - M - c4     (first-parent heights 1, 2, 3, 6, 7)
                \\        /
                 b1 - b2            (b1: 3, b2: 4, merged by M)
    off-main commit x on top of c3 (merge-base c3: height 3)
    """
    path = tmp_path_factory.mktemp("drakvuf")
    _git(path, "init", "-q", "-b", "main")
    commits = {}

    def commit(name):
        _git(path, "commit", "-q", "--allow-empty", "-m", name)
        commits[name] = _git(path, "rev-parse", "HEAD")

    commit("c1")
    commit("c2")
    _git(path, "checkout", "-q", "-b", "branch")
    commit("b1")
    commit("b2")
    _git(path, "checkout", "-q", "main")
    commit("c3")
    _git(path, "merge", "-q", "--no-ff", "-m", "M", "branch")
    commits["M"] = _git(path, "rev-parse", "HEAD")
    commit("c4")
    _git(path, "checkout", "-q", "-b", "feature", commits["c3"])
    commit("x")
    _git(path, "checkout", "-q", "main")
    return path, commits


def test_height(repo):
    path, commits = repo
    history = script.MainHistory(str(path))
    assert history.main_ref == "main"
    for name, height in [("c1", 1), ("c3", 3), ("M", 6), ("c4", 7)]:
        commit, actual, where = history.height(commits[name][:10])
        assert (commit, actual) == (commits[name], height)
        assert "first-parent" in where
    _, height, where = history.height(commits["b2"])
    assert height == 4
    assert "merged from a branch" in where
    _, height, where = history.height(commits["x"])
    assert height == 3
    assert f"merge-base with it is {commits['c3']}" in where


def test_commit(repo):
    path, commits = repo
    history = script.MainHistory(str(path))
    for name, height in [("c1", 1), ("c2", 2), ("c3", 3), ("M", 6), ("c4", 7)]:
        assert history.commit(height) == commits[name]
    with pytest.raises(script.ResolveError, match="has 3, .* has 6"):
        history.commit(4)
    with pytest.raises(script.ResolveError, match="above the tip"):
        history.commit(8)


def test_check(repo):
    path, commits = repo
    history = script.MainHistory(str(path))
    assert history.check(6, commits["M"]) == []
    assert "full commit hash" in history.check(6, commits["M"][:10])[0]
    assert "main height of" in history.check(5, commits["M"])[0]
    assert "first-parent" in history.check(4, commits["b2"])[0]
    assert "first-parent" in history.check(3, commits["x"])[0]
    assert "not a commit" in history.check(1, "0" * 40)[0]


def test_cli(repo, capsys):
    path, commits = repo
    assert script.main(["--repo", str(path), "height", commits["M"]]) == 0
    assert capsys.readouterr().out == "6\n"
    assert script.main(["--repo", str(path), "commit", "7"]) == 0
    assert capsys.readouterr().out == commits["c4"] + "\n"
    assert script.main(["--repo", str(path), "check", "7", commits["c4"]]) == 0
    assert script.main(["--repo", str(path), "check", "6", commits["c4"]]) == 1
    assert script.main(["--repo", str(path), "commit", "5"]) == 1
    assert script.main(["--repo", str(path), "--main-ref", "nope", "commit", "1"]) == 1
    with pytest.raises(SystemExit):
        script.main(["--repo", str(path), "commit", "0"])


def test_check_sandbox(repo, monkeypatch, capsys):
    from drakrun.lib import drakvuf_compat, feature_flags

    path, commits = repo
    monkeypatch.setattr(drakvuf_compat, "MINIMUM_DRAKVUF_MAIN_HEIGHT", 3)
    monkeypatch.setattr(drakvuf_compat, "MINIMUM_DRAKVUF_COMMIT_HASH", commits["c3"])
    flag = feature_flags.ExperimentalFeatureFlag(feature_flags.FeatureFlagType.STANDARD)
    good = feature_flags.StandardFeatureFlag(
        feature_flags.FeatureFlagType.STANDARD, min_height=7, min_commit=commits["c4"]
    )
    monkeypatch.setattr(drakvuf_compat, "FLAGS", [good, flag])
    assert script.main(["--repo", str(path), "check-sandbox"]) == 0
    out = capsys.readouterr().out
    assert f"main height of {commits['c3']} is 3" in out
    assert f"Feature flag standard: main height of {commits['c4']} is 7" in out

    bad = feature_flags.StandardFeatureFlag(
        feature_flags.FeatureFlagType.STANDARD, min_height=2, min_commit=commits["c4"]
    )
    monkeypatch.setattr(drakvuf_compat, "FLAGS", [bad])
    assert script.main(["--repo", str(path), "check-sandbox"]) == 1
    err = capsys.readouterr().err
    assert "Feature flag standard: main height is 2, but" in err
    assert "always active" in err
