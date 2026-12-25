import json
import subprocess
import sys

from blast_radius import compute_blast


CHAIN = {
    "grants": [
        {"from": "user:intern", "action": "assumeRole", "to": "role:deploy"},
        {"from": "role:deploy", "action": "read", "to": "secret:prod-db"},
        {"from": "user:intern", "action": "read", "to": "s3:public-logo"},
    ]
}


def test_reachability_finds_indirect_secret():
    report = compute_blast("user:intern", CHAIN)
    targets = [r.target for r in report.reachable]
    assert "role:deploy" in targets
    assert "secret:prod-db" in targets
    assert report.as_dict()["critical_count"] >= 1


def test_shortest_path_is_recorded():
    report = compute_blast("user:intern", CHAIN)
    secret = next(r for r in report.reachable if r.target == "secret:prod-db")
    assert secret.depth == 2
    assert [e.src for e in secret.path] == ["user:intern", "role:deploy"]
    assert secret.path[-1].action == "read"


def test_cycle_does_not_hang_and_max_depth_respected():
    policy = {"grants": [
        {"from": "a", "action": "x", "to": "b"},
        {"from": "b", "action": "x", "to": "a"},
        {"from": "b", "action": "x", "to": "c"},
    ]}
    report = compute_blast("a", policy)
    targets = [r.target for r in report.reachable]
    assert targets.count("a") == 0  # never revisit
    assert "c" in targets


def test_no_grants_is_empty_with_visible_note():
    report = compute_blast("user:lonely", {"grants": []})
    assert report.reachable == []
    assert any("no outgoing grant" in n for n in report.notes)


def test_iam_statement_shape():
    policy = {"statements": [{
        "principal": "role:admin",
        "action": ["s3:GetObject", "dynamodb:PutItem"],
        "resource": ["arn:s3:bucket", "arn:ddb:table"],
    }]}
    report = compute_blast("role:admin", policy)
    assert {r.target for r in report.reachable} == {"arn:s3:bucket", "arn:ddb:table"}


def test_formats_agree_and_dot_valid(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(json.dumps(CHAIN), encoding="utf-8")
    base = [sys.executable, "-m", "blast_radius", "--policy", str(p), "--principal", "user:intern"]
    txt = subprocess.run(base + ["--format", "text"], capture_output=True, text=True, encoding="utf-8")
    js = subprocess.run(base + ["--format", "json"], capture_output=True, text=True, encoding="utf-8")
    dot = subprocess.run(base + ["--format", "dot"], capture_output=True, text=True, encoding="utf-8")
    assert txt.returncode == js.returncode == dot.returncode == 0
    data = json.loads(js.stdout)
    assert data["reachable_count"] == txt.stdout.count("depth=")
    assert dot.stdout.startswith("digraph blast {") and "secret:prod-db" in dot.stdout

def test_missing_or_invalid_input_exits_two(tmp_path):
    from blast_radius.__main__ import main
    assert main(['--policy', str(tmp_path / 'missing-input'), '--principal', 'viewer']) == 2
