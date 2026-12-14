"""blast-radius: compute the worst-case reachable resource set from a principal.

Zero dependency graph reachability over a declarative policy model. Answers:
"if this credential leaks, what is the maximum it can touch?" Every reachable
node carries the最短 path of grants that leads to it, so the result is auditable.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field


@dataclass
class Edge:
    src: str
    action: str
    dst: str

    def as_dict(self) -> dict:
        return {"from": self.src, "action": self.action, "to": self.dst}


@dataclass
class Reach:
    target: str
    path: list[Edge] = field(default_factory=list)

    @property
    def depth(self) -> int:
        return len(self.path)

    def as_dict(self) -> dict:
        return {"target": self.target, "depth": self.depth,
                "path": [e.as_dict() for e in self.path]}


@dataclass
class BlastReport:
    principal: str
    reachable: list[Reach] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "principal": self.principal,
            "reachable_count": len(self.reachable),
            "critical_count": sum(1 for r in self.reachable if r.target.startswith(("secret:", "db:", "prod:"))),
            "reachable": [r.as_dict() for r in self.reachable],
            "notes": self.notes,
        }


def _parse_policy(policy: dict) -> list[Edge]:
    """Accept {'grants': [{'from','action','to'}]} or IAM-like {'statements':[...]}."""
    edges: list[Edge] = []
    for g in policy.get("grants") or []:
        edges.append(Edge(str(g["from"]), str(g.get("action", "*")), str(g["to"])))
    for st in policy.get("statements") or []:
        principal = st.get("principal") or "*"
        actions = st.get("action") or st.get("actions") or []
        if isinstance(actions, str):
            actions = [actions]
        resources = st.get("resource") or st.get("resources") or []
        if isinstance(resources, str):
            resources = [resources]
        for r in resources:
            for a in actions:
                edges.append(Edge(str(principal), str(a), str(r)))
    return edges


def compute_blast(principal: str, policy: dict, *, max_depth: int = 8) -> BlastReport:
    """BFS from *principal*; keep the shortest grant path to each target."""
    edges = _parse_policy(policy)
    graph: dict[str, list[Edge]] = {}
    for e in edges:
        graph.setdefault(e.src, []).append(e)

    report = BlastReport(principal=principal)
    if principal not in graph:
        report.notes.append(f"principal {principal!r} has no outgoing grant; blast radius is empty")
        return report

    queue: deque[Reach] = deque([Reach(target=principal)])
    seen = {principal}
    found: list[Reach] = []
    while queue:
        node = queue.popleft()
        if node.depth >= max_depth:
            continue
        for edge in graph.get(node.target, []):
            if edge.dst in seen:
                continue
            seen.add(edge.dst)
            reached = Reach(target=edge.dst, path=node.path + [edge])
            found.append(reached)
            queue.append(reached)
    report.reachable = sorted(found, key=lambda r: (r.depth, r.target))
    if not found:
        report.notes.append("no reachable resources beyond the principal itself")
    else:
        report.notes.append(
            "reachability is worst-case: assumes every grant is exercised and "
            "ignores conditions/boundary permissions — verify each path manually"
        )
    return report
