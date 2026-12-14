# blast-radius

**一个凭据泄露，worst case 能碰到什么？** 从 principal 出发做图可达性 BFS，输出每个可达资源 + 到达它的最短授权链。

## 安装

```bash
pip install "git+https://github.com/xuange-hu/blast-radius.git"
blast-radius --help  # 装完直接可用；不想装就用 python -m blast_radius
```

## 3 步跑通

```bash
cat > /tmp/policy.json <<'EOF'
{"grants":[
 {"from":"user:intern","action":"assumeRole","to":"role:deploy"},
 {"from":"role:deploy","action":"read","to":"secret:prod-db"},
 {"from":"user:intern","action":"read","to":"s3:public-logo"}
]}
EOF
python -m blast_radius --policy /tmp/policy.json --principal user:intern
python -m blast_radius --policy /tmp/policy.json --principal user:intern --format dot > radius.dot
```

真实输出：

```
blast-radius: user:intern -> 3 reachable node(s)
  depth=1 user:intern -> role:deploy
  depth=1 user:intern -> s3:public-logo
  depth=2 user:intern -> role:deploy -> secret:prod-db
note: reachability is worst-case: assumes every grant is exercised and ignores conditions/boundary permissions — verify each path manually
```

## 为什么不一样

- **最短授权链可复核**：`depth=2 user:intern -> role:deploy -> secret:prod-db` 直接指出"实习生能读生产库"的中间跳板，不是笼统的"权限过大"。
- **路径即证据**：每条路径的 action 保留，能看出是 `assumeRole` 还是 `read` 造成的可达。
- **两种输入模型**：自定义 `grants` 与 IAM 风格 `statements` 都支持；环不会死循环，`--max-depth` 可限深。
- **三出口同结论**：text / JSON / DOT，DOT 可直接 `dot -Tpng` 出图；reachable_count 恒等于 text 的 depth 行数。

## 验证

```bash
PYTHONPATH=src python -m pytest -q
```

## 扩展方向

- 接 K8s RBAC / Terraform / 真实 IAM policy 解析器作为 grant 来源
- 加条件（Condition / boundary）建模，区分"理论可达"与"实际可达"
- 与 secgraph 打通：每个可达节点带 risk 分数进证据图谱
