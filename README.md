# blast-radius
[![ci](https://github.com/xuange-hu/blast-radius/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/blast-radius/actions/workflows/ci.yml)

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

## 同一支舰队

这九个工具共用一套写法：零依赖、确定性、每条结论都带能自己复核的位置（偏移 / 行号 / 指针）。
它们各管一件事，也可以串起来用——报告都是 JSON，喂给下一步不需要适配层。

- [entropy-lens](https://github.com/xuange-hu/entropy-lens) — 字节级香农熵 + HTML 热力图
- [jwt-forensics](https://github.com/xuange-hu/jwt-forensics) — JWT 结构取证
- [constant-time-audit](https://github.com/xuange-hu/constant-time-audit) — 时序侧信道候选点
- [canary-config-diff](https://github.com/xuange-hu/canary-config-diff) — 配置漂移只报改变行为的差异
- [blast-radius](https://github.com/xuange-hu/blast-radius) — 凭据泄露的可达范围（就是本仓库）
- [attest-chain](https://github.com/xuange-hu/attest-chain) — 声明与产物一致性
- [policy-ce-engine](https://github.com/xuange-hu/policy-ce-engine) — agent 工具调用的序列策略
- [prompt-inject-lint](https://github.com/xuange-hu/prompt-inject-lint) — prompt 注入模式静态检查
- [sbom-poison-diff](https://github.com/xuange-hu/sbom-poison-diff) — SBOM 投毒信号对比

要一次性把仓库里所有配置类问题扫成一份 SARIF（含跨引擎互证），用 [seclint](https://github.com/xuange-hu/seclint)。
