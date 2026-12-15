# 部署指南

policygate 是单进程、单文件 SQLite 的组件，部署形态简单。

## Docker

```bash
cd deploy/docker
docker build -t policygate .
docker run -p 8787:8787 \
    -v $(pwd)/../..:/app:ro \
    -v pg-data:/var/lib/policygate \
    -e POLICY_FILE=/app/configs/presets/coding-agent.json \
    policygate
```

`Dockerfile` 用 `python:3.12-slim`，无第三方 pip 依赖，只 `COPY` 源码。
`docker-compose.yml` 给了带卷持久化的示例。

## Kubernetes

`deploy/k8s/policygate.yaml`：

- deployment（1 副本，SQLite 单文件不适合多副本）
- PVC 存 `policygate.db` 与 `audit.jsonl`
- liveness/readiness 用 `/healthz`
- 非 root 运行

## Helm

`deploy/helm/policygate/`：

```bash
helm install policygate deploy/helm/policygate \
    --set policyFile=/app/configs/presets/coding-agent.json
```

values 可配：`image.repository/tag`、`replicaCount`、`policyFile`、
`sqliteVolume.size`、`env`（透传给 `RuntimeConfig`）。

## systemd

```bash
sudo cp deploy/systemd/policygate.service /etc/systemd/system/
sudo cp deploy/systemd/policygate-maintenance.service /etc/systemd/system/
sudo cp deploy/systemd/policygate-maintenance.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now policygate
```

`policygate-maintenance.timer` 每天跑一次 `doctor` + `audit verify`。

## nginx 反向代理

`deploy/nginx/policygate.conf` 示例：

- 只监听内网
- `/healthz` 不走认证
- 其它路径要求 API key / basic auth
- 请求体上限 1MB（与 `http_server.MAX_BODY` 一致）

## 配置

`RuntimeConfig` 用 JSON 文件（`--config` 指定或 `policy_file` 指向策略文件）。
环境变量：`POLICY_FILE`、`POLICYGATE_DB`（覆盖 `db_path`）。

## 数据

- `db_path`：SQLite 单文件（放持久卷）
- `audit_jsonl`：链式哈希审计（可单独挂卷）

**备份**：两个文件都要备份；`audit_jsonl` 是 append-only，可以增量备份。
**迁移**：升级 schema 时 `tools/check_schema.py` 校验列一致。

## 健康检查

```bash
curl http://localhost:8787/healthz
# {"status": "ok"}
```

或 CLI：

```bash
python -m policygate --db /var/lib/policygate/policygate.db doctor
python -m policygate --db /var/lib/policygate/policygate.db audit verify
```
