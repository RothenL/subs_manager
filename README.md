# SBM 订阅节点管理器

轻量级本地 Web 应用：聚合管理代理订阅链接与节点，解析去重、测活、地区识别，并生成可导入各类客户端的自定义订阅链接。**零第三方依赖**（纯 Python 标准库 + 原生前端），常驻内存约 20MB，适合小型 VPS / 低配设备。

## 功能

| 模块 | 说明 |
|---|---|
| 订阅链接管理 | 远程订阅增删改查；手动/定时（间隔可配）拉取更新；手动导入节点 |
| 节点解析与去重 | 自动识别：URI 列表、base64 订阅、Clash YAML、sing-box JSON；支持 ss / ssr / vmess / vless / trojan / hysteria2 / hysteria / tuic / socks / http；按 协议+地址+端口+凭据 全局去重 |
| 地区识别 | 从节点名识别 45+ 地区（中英文关键词 + 旗帜 emoji），按地区统计、分组 |
| 可用性测试 | TCP 连通性 + 延迟测量，线程池并发，进度实时显示；UDP 协议自动跳过 |
| 格式转换与导出 | 生成 Clash/mihomo YAML、base64/V2Ray 订阅、sing-box JSON；每个导出配置可按 订阅/存活状态/地区/名称 筛选，得到独立订阅链接 `/sub/<token>` |
| Clash 规则前置后置 | 自定义前置规则（排最前）与后置规则（排默认规则后、MATCH 前），代理组按地区自动分组 |

## 快速开始

```powershell
# 需要 Python 3.10+，无需安装任何依赖
python run.py                # 默认 http://127.0.0.1:8787，自动打开浏览器
python run.py --port 8788 --no-browser
python run.py --host 0.0.0.0 # 允许局域网访问（注意安全提示）
```

数据保存在 `data/sbm.db`（SQLite），日志在 `data/sbm.log`。

启动参数也可通过环境变量提供（命令行优先级更高）：

| 环境变量 | 说明 | 默认 |
|---|---|---|
| `SBM_HOST` | 监听地址 | `127.0.0.1` |
| `SBM_PORT` | 监听端口 | `8787` |
| `SBM_DATA_DIR` | 数据目录（数据库与日志） | `<项目>/data` |
| `SBM_DB` | SQLite 文件路径 | `<SBM_DATA_DIR>/sbm.db` |

## Docker 部署

### 方式一：直接拉取官方镜像（GHCR）

```bash
docker pull ghcr.io/YOUR_GITHUB_USER/sbs_manager:latest
docker run -d --name sbm \
  -p 127.0.0.1:8787:8787 \
  -v "$(pwd)/data:/data" \
  -e TZ=Asia/Hong_Kong \
  --restart unless-stopped \
  ghcr.io/YOUR_GITHUB_USER/sbs_manager:latest
```

### 方式二：docker compose

```bash
# 编辑 docker-compose.yml，把 image 改成你的仓库地址
# 或注释掉 image、启用 build: . 改为本地构建
docker compose up -d
docker compose logs -f
```

### 方式三：本地构建

```bash
docker build -t sbm:sbs_manager .
docker run -d --name sbm -p 127.0.0.1:8787:8787 -v "$(pwd)/data:/data" sbm:sbs_manager
```

镜像要点：

- 基于 `python:3.13-alpine`，无第三方依赖，镜像约 60MB
- **非 root 运行**（`sbm` 用户），数据卷挂载在 `/data`
- 内置 `HEALTHCHECK`，每 30 秒探测 `/api/overview`
- 构建阶段会先跑一遍单元测试，测试不过镜像不会产出
- 容器内默认 `SBM_HOST=0.0.0.0`；**安全**依赖宿主机端口绑定 `127.0.0.1:8787:8787`，不要直接暴露公网

## GitHub Actions

仓库带两条工作流（`.github/workflows/`）：

### `ci.yml` — 持续集成

触发：push 到 `main`/`master`、PR、手动。

- Python 3.10 / 3.11 / 3.12 / 3.13 矩阵测试
- Windows 上额外跑一次，覆盖路径与编码差异
- `compileall` 语法检查 + 单元/API 测试 + `node --check` 前端检查
- `scripts/smoke_test.py` 真实起服探测端点

### `docker.yml` — 镜像构建与发布

触发：push 到 `main`/`master`、打 `v*.*.*` 标签、PR、手动。

| 事件 | 行为 |
|---|---|
| PR | 仅验证构建，不推送 |
| push 到 main | 构建并推送 `ghcr.io/<owner>/<repo>:main` 与 `:latest` |
| 打 tag `v1.2.3` | 推送 `1.2.3`、`1.2`、`1` 三个版本标签 |
| 手动触发 | 需勾选 `push` 才会推送 |

镜像为多架构 `linux/amd64` + `linux/arm64`，带 SBOM 与 provenance 证明，使用 GitHub Actions 缓存加速。

### 需要配置的仓库设置

1. **GHCR 推送**：无需额外配置，`GITHUB_TOKEN` 自带（工作流已声明 `packages: write`）。
2. **首次推送后**，到 GitHub 仓库 → Packages → 选中镜像 → Package settings → 把可见性改为 Public（如需公开拉取）。
3. **（可选）同步推送到 Docker Hub**：在仓库 Settings → Secrets and variables → Actions 添加
   - `DOCKERHUB_USERNAME`
   - `DOCKERHUB_TOKEN`（Docker Hub 后台生成的 Access Token）

   未配置这两个 Secret 时会自动跳过 Docker Hub，不影响 GHCR 推送。

### 使用前记得替换占位符

| 文件 | 占位符 | 改成 |
|---|---|---|
| `Dockerfile` | `USER/REPO` | 你的 `用户名/仓库名` |
| `docker-compose.yml` | `YOUR_GITHUB_USER` | 你的 GitHub 用户名 |

## 使用说明

1. **订阅**：填入机场/自建订阅链接 → 添加（自动后台拉取）；或粘贴节点 URI / base64 / Clash YAML 手动导入。
2. **节点**：按订阅/地区/状态筛选，勾选后批量测活、隐藏、删除；改名会自动重新识别地区。
3. **导出**：新建导出配置（选择格式与筛选条件）→ 复制生成的 `http://<host>:<port>/sub/<token>` 链接填入客户端；`?target=clash|base64|v2ray|singbox` 可临时覆盖格式。
4. **设置**：拉取/测活参数、去重开关；Clash 模板（端口、DNS、**前置规则 / 后置规则**——最终规则顺序为：前置 → 内置默认（国内直连、GEOIP CN 等）→ 后置 → `MATCH,🚀 节点选择`）。

## 测试

```powershell
python -m unittest discover -s tests -t .   # 53 用例：URI 解析/往返、YAML、Clash 规则、API 冒烟
python scripts/smoke_test.py                # 真实起服探测端点（跨平台）
node --check web/app.js                     # 前端语法检查（可选）
```

## 项目结构

```
run.py            入口
sbm/
  config.py       常量与默认设置（含默认 Clash 规则）
  db.py           SQLite 存储层
  uri.py          节点 URI 解析 / 生成 / 订阅内容自动识别
  region.py       地区关键词识别
  yamlite.py      极简 YAML 子集解析/生成（零依赖）
  clashio.py      Clash / sing-box 导入导出（规则前置后置、地区分组）
  store.py        业务层：订阅/节点/去重/导出/设置
  tester.py       TCP 测活（线程池）
  scheduler.py    定时更新调度器
  server.py       HTTP 服务 + REST API + /sub/<token>
web/             原生 HTML/CSS/JS 前端（无构建步骤）
tests/           单元测试 + API 冒烟测试
scripts/
  smoke_test.py  起服冒烟测试（CI 复用）
.github/workflows/
  ci.yml         测试矩阵（跨 Python 版本 + Windows）
  docker.yml     多架构镜像构建与 GHCR/Docker Hub 发布
Dockerfile        镜像定义（多阶段、非 root、健康检查）
docker-compose.yml 一键部署编排
```

## API 摘要（`/api/*`，JSON，`{"ok":bool,"data"|"error":…}`）

```
GET    /api/overview              统计概览
GET    /api/subs                  订阅列表
POST   /api/subs                  {name,url,interval_min} 添加远程订阅（后台立即拉取）
POST   /api/subs/import           {content,name?,sub_id?} 手动导入节点
PATCH  /api/subs/{id}             {name?,url?,interval_min?,enabled?}
DELETE /api/subs/{id}             删除订阅及节点
POST   /api/subs/{id}/refresh     立即拉取更新
GET    /api/nodes                 ?sub_id&alive&region&hidden&q&order&limit&offset
PATCH  /api/nodes/{id}            {name?,hidden?}
POST   /api/nodes/batch           {ids,action:delete|hide|unhide}
GET    /api/regions               地区统计
POST   /api/test                  {ids?|sub_id?|all} 启动测活
GET    /api/test/status           测活进度
GET/PUT /api/settings             读写设置（含 clash.prepend_rules/append_rules）
GET    /api/exports               导出配置列表
POST   /api/exports               {name,target,include_subs,alive_only,name_filter,regions}
PATCH/DELETE /api/exports/{token}
GET    /api/preview?target=       预览渲染结果
GET    /sub/{token}[?target=]     订阅内容端点（客户端直接使用）
```

## 安全提示

- 默认只监听 `127.0.0.1`；`--host 0.0.0.0` 会暴露到局域网且**无鉴权**，仅在可信网络使用。
- 订阅 URL 与节点凭据明文保存在本地 SQLite，注意 `data/` 目录权限（已在 .gitignore 中排除）。
