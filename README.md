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
| IP 情报探测 | 通过 IP 反查真实归属地（校正名称误标）、判定线路类型（家宽/移动/机房/代理）、计算 0-100 风险分；结果随订阅导出 |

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
docker pull ghcr.io/rothenl/subs_manager:latest
docker run -d --name sbm \
  -p 127.0.0.1:8787:8787 \
  -v "$(pwd)/data:/data" \
  -e TZ=Asia/Hong_Kong \
  --restart unless-stopped \
  ghcr.io/rothenl/subs_manager:latest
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
- **非 root 运行**（`sbm` 用户），数据目录 `/data`
- 内置 `HEALTHCHECK`，每 30 秒探测 `/api/overview`
- 构建阶段会先跑一遍单元测试，测试不过镜像不会产出
- 容器内默认 `SBM_HOST=0.0.0.0`；**安全**依赖宿主机端口绑定 `127.0.0.1:8787:8787`，不要直接暴露公网

### ⚠️ 数据持久化（重要）

**`-v "$(pwd)/data:/data"` 这一段不能省**。省略后数据会写进容器内部，容器一删或镜像重拉，所有订阅和节点就没了。

镜像**刻意没有声明 `VOLUME /data`**。声明 `VOLUME` 会让 Docker 在每次 `docker run` 时自动创建匿名卷（形如 `3f2a9c...`），重新拉镜像重跑会生成**新的匿名卷**，旧数据虽然还在磁盘上却不会被使用——这正是“重新拉取镜像后数据全没了”的常见原因。

正确做法是显式绑定宿主机目录：

```bash
# ✅ 正确：数据存在宿主机 ./data，重建容器/升级镜像都不受影响
docker run -d --name sbm -p 127.0.0.1:8787:8787 -v "$(pwd)/data:/data" ghcr.io/rothenl/subs_manager:latest

# ❌ 错误：没挂载，数据随容器消失
docker run -d --name sbm -p 127.0.0.1:8787:8787 ghcr.io/rothenl/subs_manager:latest
```

程序启动时会打印真实数据路径，并在检测到 `/data` 未挂载时输出醒目警告：

```
[时间] 数据目录: /data（数据库 /data/sbm.db）
[时间] ==============================================================
[时间] 警告: 数据目录 /data 未挂载持久化卷！
[时间] 容器被删除或重建后，数据库与节点信息将全部丢失。
```

启动后确认一下：

```bash
docker logs sbm | grep 数据目录
ls -la ./data          # 宿主机应能看到 sbm.db
```

### 升级镜像

只要挂载了数据卷，升级是安全的：

```bash
docker pull ghcr.io/rothenl/subs_manager:latest
docker compose up -d          # 或 docker rm -f sbm && 重新 run，务必带 -v
```

### 备份与恢复

数据就是单个 SQLite 文件，直接复制即可：

```bash
# 备份
docker compose stop
cp -r ./data ./data.bak.$(date +%Y%m%d)
docker compose start

# 恢复
docker compose stop
rm -rf ./data && cp -r ./data.bak.20260101 ./data
docker compose start
```

如果之前用 `docker run` 没挂载，数据可能残留在匿名卷里，可以列出来看看：

```bash
docker volume ls -qf dangling=true
# 逐个检查：docker run --rm -v <卷名>:/v alpine ls -la /v
```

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

GHCR 对镜像路径强制小写，所以是 `ghcr.io/rothenl/subs_manager`（GitHub 用户名 `RothenL` 显示时保留大小写，但镜像地址必须小写）。

## IP 情报与风险评分

节点名称里的地区经常是**假的**（机场随手命名）。点「🔍 测试详细数据」会对全部节点做一次 IP 情报探测：

1. 域名节点先做 DNS 解析拿到真实 IP
2. 用 IP 情报源查询归属地、ISP、ASN、机房/代理标记（多源交叉验证）
3. 可选判定**原生/广播 IP**（比较使用地与注册地）
4. 按权重算风险分，**并用 IP 归属地覆盖名称猜测的地区**
5. 结果写入本地缓存，同 IP 不再重复查询

### 数据源

在设置中切换 `probe.provider`：

| 数据源 | 需要 Key | 隐私字段（机房/VPN/Tor） | 速率限制 |
|---|---|---|---|
| `ip-api`（默认） | 否 | ✅ | 45 次/分钟（内部限流 40） |
| `ipinfo` | 否（widget 免费） | ✅ 含 vpn/tor/relay | 批量易触发 429，失败自动降级 |
| `both` | — | ✅ | 双源交叉，任一标记即生效 |

`ipinfo` 走免费的 `ipinfo.io/widget/demo/{ip}` 接口，返回完整隐私字段；填 Token 后自动切换 Core 付费接口。**实测该接口批量查询容易被 429 限流**（无 Retry-After 头），所以默认数据源是 `ip-api`；`ipinfo` 查询失败时自动降级，不影响主流程。

多源合并策略：**风险标记任一为真即视为真**（宁可误报不可漏报），基础信息取字段最全的源。

### 查询缓存

机场节点大量共用同一 IP，逐个查询既慢又浪费配额。缓存机制：

- 同一 IP **只查一次**，结果存 SQLite（`ip_cache` 表），默认有效期 7 天（`probe.cache_hours` 可调）
- **并发去重**：同一批任务里多个节点指向同一 IP 时，只发一次请求，其余等锁后直接复用
- **失败不缓存**，下次自动重试
- 缓存键含数据源与配置项，切换 `provider` 或开关原生判定后不会误用旧结果

实测：5 个节点共用 2 个 IP，首次探测只发 **2 次**请求；再次探测 **0 次**。

### 原生 / 广播 IP

- **原生**：使用地与注册地一致——IP 真实落地在该地区
- **广播**：使用地与注册地不一致——IP 是从别处广播过来的

注册地数据来自 **RDAP**（各 RIR 官方服务，免费无配额），因每次探测多一次请求，默认关闭，在设置中勾选「判定原生/广播 IP」后开启。

### 风险分算法

分数 0-100，越高越容易被风控：

| 因素 | 加分 |
|---|---|
| 机房/数据中心 IP | +60 |
| Tor 出口 | +45 |
| 代理出口 | +35 |
| VPN | +30 |
| 中继（relay） | +25 |
| 移动网络 | +20 |
| 家宽（基线） | +5 |
| 云厂商 ASN（AWS/Google/Azure/DO/Vultr 等） | +8~12 |

等级：`<35` 低风险 · `35-69` 中风险 · `≥70` 高风险

数据源不提供隐私字段时，会退化为按 ASN 名称关键词启发式判定，准确性略低。

### 线路类型判定

优先级 **机房 > 代理 > 移动 > 家宽**。让机房优先，是因为数据源常把数据中心 IP（如 `8.8.8.8`）误标为 `proxy`，而用户更关心“这是不是机房 IP”。

### 导出的 IP 情报

Clash 导出会把情报写入每个代理的 `sbm-intel` 字段（sing-box 为 `_sbm`），例如：

```yaml
- name: 香港01
  type: ss
  sbm-intel:
    ip: 1.1.1.1
    location: 澳大利亚 South Brisbane
    ip-type: 原生(AU)
    line-type: 机房
    risk-score: 70
    risk: 高风险
    flags: Anycast
    sources: ip-api
```

mihomo 会忽略未知字段，不影响使用。base64/V2Ray 订阅格式无法携带附加字段，只输出 URI。

## 使用说明

1. **订阅**：填入机场/自建订阅链接 → 添加（自动后台拉取）；或粘贴节点 URI / base64 / Clash YAML 手动导入。
2. **节点**：按订阅/地区/状态筛选，勾选后批量测活、隐藏、删除；改名会自动重新识别地区。
3. **导出**：新建导出配置（选择格式与筛选条件）→ 复制生成的 `http://<host>:<port>/sub/<token>` 链接填入客户端；`?target=clash|base64|v2ray|singbox` 可临时覆盖格式。
4. **设置**：拉取/测活参数、去重开关；Clash 模板（端口、DNS、**前置规则 / 后置规则**——最终规则顺序为：前置 → 内置默认（国内直连、GEOIP CN 等）→ 后置 → `MATCH,🚀 节点选择`）。

## 测试

```powershell
python -m unittest discover -s tests -t .   # 129 用例：URI 解析/往返、YAML、Clash 规则、API 冒烟、多源合并、缓存
python scripts/smoke_test.py                # 真实起服探测端点（跨平台）
node --check web/app.js                     # 前端语法检查（可选）
```

## 项目结构

```
run.py            入口
sbm/
  config.py       常量与默认设置（含默认 Clash 规则）
  auth.py         密码哈希（PBKDF2）与会话管理
  db.py           SQLite 存储层
  uri.py          节点 URI 解析 / 生成 / 订阅内容自动识别
  region.py       地区关键词识别
  yamlite.py      极简 YAML 子集解析/生成（零依赖）
  clashio.py      Clash / sing-box 导入导出（规则前置后置、地区分组）
  store.py        业务层：订阅/节点/去重/导出/设置
  tester.py       TCP 测活（线程池）
  ipprobe.py      IP 情报：DNS 解析、ip-api/ipinfo 查询、风险评分、线路判定
  prober.py       IP 探测任务调度（并发、进度上报）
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
GET  /api/auth/status             登录状态 {enabled, authenticated, username}
POST /api/auth/login              {username,password} 登录，下发会话 Cookie
POST /api/auth/logout             退出登录
POST /api/auth/password           {username,old_password,new_password} 设置/修改密码
POST /api/auth/disable            {password} 清除密码以关闭鉴权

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
POST   /api/probe                 {ids?} 启动 IP 情报探测（空 = 全部节点）
GET    /api/probe/status          探测进度 {running,total,done,ok,failed,cached}
GET/PUT /api/settings             读写设置（含 clash.prepend_rules/append_rules）
GET    /api/exports               导出配置列表
POST   /api/exports               {name,target,include_subs,alive_only,name_filter,regions}
PATCH/DELETE /api/exports/{token}
GET    /api/preview?target=       预览渲染结果
GET    /sub/{token}[?target=]     订阅内容端点（客户端直接使用）
```

## 访问控制

界面默认**无需登录**，便于本机使用。一旦部署到局域网或公网，**必须先设置密码**，否则任何人都能看到你的全部节点。

### 设置密码

启动后进入「设置 → 账号安全」，填写用户名与新密码（至少 6 位）后保存。保存成功会强制重新登录。

设置生效后：

| 访问对象 | 是否需要登录 |
|---|---|
| Web 界面、全部 `/api/*` 接口 | ✅ 需要 |
| 订阅链接 `/sub/<token>` | ❌ 不需要（客户端拉取用） |

订阅链接保持公开是刻意设计——Clash / V2rayN 等客户端需要直接拉取。**链接中的 token 就等同于凭据**，泄露后他人可获取该配置下的节点；删除并重建导出配置即可让旧链接立即失效。

### 实现细节

- 密码用 PBKDF2-HMAC-SHA256（26 万次迭代 + 随机盐）存储，数据库中不存明文
- 登录后下发 `HttpOnly` + `SameSite=Lax` 会话 Cookie，有效期 7 天
- 用户名与密码校验均使用常量时间比较，防时序攻击
- 会话保存在服务端内存，**重启服务即全部失效**
- `/api/settings` 读写都不会触碰密码哈希，防止绕过旧密码校验

### 忘记密码

删除 `data/sbm.db` 中 `settings` 表里 `key = 'auth.password_hash'` 那一行即可重置（或用任意 SQLite 工具执行 `DELETE FROM settings WHERE key='auth.password_hash';`），之后重新访问界面会回到无密码状态。

## 安全提示

- 默认只监听 `127.0.0.1`；暴露到局域网前请务必设置密码
- Docker 部署时建议端口绑定写 `127.0.0.1:8787:8787`，需要对外时再配合反向代理加 HTTPS
- 订阅 URL 与节点凭据明文保存在本地 SQLite，注意 `data/` 目录权限（已在 .gitignore 中排除）
