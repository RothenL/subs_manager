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

## 使用说明

1. **订阅**：填入机场/自建订阅链接 → 添加（自动后台拉取）；或粘贴节点 URI / base64 / Clash YAML 手动导入。
2. **节点**：按订阅/地区/状态筛选，勾选后批量测活、隐藏、删除；改名会自动重新识别地区。
3. **导出**：新建导出配置（选择格式与筛选条件）→ 复制生成的 `http://<host>:<port>/sub/<token>` 链接填入客户端；`?target=clash|base64|v2ray|singbox` 可临时覆盖格式。
4. **设置**：拉取/测活参数、去重开关；Clash 模板（端口、DNS、**前置规则 / 后置规则**——最终规则顺序为：前置 → 内置默认（国内直连、GEOIP CN 等）→ 后置 → `MATCH,🚀 节点选择`）。

## 测试

```powershell
python -m unittest discover -s tests -t .   # 52+ 用例：URI 解析/往返、YAML、Clash 规则、API 冒烟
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
