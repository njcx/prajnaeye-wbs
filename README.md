# PrajnaEye-WBS — 纯白盒代码审计 Agent（Go）

一个**纯白盒**的代码审计 Agent：不使用传统漏洞规则引擎、不预设漏洞类型、不做固定扫描流水线。
由单个主 Agent 在一个动态循环（**Plan → Execute → Observe → Replan**）中自主理解代码、制定计划、
选择工具、分析证据、调整方向、验证结论，最终输出结构化审计报告。第一版聚焦于验证 **Agent 自主编排能力与 Tools 使用能力**。

技术栈：

| 组件 | 选型 |
| --- | --- |
| 语言 | Go（模块声明 1.26.4，依赖库兼容 1.21+） |
| Agent 框架 | [trpc-agent-go](https://github.com/trpc-group/trpc-agent-go) v1.13.0（LLMAgent + Runner + tool 接口） |
| 代码分析引擎 | [Joern](https://joern.io) 4.x（CPGQL HTTP server + `joern-parse` 契约缓存） |
| LLM | 任意 OpenAI Compatible API（通过 `PRAJNAEYE_WBS_LLM_*` 配置） |
| HTTP | Gin（仅提供 JSON API，不做前端） |

---

## 一、整体架构

```
                     ┌──────────────────────────── prajnaeye-wbs ────────────────────────────┐
  CLI / HTTP API ───▶│  audit.Service (任务状态机 + workspace 持久化 + 并发信号量)           │
  (Gin, 无前端)       └───────────────┬───────────────────────────────────────────────┘
                                      │ run(audit)
                                      ▼
        ┌─────────────────────── 单主 Agent（llmagent + runner）───────────────────────┐
        │  System Prompt：白盒审计方法论 + 证据规则 + 预算意识（不枚举漏洞类型）          │
        │  循环：Plan → Execute(tool call) → Observe(tool result) → Replan … → 报告      │
        └───────────────┬───────────────────────────────────────────────▲──────────────┘
                        │ tool.CallableTool (19 个白名单工具)             │ 结构化证据/错误
                        ▼                                               │
        ┌──────────────────────────────────────────────────────────────────────────────┐
        │ tools.Executor：参数 Schema 校验 → 调用预算 → 结果缓存 → 超时 → panic 隔离 → 日志 │
        └───────┬───────────────────────────┬─────────────────────────┬────────────────┘
                │                           │                         │
                ▼                           ▼                         ▼
      ┌──────────────────┐       ┌────────────────────┐     ┌─────────────────────────┐
      │ repo  (只读沙箱)  │       │ joern  (客观证据层)  │     │ state (发现/报告存储)    │
      │ 路径防越界/跳过目录 │       │ 本地 Server 进程    │     │ verify_finding 写入     │
      │ 列表/读取/搜索     │       │ CPG 构建+缓存       │     │ submit_report 汇总      │
      └──────────────────┘       │ CPGQL 查询(转义/超时)│     └─────────────────────────┘
                                 └────────────────────┘
```

设计原则：

1. **Tools 提供客观证据，AI 负责推理判断**：所有符号、调用边、数据流路径、源码行都由工具从仓库/CPG 返回；`verify_finding` 会对文件行号、CPG 节点、Joern 数据流、调用链每一跳做机器校验，编造的证据会被标记为 `rejected`，不进入最终报告。
2. **单一入口、无任意 Shell**：Agent 只能看到注册表中的 19 个工具；所有文件访问经 `repo` 沙箱（拒绝绝对路径、`..` 逃逸、符号链接逃逸、VCS/依赖目录）；Joern 查询由代码模板生成，Agent 输入只作为字面量经过 Scala 字符串转义与 `Pattern.quote`，不可注入 CPGQL。
3. **工程护栏内置**：参数校验（JSON Schema，`additionalProperties:false`）、每工具超时 + 全局审计超时、总/单工具调用预算、只读工具结果缓存、结构化调用日志（内存 + JSONL）、panic 恢复、错误结构化返回给模型（`ok:false` + `code` + `hint`），让 Agent 观察并自我纠偏而不是中断。
4. **优雅降级**：Joern 未配置/启动失败/CPG 构建失败时，审计仍以文本工具继续，并在报告备注中声明限制；`verify_finding` 因缺少 CPG 证据会拒绝结论，避免"无证据下结论"。

---

## 二、项目目录

```
prajnaeye-wbs/
├── cmd/prajnaeye-wbs/main.go              # CLI：audit / serve / doctor / version
├── internal/
│   ├── config/config.go              # 配置与默认值（全部可用环境变量覆盖）
│   ├── repo/repo.go                  # 仓库准备（本地/git clone）、路径沙箱、列目录/读文件/搜索
│   ├── joern/
│   │   ├── server.go                 # 本地 Joern CPGQL server 进程管理（/query-sync、token 认证）
│   │   ├── cpg.go                    # joern-parse 构建 CPG + 按仓库指纹缓存
│   │   ├── client.go                 # 查询执行（结果文件传输、错误提取、崩溃重启重试）
│   │   ├── scala.go                  # Scala 字面量/正则安全转义与 JSON helper 注入
│   │   └── evidence.go               # 客观证据 API：符号/函数/引用/调用图/数据流/类型上下文
│   ├── tools/
│   │   ├── registry.go               # Spec + Registry + JSON Schema 编译/校验
│   │   ├── executor.go               # 中间件链：校验/预算/缓存/超时/日志/panic 恢复
│   │   ├── budget.go cache.go log.go errors.go env.go schema.go util.go agenttools.go
│   │   ├── repository_tools.go       # list_files / read_file / search_code
│   │   ├── symbol_tools.go           # find_symbol / get_function / find_references
│   │   ├── callgraph_tools.go        # get_callers / get_callees / get_call_path
│   │   ├── dataflow_tools.go         # trace_variable / trace_dataflow / get_data_dependencies
│   │   ├── context_tools.go          # get_class_context / get_module_context / get_imports
│   │   ├── importparse.go            # 多语言 import 文本解析 / 语言识别
│   │   ├── validation_tools.go       # validate_path / inspect_security_control / verify_finding
│   │   ├── report_tools.go           # submit_report
│   │   └── register.go               # RegisterAll()
│   ├── state/state.go                # Finding / CheckResult / Report / Session（并发安全）
│   ├── audit/
│   │   ├── audit.go                  # Audit 状态机、Service（Start/Get/List/Wait/Cancel/ToolCalls）
│   │   ├── orchestrator.go           # 端到端编排：repo → Joern → tools → agent → report
│   │   ├── prompt.go                 # 审计方法论系统提示词 + 任务消息
│   │   └── model.go                  # OpenAI Compatible 模型工厂
│   └── server/server.go              # Gin JSON API
├── testdata/vulnapp/                 # 故意存在漏洞的 Go 示例工程（测试/演示用）
└── README.md
```

单元/集成测试与代码同目录：`repo_test.go`、`evidence_test.go`（真实 Joern）、`tools_test.go`、`server_test.go`、`audit_test.go`（脚本化 LLM + 真实 Joern 的端到端闭环）、`state_test.go`。

---

## 三、核心流程（一次审计的生命周期）

1. `Service.Start` 创建 `Audit`（状态 `queued`），在 `<workspace>/audits/<id>/` 下持久化 `audit.json`，随后异步执行。
2. `preparing`：`repo.Prepare` 准备仓库（本地目录直接使用；git URL 浅克隆到 workspace），计算内容指纹。
3. `analyzing`：
   - Joern：`joern-parse` 以指纹缓存 CPG（`<cache>/cpg/<fingerprint>.cpg.bin`），启动本地 Joern server（随机端口 + 随机 Bearer token），`importCpg` 加载 CPG、注入 JSON helper；失败则降级为文本工具并在 `notes` 记录原因。
   - 组装工具：`tools.RegisterAll()` → `tools.Executor`（校验/预算/缓存/超时/日志）→ `Executor.AgentTools()` 转为 `tool.Tool`。
   - 组装 Agent：`llmagent.New`（系统提示词 + 19 个工具 + 非流式生成 + LLM/工具迭代上限与收尾提示）+ `runner.NewRunner`。
   - 运行：发送任务消息（仓库清单、Joern 可用性、预算），消费事件流，累积最终回答。
4. 收尾：`submit_report` 已提交则沿用其报告，否则用会话中通过校验的 findings + 最终回答组装报告；合并调用统计；写入 `report.json`、`audit.json`、`tool_calls.jsonl`。
5. 状态：`completed` / `failed`（含超时）/ `cancelled`；超时或取消时仍输出已验证发现的部分报告。

Agent 在循环中可随时调用 `verify_finding` 记录发现：全部机器检查通过才会成为 `verified` 并进入报告；
未通过的记录为 `rejected`（带 `failed_checks`），Agent 可修正后携带同一 `id` 重试。

### 工具执行中间件链（`tools.Executor.Execute`）

```
context 取消检查 → JSON Schema 参数校验 → 预算检查(总/单工具) → 只读缓存命中? → 超时上下文
→ handler(panic 恢复) → JSON 序列化/超长截断 → 写缓存 → 记录 CallRecord(+JSONL+slog) → 返回
```

- 失败以 `{"ok":false,"error":{"code":...,"message":...,"hint":...}}` 返回给模型（可恢复），错误码：
  `invalid_arguments` / `budget_exceeded` / `timeout` / `joern_unavailable` / `joern_query_error` / `not_found` / `execution_error` / `cancelled` / `unknown_tool`。
- 结果缓存键为 `tool + 规范化参数 JSON` 的 SHA-256；`verify_finding`/`submit_report` 标记 `Mutating`，不缓存。

---

## 四、工具一览（六组 + 报告）

| 工具组 | 工具 | 作用与关键输入 |
| --- | --- | --- |
| Repository | `list_files` | 列目录/文件（`path`、`glob` 支持 `**`、`limit`），跳过 `.git`/`node_modules`/`vendor` 等 |
| | `read_file` | 按 1-based 行号读取文件窗口（`file`、`start_line`、`end_line`，单次≤400行） |
| | `search_code` | 字面量/正则搜索（`query`、`regex`、`case_sensitive`、`path`、`file_glob`、`limit`） |
| Symbol | `find_symbol` | 在 CPG 中按名称找函数/类型/字段（`name`、`kind`、`file`、`exact`、`limit`） |
| | `get_function` | 函数定义：签名、源码、参数、局部变量、调用表达式、控制结构（`name`、`file`、`include_code`） |
| | `find_references` | 标识符出现、同名调用、可选字符串字面量（`name`、`file`、`function`、`include_strings`） |
| CallGraph | `get_callers` | 调用者：调用图解析结果 + 语法级 call site（文件/行/调用表达式） |
| | `get_callees` | 被调列表：callee 全名、是否仓内定义（`user_defined`）、调用点行号/代码 |
| | `get_call_path` | 调用图 BFS 最短路径（`from`、`to`、`from_file`、`to_file`、`max_depth`、`max_nodes`），未找到时返回探索统计与 `found=false` |
| DataFlow | `trace_variable` | 某变量在函数内的出现、赋值语句（LHS 匹配）与到各调用的数据流路径 |
| | `trace_dataflow` | Joern `reachableByFlows`：`source`→`sink`（各含 `file/line/function/name/code/kind`）的具体流路径 |
| | `get_data_dependencies` | 某行 sink 的依赖：行上节点、函数参数源、参数→sink 流、同函数更早调用（上下文） |
| Context | `get_class_context` | 类型上下文：CPG `typeDecl`（成员/方法）+ 文本声明/Go 接收者方法兜底 + 相关方法 |
| | `get_module_context` | 目录/包上下文：直接文件、包名、语言、函数列表（CPG）、聚合 import |
| | `get_imports` | 文件 import 列表（Go/Java/Kotlin/JS/TS/Python/C-C++/C#/Rust），标注仓库内引用 |
| Validation | `validate_path` | 校验 source→sink：两端源码行存在 + Joern 数据流可达性 + `expected_chain` 每一跳是否为真实直接调用边（否则给出中间跳） |
| | `inspect_security_control` | 只给事实：sink 附近源码、CPG 节点、参数源、流路径上的调用、sink 之前的 guard 条件（if/loop/switch）、可选关键字（如 sanitize/escape）匹配 |
| | `verify_finding` | 记录并机器校验候选漏洞，见下 |
| Report | `submit_report` | 汇总已验证发现为结构化报告（`summary`、可选 `finding_ids`、`notes`） |

### `verify_finding` 的机器校验项

| 检查 | 通过条件 |
| --- | --- |
| `repo_location` | 仓库中存在该文件且行号有效（回填该行源码） |
| `severity_valid` | 严重级别为 critical/high/medium/low/info |
| `evidence_present` | 至少 1 条非空证据 |
| `reasoning_present` | 判断理由 ≥ 20 字符 |
| `cpg_available` | 本次审计已加载 Joern CPG（无 CPG 则无法验证 → 拒绝） |
| `sink_node_exists` / `source_node_exists` | CPG 在指定行存在节点（可带 `name`/`kind` 精确选择：identifier/call/literal…） |
| `dataflow_source_sink` | Joern 在 source→sink 找到流路径；`dataflow_required=false` 时通过并注明（仅用于非污点类结论） |
| `call_chain` | `call_chain` 非空；每跳函数存在且相邻两跳为**直接调用边**（单步链仅校验函数存在）。非直接边会附上 Joern 找到的中间路径提示补全 |

全部通过 → `status=verified` 进入报告；任一失败 → `status=rejected` + `failed_checks`，可用相同 `id` 修正重试。

### 报告结构（`report.json`）

```jsonc
{
  "audit_id": "audit-…",
  "repository": "vulnapp",
  "summary": "…审计范围、确认的漏洞与总体风险、重要限制…",
  "findings": [{
    "id": "F-1", "title": "…", "vuln_type": "sql_injection", "severity": "high", "cwe": "CWE-89",
    "status": "verified",
    "file": "internal/store/user.go", "line": 10, "function": "FindUser",
    "source": {"file": "internal/handler/user.go", "line": 14, "function": "GetUser", "variable": "id", "code": "id := r.URL.Query().Get(\"id\")"},
    "sink":   {"file": "internal/store/user.go", "line": 10, "function": "FindUser", "variable": "Query", "code": "rows, err := db.Query(query)"},
    "call_chain": [
      {"function": "GetUser", "file": "internal/handler/user.go", "line": 15, "call_site": "service.GetUserByID(id)"},
      {"function": "GetUserByID", "file": "internal/service/user.go", "line": 9, "call_site": "store.FindUser(query)"},
      {"function": "FindUser", "file": "internal/store/user.go", "line": 9}
    ],
    "evidence": ["…来自工具返回的具体事实…"],
    "reasoning": "…",
    "checks": [{"name": "dataflow_source_sink", "passed": true, "detail": "Joern found 1 flow path(s)…"}],
    "failed_checks": []
  }],
  "rejected_findings": [ /* 未通过校验的候选及失败项，透明保留 */ ],
  "notes": ["Static analysis only; no runtime verification."],
  "generated_at": "…",
  "stats": {"total_findings": 1, "verified_findings": 1, "rejected_findings": 0, "by_severity": {"high": 1}, "tool_calls": 11, "tool_errors": 0, "cache_hits": 0}
}
```

### Joern 集成要点

- **Server 模式**：`joern --server` 暴露 `POST /query-sync {"query": …}`；本地启动使用 `bin/repl-bridge --server --server-host 127.0.0.1 --server-port <随机>`，令牌经 `JOERN_SERVER_AUTH_TOKEN` 环境变量传入（不落命令行）。
- **结构化结果**：启动后会向 REPL 注入 `object WB`（JSON 构造/转义/写文件），每个查询以 `WB.write(<临时文件>, { … })` 返回 JSON；Go 侧读取临时文件解码，避免解析 Scala REPL 文本输出。
- **状态与并发**：REPL 会话有状态，`Client.Query` 串行执行；查询失败时若为本地 server 崩溃则自动重启并重新加载 CPG 重试一次。
- **CPG 缓存**：`joern-parse <repo> -o <cache>/cpg/<fingerprint>.cpg.bin`（原子写入），`importCpg` 秒级加载；认证后所有 build/query 均有超时与日志（`<auditDir>/joern-server.log`、`joern-parse.log`）。
- **可移植性**：所有 Agent 输入均经 `ScalaStr` 转义；名称匹配使用 `java.util.regex.Pattern.quote` 字面量；文件名过滤匹配相对路径或后缀。

---

## 五、快速开始

### 1. 环境要求

- Go ≥ 1.21（开发环境 1.26）、Java 21（Joern 需要）、Joern CLI 发行版（默认自动探测 `~/joern-cli`，本机即 `/Users/njcx/joern-cli`）。
- 任意 OpenAI Compatible LLM（环境变量指定 base URL / key / model）。

### 2. 配置（环境变量）

| 变量 | 说明 | 默认 |
| --- | --- | --- |
| `PRAJNAEYE_WBS_LLM_BASE_URL` / `OPENAI_BASE_URL` | OpenAI 兼容 API 地址（OpenAI 官方可留空） | 空 |
| `PRAJNAEYE_WBS_LLM_API_KEY` / `OPENAI_API_KEY` | API Key | 空 |
| `PRAJNAEYE_WBS_LLM_MODEL` / `OPENAI_MODEL` | 模型名 | `gpt-4o-mini` |
| `PRAJNAEYE_WBS_LLM_TEMPERATURE` / `PRAJNAEYE_WBS_LLM_MAX_TOKENS` | 生成参数 | 0 / provider 默认 |
| `PRAJNAEYE_WBS_JOERN_HOME` | Joern CLI 目录（含 `bin/repl-bridge`、`bin/joern-parse`） | 自动探测 `~/joern-cli`、`~/joern` |
| `PRAJNAEYE_WBS_JOERN_URL` / `PRAJNAEYE_WBS_JOERN_TOKEN` | 复用已运行的外部 Joern server | 空（本地启动） |
| `PRAJNAEYE_WBS_JOERN_STARTUP_TIMEOUT` / `_QUERY_TIMEOUT` / `_BUILD_TIMEOUT` | Joern 启动/查询/CPG 构建超时 | 120s / 120s / 15m |
| `PRAJNAEYE_WBS_WORKSPACE` | 工作目录（审计产物、克隆仓库） | `./data` |
| `PRAJNAEYE_WBS_CACHE_DIR` | CPG 缓存目录 | `<workspace>/cache` |
| `PRAJNAEYE_WBS_MAX_CONCURRENT_AUDITS` | 并发审计数（每个审计独占一个 Joern server） | 2 |
| `PRAJNAEYE_WBS_MAX_TOOL_CALLS` / `PRAJNAEYE_WBS_MAX_CALLS_PER_TOOL` | 工具总预算 / 单工具预算 | 160 / 60 |
| `PRAJNAEYE_WBS_TOOL_TIMEOUT` / `PRAJNAEYE_WBS_AUDIT_TIMEOUT` | 单工具超时 / 整次审计超时 | 120s / 30m |
| `PRAJNAEYE_WBS_MAX_TOOL_RESULT_BYTES` / `_ITEMS` | 单次结果字节上限（超限截断）/ 列表默认上限 | 60000 / 200 |
| `PRAJNAEYE_WBS_TOOL_CACHE` / `PRAJNAEYE_WBS_TOOL_CACHE_MAX_ITEMS` | 结果缓存开关 / 容量 | true / 2048 |
| `PRAJNAEYE_WBS_ADDR` | `serve` 监听地址 | `:8080` |
| `PRAJNAEYE_WBS_LOG_LEVEL` | `debug` 时输出更详细日志 | info |

### 3. 使用 Docker 运行 Joern Server（可选）

如果不想在本机常驻 Joern 进程，可以用官方镜像启动 Joern CPGQL server，再让 prajnaeye-wbs 通过
`PRAJNAEYE_WBS_JOERN_URL` / `PRAJNAEYE_WBS_JOERN_TOKEN` 复用它：

```bash
export JOERN_SERVER_AUTH_TOKEN=$(openssl rand -hex 32)
docker run --rm -it -p 127.0.0.1:8080:8080 -e JOERN_SERVER_AUTH_TOKEN \
  -v /tmp:/tmp -v $(pwd):/app:rw -w /app -t ghcr.io/joernio/joern:master \
  joern --server --server-host 0.0.0.0 --server-allowed-host localhost
```

> 首次执行会出现 `Unable to find image 'ghcr.io/joernio/joern:master' locally` 并自动拉取镜像，属正常提示；
> 等待 server 启动完成（该终端保持运行）。

另开一个终端，把 prajnaeye-wbs 指向这个 server：

```bash
export PRAJNAEYE_WBS_JOERN_URL=http://127.0.0.1:8080
export PRAJNAEYE_WBS_JOERN_TOKEN="$JOERN_SERVER_AUTH_TOKEN"   # 与上面 docker -e 的令牌一致
export PRAJNAEYE_WBS_CACHE_DIR=/tmp/prajnaeye-wbs-cache       # 放到 /tmp 下，容器即可读到同一路径
export PRAJNAEYE_WBS_JOERN_HOME=~/joern-cli                   # 本机仍需 joern-parse 构建 CPG
```

说明：
- 外部 server 模式下，prajnaeye-wbs 仍用本机 `PRAJNAEYE_WBS_JOERN_HOME/bin/joern-parse` 构建 CPG（按仓库指纹缓存于 `PRAJNAEYE_WBS_CACHE_DIR`），再通过 `importCpg` 交给容器内的 server 执行查询。
- 查询结果文件与 CPG 文件通过路径在宿主与容器间共享：命令里的 `-v /tmp:/tmp` 让两边 `/tmp` 同路径，所以上面把缓存目录设到 `/tmp/prajnaeye-wbs-cache`；prajnaeye-wbs 在外部 server 模式下会自动把查询临时文件放进系统临时目录（`/tmp/prajnaeye-wbs-joern`）。
- 若要更换挂载方式，请保证相关路径在宿主与容器中一致（例如 `-v "$(pwd)":"$(pwd)"`），否则容器内 server 无法读写这些文件。
- `-p 127.0.0.1:8080:8080` 仅绑定回环地址，避免把可执行任意代码的 CPGQL server 暴露到外部网络。

### 4. 构建与常用 Make 目标

```bash
make build             # 直接编译到本目录：./prajnaeye-wbs（默认目标，可通过 make VERSION=x.y.z build 注入版本号）
make test              # 全量测试；也可单独 make test-joern / make test-e2e / make test-race
make vet fmt-check     # 静态检查与格式检查
make doctor            # 环境自检（workspace / Joern / LLM 配置）
make serve ADDR=:8080  # 构建并启动 HTTP API
make audit REPO=./testdata/vulnapp OUT=report.json   # 构建并执行一次审计
make clean             # 删除 ./prajnaeye-wbs；make clean-data 删除 ./data
make help              # 列出全部目标
```

### 5. 自检

```bash
go run ./cmd/prajnaeye-wbs doctor
```

### 6. CLI 审计

```bash
export PRAJNAEYE_WBS_LLM_BASE_URL="https://api.openai.com/v1"
export PRAJNAEYE_WBS_LLM_API_KEY="sk-..."
export PRAJNAEYE_WBS_LLM_MODEL="gpt-4o-mini"

# 审计本地仓库（或 git URL，会自动浅克隆）
go run ./cmd/prajnaeye-wbs audit --repo ./testdata/vulnapp --out report.json
# 可选：--max-tool-calls 80 --max-calls-per-tool 30 --model gpt-4o-mini --debug
```

- 报告 JSON 输出到 stdout（或 `--out`），进度日志输出到 stderr。
- 产物位于 `data/audits/<audit-id>/`：`audit.json`（状态/统计/最终回答）、`report.json`、`tool_calls.jsonl`（每次调用的参数摘要/耗时/缓存命中/错误）、`joern-server.log`。

### 7. HTTP API（Gin）

```bash
go run ./cmd/prajnaeye-wbs serve --addr :8080
```

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 健康检查（Joern 是否可用、模型名） |
| POST | `/api/v1/audits` | 创建审计：`{"repo":"<path|git-url>","branch":null,"max_tool_calls":160,"model":null}` → `202 {"audit_id": …}` |
| GET | `/api/v1/audits` | 审计列表（不含 report） |
| GET | `/api/v1/audits/:id` | 审计详情（状态、阶段、notes、统计、report） |
| GET | `/api/v1/audits/:id/report` | 报告 JSON（未完成返回 409） |
| GET | `/api/v1/audits/:id/tool-calls` | 工具调用记录列表 |
| POST | `/api/v1/audits/:id/cancel` | 取消运行中的审计（已完成的保留部分报告） |

```bash
curl -s -X POST http://localhost:8080/api/v1/audits -H 'Content-Type: application/json' \
  -d '{"repo":"/abs/path/to/repo"}'
curl -s http://localhost:8080/api/v1/audits/<audit-id>/report
```

错误统一返回 `{"error":{"code":"…","message":"…"}}`（400/404/409/500）。

---

## 六、测试

```bash
go test ./...            # 全量（约 20–40s，含真实 Joern 启动与 CPG 构建）
go test ./internal/joern -run TestEvidence -v   # Joern 证据层（真实 CPG）
go test ./internal/audit -run TestAuditEndToEnd -v  # 端到端闭环（脚本化 LLM + 真实 Joern）
```

- `internal/repo`：路径逃逸/符号链接/跳过目录、行区间读取、glob（`**`）、字面量/正则搜索、指纹。
- `internal/tools`：19 个工具注册与 schema、参数校验（缺字段/类型错/未知属性）、未知工具拒绝、
  预算（总/单工具）、缓存（参数顺序无关命中）、超时/panic 恢复/取消、结构化错误转模型结果、
  Repository/Context 文本工具真实执行、`verify_finding` 无 Joern 时拒绝、`submit_report` 校验。
- `internal/joern`（Joern 不可用时自动 `t.Skip`）：符号查找、函数详情、引用、callers/callees、
  调用路径、函数内/跨函数数据流（`id` → `db.Query` 找到 10 步流路径）、变量追踪、数据依赖、目录函数列表。
- `internal/audit`（Joern 不可用时 `t.Skip`）：脚本化模型驱动完整 Agent 循环（`llmagent` + `runner` + 真实工具），
  验证 `validate_path` 判定、`verify_finding` 全部检查通过、`submit_report` 报告、调用记录与磁盘产物。
- `internal/state`：finding upsert/状态排序/报告统计。
- `internal/server`：健康检查、错误码、创建→轮询→报告→工具调用→列表的 API 往返、持久化产物。

### 端到端演示说明

`testdata/vulnapp` 是一个可编译的小型 Go 服务（无第三方依赖）：`/user`（SQL 拼接，`handler.GetUser` → `service.GetUserByID` → `store.FindUser` → `db.Query`）、
`/user-safe`（参数化对照）、`/file`（路径拼接）、`/ping`（命令拼接）。
`TestAuditEndToEndWithScriptedModel` 用固定脚本模拟 LLM 的 tool-call 序列，不依赖外部 API 即可验证完整闭环；
真实使用时替换为任意 OpenAI Compatible 模型即可。

---

## 七、已知限制与后续路线

已知限制（第一版）：
- **语言覆盖**取决于 Joern 前端建模程度：Go 示例中 `typeDecl` 为文件级伪节点（因此 `get_class_context` 以文本声明/接收者方法兜底），跨包调用与跨函数数据流已验证可用；动态派发、函数值/接口调用可能不产生调用边（`get_callees` 会给出 `user_defined:false` / 未解析提示），此时应结合源码判断。
- **数据流是过近似**：未找到路径 ≠ 安全；`trace_dataflow`/`validate_path` 的 `note` 会提示该局限。
- **每个审计独占一个 Joern server 进程**（受 `PRAJNAEYE_WBS_MAX_CONCURRENT_AUDITS` 限制），大仓库 CPG 构建耗时由 `joern-parse` 决定；CPG 按仓库指纹缓存复用。
- **C/C++ 等需要编译参数的前端**可能无法直接构建 CPG；可改为先自行生成 CPG 并调用 `open`/扩展上传（尚未内置）。
- **HTTP 服务为单进程内存状态**（产物落盘可审计），多副本部署需要外部任务队列与共享存储。
- 结果超长时按 `PRAJNAEYE_WBS_MAX_TOOL_RESULT_BYTES` 截断并返回 `{truncated,preview}`，不影响后续用更小范围重新查询。

后续路线：
1. **Joern 查询模板可配置化**：把 CPGQL 证据查询抽成可扩展的模板库（保持"证据原语"而非漏洞规则），便于针对 Java/Python/JS 前端调整。
2. **多语言前端适配**：`joern-parse --language` 显式选择、自定义 classpath/编译参数、CPG 预构建上传接口。
3. **证据可追溯性增强**：报告中的每条证据附上工具调用序号与参数哈希，便于回放；支持导出 SARIF。
4. **审计报告 SSE/WebSocket 流式进度**与增量事件持久化（当前通过轮询 `GET /audits/:id` 与 `tool_calls` 获取进度）。
5. **可插拔 LLM 工厂**（重试/降级/多模型路由）与 token 用量统计。
