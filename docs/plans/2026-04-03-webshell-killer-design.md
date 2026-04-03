# WebShellKiller 设计文档

> 日期: 2026-04-03
> 状态: 已批准
> 架构: 单二进制模块化 (方案 A)

---

## 1. 需求概要

| 维度 | 决策 |
|------|------|
| 使用场景 | 服务器端实时扫描 (Daemon) + CLI 命令行工具 |
| 目标语言 | PHP（专注） |
| 检测策略 | 全栈：特征码 + 静态分析 + 熵值分析 + AST 解析 + 可选 ML |
| 实时触发 | inotify 文件监控 + 定时轮询（自动降级） |
| 报告输出 | 终端 + 多格式 (JSON/HTML) + 告警 (webhook/邮件/钉钉) |
| 误报处理 | 白名单 + 置信度评分 + 自动学习 |
| 规则库 | 本地内置 + 远程更新 + 社区共享 |
| 性能要求 | 极致：增量扫描、内存映射、并发优化 |

---

## 2. 架构选型

### 方案对比

| 方案 | 描述 | 优点 | 缺点 |
|------|------|------|------|
| **A: 单二进制模块化** ⭐ | 单一 Go binary，CLI/Daemon 共享核心 | 部署极简、代码复用高、维护成本低 | 二进制体积可能较大 |
| B: 核心库 + 插件 | 多模块独立编译 | 按需安装 | 版本对齐复杂 |
| C: 微服务 | gRPC 多服务 | 独立扩展 | 过度设计、运维复杂 |

**选择方案 A**：Go 的优势就是单二进制部署，CLI 和 Daemon 只是不同的调用方式。ML 组件通过 build tag 可选编译。

---

## 3. 模块架构

```
webshellKiller/
├── cmd/
│   ├── cli/
│   │   └── main.go          # cobra: scan, daemon, rule, config
│   └── daemon/
│       └── main.go          # 守护进程启动
├── internal/
│   ├── engine/              # 检测引擎核心
│   │   ├── detector.go      # 统一检测接口
│   │   ├── signature.go     # 特征码匹配
│   │   ├── static.go        # 静态分析 (危险函数/混淆)
│   │   ├── entropy.go       # 熵值分析
│   │   ├── ast.go           # PHP AST 解析
│   │   └── ml.go            # ML 评分 (build tag: with_ml)
│   ├── scanner/             # 文件扫描
│   │   ├── walker.go        # 文件遍历 (并发)
│   │   ├── incremental.go   # 增量扫描 (mtime/hash 缓存)
│   │   └── mmap.go          # 内存映射文件读取
│   ├── watcher/             # 实时监控
│   │   ├── inotify.go       # Linux inotify
│   │   ├── poller.go        # 定时轮询 (跨平台降级)
│   │   └── event.go         # 文件事件定义
│   ├── rules/               # 规则引擎
│   │   ├── loader.go        # 规则加载/解析
│   │   ├── sync.go          # 远程规则同步
│   │   ├── community.go     # 社区规则导入
│   │   └── types.go         # 规则数据结构
│   ├── report/              # 报告引擎
│   │   ├── terminal.go      # 终端彩色输出
│   │   ├── json.go          # JSON 导出
│   │   ├── html.go          # HTML 报告生成
│   │   └── alert.go         # 告警推送 (webhook/邮件/钉钉)
│   ├── whitelist/           # 白名单管理
│   │   ├── manager.go       # 白名单 CRUD
│   │   └── auto_learn.go    # 自动学习 (误报反馈)
│   └── config/              # 配置管理
│       ├── config.go        # 配置结构
│       └── defaults.go      # 默认配置
├── pkg/                     # 可复用公共库
│   └── php/                 # PHP 解析器公共接口
├── rules/                   # 内置规则目录
│   ├── signatures/          # 特征码规则 (YAML/JSON)
│   ├── patterns/            # 静态分析规则
│   └── community/           # 社区规则
├── testdata/                # 测试样本
│   ├── clean/               # 正常 PHP 文件
│   └── malicious/           # Webshell 样本
└── go.mod
```

**关键设计决策：**
- `internal/` 存放私有实现，`pkg/` 存放可导出的公共库
- CLI 和 Daemon 共享 `internal/` 所有模块
- ML 组件通过 `//go:build with_ml` 标签可选编译
- 规则文件外置为 YAML，支持热更新
- PHP AST 解析使用 `z7zmey/php-parser` 或自研轻量解析器

---

## 4. 检测引擎详细设计

### 4.1 统一检测接口

```go
// 检测结果
type DetectionResult struct {
    FilePath    string       // 文件路径
    ThreatLevel string       // "critical" | "high" | "medium" | "low" | "safe"
    Confidence  float64      // 0.0 - 1.0 置信度
    Rules       []RuleHit    // 命中的规则
    Summary     string       // 人类可读的威胁描述
    DetectedAt  time.Time    // 检测时间
}

type RuleHit struct {
    RuleID      string  // 规则唯一标识
    RuleName    string  // 规则名称
    RuleType    string  // "signature" | "static" | "entropy" | "ast" | "ml"
    Severity    string  // 严重程度
    Description string  // 规则描述
    MatchedLine int     // 命中行号
    MatchedCode string  // 命中代码片段
}

// 检测器接口 - 所有检测引擎实现此接口
type Detector interface {
    Name() string
    Detect(content []byte, filePath string) []RuleHit
    LoadRules(rules []Rule) error
}
```

### 4.2 检测流水线 (Pipeline)

```
文件读取 → [特征码匹配] → [静态分析] → [熵值分析] → [AST 解析] → [ML 评分(可选)]
              ↓              ↓              ↓              ↓              ↓
           RuleHits       RuleHits       RuleHits       RuleHits       Score
              └──────────────┴──────────────┴──────────────┴──────────────┘
                                        ↓
                              置信度聚合器 (Aggregator)
                                        ↓
                              最终 DetectionResult
```

**聚合策略：**
- 每个检测器独立输出 `RuleHit`，带权重
- 聚合器按权重计算最终置信度：`confidence = 1 - Π(1 - weight_i)`
- 置信度阈值：`≥0.9` → critical，`≥0.7` → high，`≥0.5` → medium，`≥0.3` → low
- 命中白名单自动降级或标记为 safe

### 4.3 各检测器职责

| 检测器 | 职责 | 实现方式 | 权重 |
|--------|------|----------|------|
| **Signature** | 已知 webshell 精确匹配 | MD5/SHA256 哈希 + 正则特征码 | 0.9 |
| **Static** | 危险函数调用检测 | 正则匹配 `eval()`, `system()`, `base64_decode()`, `assert()` 等 | 0.6 |
| **Entropy** | 混淆/加密代码检测 | Shannon 熵值计算，>6.5 视为可疑 | 0.4 |
| **AST** | 语义级可疑结构检测 | PHP AST 分析变量变量、动态函数调用、字符串拼接绕过 | 0.7 |
| **ML** | 综合可疑度评分 | ONNX Runtime 加载训练模型 | 0.5 |

### 4.4 行业参考

设计参考了以下成熟项目：
- **ShellSweepPlus (Splunk)** — 熵值 + 启发式 + 静态分析多信号检测
- **JNC4/webshell-scanner** — 多语言 YARA 规则 + 上下文感知扫描降低误报
- **PHP Malware Finder** — YARA 语义模式匹配 + 混淆检测
- **FragileEye/WebshellKiller** — 框架级多信号检测（正则/Simhash/AST/ML）
- **JSPHunter** — 污点分析检测

---

## 5. 文件扫描与极致性能设计

### 5.1 并发扫描架构

```
                    ┌─────────────┐
                    │  扫描任务队列  │
                    │  (chan File) │
                    └──────┬──────┘
                           │
          ┌────────────────┼────────────────┐
          │                │                │
    ┌─────▼─────┐   ┌─────▼─────┐   ┌─────▼─────┐
    │ Worker 1  │   │ Worker 2  │   │ Worker N  │
    │ (goroutine)│   │ (goroutine)│   │ (goroutine)│
    └─────┬─────┘   └─────┬─────┘   └─────┬─────┘
          │                │                │
          └────────────────┼────────────────┘
                           │
                    ┌──────▼──────┐
                    │  结果收集器   │
                    │ (chan Result)│
                    └─────────────┘
```

- Worker 数量 = `runtime.NumCPU()`，可通过 `--workers` 调整
- 文件读取使用 **内存映射 (mmap)**，避免大文件 OOM
- 每个 Worker 独立执行完整检测流水线，无锁设计

### 5.2 增量扫描（核心优化）

```go
type ScanCache struct {
    Fingerprints map[string]FileFingerprint  // path → {mtime, size, sha256}
    Results      map[string]DetectionResult  // 上次扫描结果缓存
}

func (c *ScanCache) NeedsRescan(path string, info os.FileInfo) bool {
    // mtime + size 快速比对，一致则跳过
}
```

**增量策略：**
1. 首次全量扫描，缓存所有文件指纹 + 检测结果
2. 后续扫描先对比 `mtime + size`，一致则直接返回缓存结果
3. 缓存持久化到 `~/.webshellkiller/cache.db` (boltdb)
4. 支持 `--force` 强制全量扫描

### 5.3 内存映射文件读取

```go
// 大文件 (>10MB) 使用 mmap，小文件直接 os.ReadFile
func readFile(path string) ([]byte, error) {
    info, _ := os.Stat(path)
    if info.Size() > 10*1024*1024 {
        return mmapRead(path)  // syscall.Mmap
    }
    return os.ReadFile(path)
}
```

### 5.4 性能目标

| 场景 | 文件数 | 目标耗时 |
|------|--------|----------|
| 小型项目 | 1,000 | < 1s |
| 中型项目 | 10,000 | < 5s |
| 大型项目 | 100,000 | < 30s |
| 增量扫描 | 变更 50 文件 | < 0.5s |

---

## 6. 实时监控 (Daemon 模式) 设计

### 6.1 双模式触发架构

- 使用 `fsnotify` 库实现跨平台文件监控
- Linux 优先使用 inotify（实时、低开销）
- macOS/Windows 自动降级为 kqueue/ReadDirectoryChangesW
- 如果 inotify 不可用（如权限问题），降级为定时轮询（默认 60s 间隔）

### 6.2 事件去抖 (Debounce)

编辑器保存文件时可能触发多次事件（写入 → 关闭 → 权限变更），需要去抖：

```go
// 500ms 窗口内同一文件的多次事件合并为一次
func debounce(events <-chan FileEvent) <-chan FileEvent {
    // 使用 map[path]timer 实现
}
```

### 6.3 定时轮询配置

```yaml
watcher:
  mode: auto              # auto | inotify | poll
  poll_interval: 60s      # 轮询间隔
  debounce_window: 500ms  # 去抖窗口
  max_events_per_sec: 100 # 限流保护
```

### 6.4 Daemon 生命周期管理

- 支持 `--pidfile` 写入 PID 文件
- 支持 `systemd` 服务集成（提供 `.service` 文件）
- 优雅退出：收到 SIGTERM 后完成当前扫描再退出
- 健康检查：HTTP `/healthz` 端点（可选 `--healthz :8080`）

---

## 7. 规则引擎与社区共享设计

### 7.1 规则数据结构

```yaml
rules:
  - id: SIG-001
    name: "经典一句话木马"
    type: signature
    severity: critical
    pattern: "eval\\s*\\(\\s*\\$_(POST|GET|REQUEST)"
    description: "检测到经典的 PHP eval + $_POST/GET/REQUEST 一句话木马"
    
  - id: STATIC-001
    name: "危险函数组合"
    type: static
    severity: high
    pattern: "base64_decode\\s*\\(.*gzinflate\\s*\\("
    description: "检测到 base64_decode + gzinflate 混淆组合"
    
  - id: ENTROPY-001
    name: "高熵值代码块"
    type: entropy
    severity: medium
    threshold: 6.5
    min_length: 200
    description: "检测到高熵值代码块，可能存在加密/混淆的恶意代码"
    
  - id: AST-001
    name: "变量函数调用"
    type: ast
    severity: high
    description: "检测到变量函数调用 ($func())，常见于动态执行绕过"
```

### 7.2 规则加载优先级

```
启动时加载顺序:
1. 内置规则 (rules/ 目录) → 基础检测能力
2. 用户自定义规则 (~/.webshellkiller/custom-rules/) → 用户个性化规则
3. 远程同步规则 (从规则服务器拉取) → 最新威胁情报
4. 社区导入规则 (用户导入的社区规则) → 社区贡献

冲突处理: 同 ID 规则，后加载的覆盖先加载的
```

### 7.3 远程规则同步

```go
type RuleSync struct {
    ServerURL    string        // 规则服务器地址
    APIKey       string        // 认证密钥
    SyncInterval time.Duration // 同步间隔 (默认 1h)
    LastSync     time.Time     // 上次同步时间
}

func (s *RuleSync) Sync() error {
    // 1. 发送本地规则版本哈希
    // 2. 服务器返回增量规则 (diff)
    // 3. 应用增量更新
    // 4. 更新本地缓存
}
```

### 7.4 社区规则格式

```json
{
  "rule_id": "COMM-2024-001",
  "author": "security-researcher",
  "created_at": "2024-01-15T10:00:00Z",
  "tags": ["php", "obfuscation", "bypass"],
  "rule": { ... },
  "false_positive_reports": 3,
  "true_positive_reports": 47,
  "confidence_score": 0.94
}
```

- 社区规则带 `confidence_score`，低于 0.8 默认禁用
- 用户可 `report_fp(rule_id, is_fp)` 反馈误报/正报
- 反馈数据本地累积，定期上传到社区服务器

### 7.5 规则热更新

- Daemon 模式下，规则文件变更自动触发重新加载（通过 watcher 监听 `rules/` 目录）
- CLI 模式下，每次扫描重新加载规则
- 规则语法校验：加载时验证正则/AST 规则合法性，非法规则跳过并告警

---

## 8. CLI 接口与配置设计

### 8.1 CLI 命令结构

```bash
# 扫描命令
webshellKiller scan /path/to/dir [flags]
  --workers 8              # 并发数 (默认 CPU 核心数)
  --force                  # 强制全量扫描 (跳过缓存)
  --output json            # 输出格式: terminal|json|html|all
  --output-dir ./results   # 报告输出目录
  --severity high          # 最低严重度阈值
  --whitelist wl.yaml      # 白名单文件
  --rules-dir ./rules      # 自定义规则目录
  --quiet                  # 静默模式

# 守护进程命令
webshellKiller daemon [flags]
  --watch /var/www         # 监控目录 (可多个)
  --config /etc/wk.yaml    # 配置文件路径
  --pidfile /var/run/wk.pid
  --healthz :8080          # 健康检查端口
  --log-level info         # 日志级别

# 规则管理命令
webshellKiller rule [subcommand]
  rule list                # 列出所有规则
  rule update              # 从远程同步最新规则
  rule validate            # 验证规则语法
  rule import community.yaml  # 导入社区规则

# 配置命令
webshellKiller config [subcommand]
  config init              # 生成默认配置
  config show              # 显示当前生效配置
  config whitelist add /path/to/file.php
  config whitelist remove /path/to/file.php
```

### 8.2 配置文件

```yaml
# ~/.webshellkiller/config.yaml
scanner:
  workers: 0               # 0 = auto (CPU 核心数)
  max_file_size: 50MB
  extensions: [.php, .phtml, .php3, .php4, .php5]
  exclude_dirs: [vendor, node_modules, .git]

watcher:
  mode: auto
  poll_interval: 60s
  debounce_window: 500ms

detection:
  confidence_threshold: 0.3
  ml_enabled: false

rules:
  sync_enabled: true
  sync_interval: 1h
  sync_server: https://rules.webshellkiller.dev
  community_enabled: true

report:
  formats: [terminal, json, html]
  output_dir: ./results
  alerts:
    webhook: ""
    email: ""
    dingtalk: ""

cache:
  enabled: true
  db_path: ~/.webshellkiller/cache.db
  ttl: 24h
```

### 8.3 终端输出示例

```
🔍 Scanning /var/www/html ...
📁 12,847 files | ⚡ 8 workers | ⏱️  4.2s

─────────────────────────────────────────────────────
🚨 CRITICAL (confidence: 0.95)
   File: /var/www/html/uploads/shell.php
   Rules: SIG-001 (一句话木马), AST-003 (变量函数调用)
   Line 1: <?php eval(base64_decode($_POST['cmd'])); ?>

⚠️  HIGH (confidence: 0.78)
   File: /var/www/html/tmp/cache_8f3a.php
   Rules: STATIC-005 (危险函数组合), ENTROPY-001 (高熵值)
   Line 47: $x = gzinflate(base64_decode('eJzt...'));

✅ Clean: 12,845 files | 🚨 Threats: 2 (1 critical, 1 high)
─────────────────────────────────────────────────────
📋 Report saved to: ./results/scan-2026-04-03.json
```

---

## 9. 依赖选型

| 用途 | 候选库 | 选择 | 理由 |
|------|--------|------|------|
| CLI 框架 | cobra, cli | cobra | 生态成熟，子命令支持好 |
| 文件监控 | fsnotify | fsnotify | 跨平台，inotify/kqueue 封装 |
| PHP AST 解析 | z7zmey/php-parser | z7zmey/php-parser | Go 原生，功能完整 |
| 内存映射 | edwve/edge, mmap-go | mmap-go | 跨平台支持 |
| 缓存数据库 | boltdb, bbolt | bbolt | boltdb 的活跃 fork |
| YAML 解析 | go-yaml/yaml | go-yaml/v3 | 标准库级别 |
| 终端美化 | lipgloss, aurora | aurora | 轻量 ANSI 色彩 |
| HTTP 客户端 | stdlib net/http | stdlib | 无需额外依赖 |
| 模板引擎 | stdlib text/template | stdlib | HTML 报告生成够用 |
| ML 推理 | onnxruntime-go | onnxruntime-go | ONNX 标准，build tag 可选 |

---

## 10. 风险与缓解

| 风险 | 影响 | 缓解措施 |
|------|------|----------|
| PHP AST 解析性能 | 大文件扫描慢 | 仅对静态分析命中的文件执行 AST 解析 |
| 误报率高 | 用户信任度下降 | 上下文感知扫描 + 白名单 + 置信度阈值 |
| inotify 文件描述符限制 | 监控目录受限 | 自动降级到轮询 + 可配置 watch 上限 |
| 规则库膨胀 | 加载慢、内存占用高 | 规则索引 + 延迟加载 + 增量同步 |
| ML 模型体积 | 二进制过大 | build tag 分离，默认不包含 |
