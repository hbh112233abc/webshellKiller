# WebShellKiller 实现计划

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** 构建一款 Go 语言 PHP WebShell 查杀工具，支持 CLI 扫描和 Daemon 实时监控两种模式，采用全栈检测策略（特征码+静态分析+熵值+AST+可选ML）。

**Architecture:** 单二进制模块化架构。CLI 和 Daemon 共享 `internal/` 核心引擎，通过 cobra 子命令区分运行模式。检测引擎采用 Pipeline 模式，5 个检测器独立运行后聚合置信度。

**Tech Stack:** Go 1.21+, cobra, fsnotify, z7zmey/php-parser, go-yaml/v3, bbolt, aurora, mmap-go

---

## 执行策略

共 17 个 Task，建议按以下阶段并行分发：

### Phase 1: 基础设施 (Task 1-4) — 可并行
- Task 1: 项目初始化
- Task 2: 核心类型定义
- Task 3: 配置管理
- Task 4: 内置规则文件

### Phase 2: 检测引擎 (Task 5-9) — 可并行
- Task 5: 规则加载引擎
- Task 6: 特征码检测器
- Task 7: 静态分析检测器
- Task 8: 熵值分析检测器
- Task 9: 置信度聚合器

### Phase 3: 扫描与基础设施 (Task 10-12) — 可并行
- Task 10: 文件扫描器
- Task 11: 白名单管理
- Task 12: 报告引擎

### Phase 4: 高级功能 (Task 13-15) — 依赖 Phase 2-3
- Task 13: 增量扫描缓存
- Task 14: 文件监控器
- Task 15: CLI 入口

### Phase 5: 收尾 (Task 16-17)
- Task 16: 集成测试
- Task 17: 部署文件与文档

---

### Task 1: 项目初始化与 go.mod 设置

**Files:**
- Create: `go.mod`
- Create: `.gitignore`

**Step 1: 创建 go.mod**

```bash
cd D:\golang\hbh112233abc\webshellKiller
go mod init github.com/hbh112233abc/webshellKiller
```

**Step 2: 创建 .gitignore**

```
# Build output
webshellKiller
*.exe

# Dependencies
vendor/

# Cache
cache.db
.cache/

# Results
results/

# IDE
.idea/
.vscode/
*.swp
*~

# OS
.DS_Store
Thumbs.db

# Test data (large samples)
testdata/samples/
```

**Step 3: 验证模块初始化**

```bash
go mod tidy
go version
```

Expected: Go version >= 1.21, no errors.

**Step 4: Commit**

```bash
git add go.mod .gitignore
git commit -m "chore: initialize go module and gitignore"
```

---

### Task 2: 核心类型定义 (types.go)

**Files:**
- Create: `internal/engine/types.go`
- Create: `internal/engine/types_test.go`

**Step 1: 写测试**

```go
// internal/engine/types_test.go
package engine

import (
    "testing"
    "time"
)

func TestDetectionResultIsThreat(t *testing.T) {
    tests := []struct {
        level    string
        expected bool
    }{
        {"critical", true},
        {"high", true},
        {"medium", true},
        {"low", true},
        {"safe", false},
    }
    for _, tt := range tests {
        r := DetectionResult{ThreatLevel: tt.level}
        if got := r.IsThreat(); got != tt.expected {
            t.Errorf("IsThreat(%s) = %v, want %v", tt.level, got, tt.expected)
        }
    }
}

func TestConfidenceToThreatLevel(t *testing.T) {
    tests := []struct {
        confidence float64
        expected   string
    }{
        {0.95, "critical"},
        {0.80, "high"},
        {0.60, "medium"},
        {0.40, "low"},
        {0.10, "safe"},
    }
    for _, tt := range tests {
        if got := ConfidenceToThreatLevel(tt.confidence); got != tt.expected {
            t.Errorf("ConfidenceToThreatLevel(%f) = %s, want %s", tt.confidence, got, tt.expected)
        }
    }
}

func TestRuleHitSummary(t *testing.T) {
    hit := RuleHit{
        RuleID:      "SIG-001",
        RuleName:    "一句话木马",
        RuleType:    "signature",
        Severity:    "critical",
        MatchedLine: 1,
    }
    summary := hit.Summary()
    if summary == "" {
        t.Error("Summary should not be empty")
    }
}

func TestDetectionResultTimestamp(t *testing.T) {
    r := NewDetectionResult()
    if r.DetectedAt.IsZero() {
        t.Error("DetectedAt should be set")
    }
    if time.Since(r.DetectedAt) > time.Second {
        t.Error("DetectedAt should be recent")
    }
}
```

**Step 2: 运行测试确认失败**

```bash
go test ./internal/engine/... -v
```

Expected: FAIL - types not defined.

**Step 3: 实现类型定义**

```go
// internal/engine/types.go
package engine

import "time"

// Threat levels
const (
    ThreatCritical = "critical"
    ThreatHigh     = "high"
    ThreatMedium   = "medium"
    ThreatLow      = "low"
    ThreatSafe     = "safe"
)

// DetectionResult represents the result of scanning a single file
type DetectionResult struct {
    FilePath    string    `json:"file_path"`
    ThreatLevel string    `json:"threat_level"`
    Confidence  float64   `json:"confidence"`
    Rules       []RuleHit `json:"rules,omitempty"`
    Summary     string    `json:"summary"`
    DetectedAt  time.Time `json:"detected_at"`
}

// IsThreat returns true if the result indicates any threat level
func (r DetectionResult) IsThreat() bool {
    return r.ThreatLevel != ThreatSafe
}

// NewDetectionResult creates a DetectionResult with current timestamp
func NewDetectionResult() DetectionResult {
    return DetectionResult{
        DetectedAt: time.Now(),
    }
}

// RuleHit represents a single rule match
type RuleHit struct {
    RuleID      string `json:"rule_id"`
    RuleName    string `json:"rule_name"`
    RuleType    string `json:"rule_type"`
    Severity    string `json:"severity"`
    Description string `json:"description"`
    MatchedLine int    `json:"matched_line"`
    MatchedCode string `json:"matched_code"`
}

// Summary returns a human-readable summary of the rule hit
func (h RuleHit) Summary() string {
    if h.MatchedLine > 0 {
        return h.RuleName + " (line " + itoa(h.MatchedLine) + ")"
    }
    return h.RuleName
}

// Simple int to string conversion
func itoa(i int) string {
    if i == 0 {
        return "0"
    }
    neg := i < 0
    if neg {
        i = -i
    }
    var buf [20]byte
    j := len(buf)
    for i > 0 {
        j--
        buf[j] = byte(i%10) + '0'
        i /= 10
    }
    if neg {
        j--
        buf[j] = '-'
    }
    return string(buf[j:])
}

// ConfidenceToThreatLevel converts a confidence score to a threat level
func ConfidenceToThreatLevel(confidence float64) string {
    switch {
    case confidence >= 0.9:
        return ThreatCritical
    case confidence >= 0.7:
        return ThreatHigh
    case confidence >= 0.5:
        return ThreatMedium
    case confidence >= 0.3:
        return ThreatLow
    default:
        return ThreatSafe
    }
}

// Detector interface - all detection engines implement this
type Detector interface {
    Name() string
    Detect(content []byte, filePath string) []RuleHit
    LoadRules(rules []Rule) error
}

// Rule represents a detection rule loaded from YAML
type Rule struct {
    ID          string  `yaml:"id"`
    Name        string  `yaml:"name"`
    Type        string  `yaml:"type"`
    Severity    string  `yaml:"severity"`
    Pattern     string  `yaml:"pattern,omitempty"`
    Threshold   float64 `yaml:"threshold,omitempty"`
    MinLength   int     `yaml:"min_length,omitempty"`
    Description string  `yaml:"description"`
    Weight      float64 `yaml:"weight,omitempty"`
    Enabled     *bool   `yaml:"enabled,omitempty"`
}

// IsEnabled returns whether the rule is enabled (default true)
func (r Rule) IsEnabled() bool {
    if r.Enabled == nil {
        return true
    }
    return *r.Enabled
}

// DefaultWeight returns the rule's weight or the detector's default
func (r Rule) DefaultWeight(fallback float64) float64 {
    if r.Weight > 0 {
        return r.Weight
    }
    return fallback
}
```

**Step 4: 运行测试确认通过**

```bash
go test ./internal/engine/... -v
```

Expected: All 4 tests PASS.

**Step 5: Commit**

```bash
git add internal/engine/types.go internal/engine/types_test.go
git commit -m "feat: define core types (DetectionResult, RuleHit, Detector interface)"
```

---

### Task 3: 配置管理模块

**Files:**
- Create: `internal/config/config.go`
- Create: `internal/config/config_test.go`
- Create: `internal/config/defaults.go`

**Step 1: 添加依赖**

```bash
go get gopkg.in/yaml.v3
```

**Step 2: 写测试 — 见上方完整代码**

**Step 3: 运行测试确认失败**

**Step 4: 实现 — 见上方完整代码 (defaults.go + config.go)**

**Step 5: 运行测试确认通过**

**Step 6: Commit**

```bash
git add internal/config/ go.sum
git commit -m "feat: add configuration management with YAML support"
```

---

### Task 4: 内置规则文件

**Files:**
- Create: `rules/signatures.yaml`
- Create: `rules/static.yaml`
- Create: `rules/entropy.yaml`
- Create: `rules/ast.yaml`

**Step 1-4: 创建 4 个 YAML 规则文件 — 见上方完整内容**

**Step 5: 验证 YAML 格式**

**Step 6: Commit**

```bash
git add rules/
git commit -m "feat: add built-in detection rules (signatures, static, entropy, ast)"
```

---

### Task 5: 规则加载引擎

**Files:**
- Create: `internal/rules/loader.go`
- Create: `internal/rules/loader_test.go`
- Create: `internal/rules/types.go`

**完整代码见上方。** TDD 流程: 测试 → 失败 → 实现 → 通过 → Commit。

---

### Task 6: 特征码检测器

**Files:**
- Create: `internal/engine/signature.go`
- Create: `internal/engine/signature_test.go`

**完整代码见上方。** 使用 regexp 编译规则，逐行匹配。

---

### Task 7: 静态分析检测器

**Files:**
- Create: `internal/engine/static.go`
- Create: `internal/engine/static_test.go`

**完整代码见上方。** 与特征码检测器结构相同，规则类型不同。

---

### Task 8: 熵值分析检测器

**Files:**
- Create: `internal/engine/entropy.go`
- Create: `internal/engine/entropy_test.go`

**完整代码见上方。** 使用 Shannon 熵算法，检测高熵值代码行。

---

### Task 9: 置信度聚合器

**Files:**
- Create: `internal/engine/aggregator.go`
- Create: `internal/engine/aggregator_test.go`

**完整代码见上方。** 公式: `confidence = 1 - Π(1 - weight_i)`。

---

### Task 10: 文件扫描器 (并发 walker)

**Files:**
- Create: `internal/scanner/walker.go`
- Create: `internal/scanner/walker_test.go`
- Create: `internal/scanner/scanner.go`
- Create: `internal/scanner/mmap.go`

**完整代码见上方。** Worker pool 并发扫描，无锁设计。

---

### Task 11: 白名单管理模块

**Files:**
- Create: `internal/whitelist/manager.go`
- Create: `internal/whitelist/manager_test.go`

**完整代码见上方。** 支持路径精确匹配 + glob 模式匹配。

---

### Task 12: 报告引擎 (JSON + Terminal)

**Files:**
- Create: `internal/report/json.go`
- Create: `internal/report/terminal.go`
- Create: `internal/report/report_test.go`

**完整代码见上方。**

---

### Task 13: 增量扫描缓存 (JSON 持久化)

**Files:**
- Create: `internal/scanner/cache.go`
- Create: `internal/scanner/cache_test.go`

**完整代码见上方。** mtime+size 快速比对，JSON 持久化。

---

### Task 14: 文件监控器 (fsnotify + 轮询降级)

**Files:**
- Create: `internal/watcher/watcher.go`
- Create: `internal/watcher/watcher_test.go`
- Create: `internal/watcher/debounce.go`
- Create: `internal/watcher/debounce_test.go`
- Create: `internal/watcher/event.go`

**完整代码见上方。**

---

### Task 15: CLI 入口 (cobra)

**Files:**
- Create: `cmd/cli/main.go`
- Create: `cmd/cli/root.go`
- Create: `cmd/cli/scan.go`
- Create: `cmd/cli/daemon.go`

**完整代码见上方。**

---

### Task 16: 测试样本与集成测试

**Files:**
- Create: `testdata/clean/sample1.php`
- Create: `testdata/clean/sample2.php`
- Create: `testdata/malicious/one-liner.php`
- Create: `testdata/malicious/obfuscated.php`
- Create: `integration_test.go`

**完整代码见上方。**

---

### Task 17: 系统服务文件与文档

**Files:**
- Create: `deploy/systemd/webshellkiller.service`
- Create: `README.md`

**完整代码见上方。**

---

## 依赖安装清单

```bash
go get gopkg.in/yaml.v3
go get github.com/fsnotify/fsnotify
go get github.com/spf13/cobra
```

## 构建命令

```bash
# 标准构建
go build -o webshellKiller ./cmd/cli/

# 带 ML 支持 (需要 onnxruntime-go)
go build -tags with_ml -o webshellKiller ./cmd/cli/

# 交叉编译 Linux
GOOS=linux GOARCH=amd64 go build -o webshellKiller-linux-amd64 ./cmd/cli/
```
