# 数据安全标签合并与最小降密证明

题面见 `task/PROMPT.txt`。仓库附本地合成输入及其格式检查。

本实现是一个离线核验内核（Go 标准库，无第三方依赖），详见 [DESIGN.md](DESIGN.md)。

## 快速开始

```sh
go test ./...
go run ./cmd/verifykernel -in examples/incident.json -out report.json
```

`report.json` 是可由独立验证器重放的报告：包含关系表、合并见证、被排除上界，以及
独立重放结果。CLI 默认在写出报告前用 `kernel.Replay` 从报告本身重放一遍。

## 目录

- `kernel/` — 内核：偏序/类别蕴含、标签合并、审批、投递、增量、规模、重放
- `cmd/verifykernel/` — 离线 CLI
- `examples/` — 事故样例（覆盖掩盖违规）与歧义样例（排除上界）
- `fixture.json` / `fixture_test.go` — 仓库原有合成输入及其格式检查
