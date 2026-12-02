# 开发、CI 与版本发布

三个 Go 模块分别维护 `go.mod` 和 `go.sum`，支持 Go 1.26.x 和 1.27.x。运行共享检查前安装 Go、Git、Make 和 Python 3。发布回读还需要已认证的 GitHub CLI。[Gatework Go 规范 v1.2.0](https://github.com/gatework/go-standards/blob/v1.2.0/STANDARD.md)

## 本地开发

| 入口 | 检查对象 |
| --- | --- |
| `make check` | 每个模块的规则一致性、格式、依赖整理、vet、lint、分层规则、竞态测试和漏洞检查，随后联测当前源码并检查 GitHub 工作流语法。 |
| `make -C providers/aliyun check` 或 `make -C cli check` | 单个模块使用已发布的依赖独立通过所有共享检查。 |
| `make integration` | 在临时 Go 工作区链接三个工作副本，运行竞态测试、构建 CLI 并跑完整命令行验收。 |
| `make build`、`make verify-cli` | 按 CLI 的 go.mod 构建 `bin/cloudnet`，然后可用该二进制单独重跑运维验收。 |
| `make package` | 从当前 Git 提交为四个平台构建归档，输出至 `dist/`。未提交的改动进入下一次提交后才会参与打包。 |

三个模块均通过 `stdsync` 分发共享文件。升级规范时，在仓库根目录将下列命令中的版本改为选定的标准版本，执行后审阅差异，再运行 `make check`。

```sh
GOWORK=off go run github.com/gatework/go-standards/cmd/stdsync@v1.2.0 write . providers/aliyun cli
```

从 `<type>/<topic>` 分支提交 PR。GitHub Actions 在两版 Go 上运行根目录 `make check`，再构建 Linux 和 macOS 的 amd64、arm64 四个产物。从归档解出的 Linux amd64 与 macOS arm64 命令分别执行离线运维验收。每次 CI 的归档按源码 SHA 命名，保留 30 天。[CI 工作流](../.github/workflows/ci.yml)

## 按模块发布

每次发布先明确模块范围与版本号。以下用 `vX.Y.Z` 表示这次选定的版本。三个模块的标签可以指向不同提交。

1. 核心变更经 PR 合入后，在主分支 CI 通过的提交上打 `vX.Y.Z`。用仓库外的 `GOWORK=off go mod download -json github.com/gatework/cloudnet@vX.Y.Z` 核对版本可供消费。
2. 在适配器的 `go.mod` 中更新已发布的核心库，整理依赖并经 PR 验证。给通过主分支 CI 的提交打 `providers/aliyun/vX.Y.Z`。以相同方式核对适配器的 Go 模块下载。
3. 将 CLI 依赖更新到已发布的核心库与适配器版本。更新根目录 `VERSION`、变更记录与安装示例。PR 合入并通过主分支 CI 后，在该提交创建并推送 `cli/vX.Y.Z`。只有本次发生变更或需要更新依赖的模块才需要发布。
4. CLI 标签触发 Release 工作流，从成功的主分支 CI 下载该提交的归档。流程回读 GitHub 上的上游模块标签并核对提交祖先关系，再逐个检查文件名、架构、二进制内的核心库和适配器版本、CLI 版本、源码 SHA 和 SHA-256，先写入草稿，再下载验证并公开。发布页包含四个压缩包及 `SHA256SUMS`。[Release 工作流](../.github/workflows/release.yml)

在主分支同一提交可执行只读演练，检查候选包及其来源。

```sh
GITHUB_REPOSITORY=gatework/cloudnet python3 -B scripts/release.py --verify-only
```

CI 归档过期时，先为该提交重跑主分支 CI，再重试标签对应的 Release 工作流。已有同名资产须与候选包摘要一致。已公开的归档需要修订时使用新版本号。首次发布 `v0.1.0` 的二进制保留在原发布页。[多模块发布决策](adr/0001-multi-module-release.md)
