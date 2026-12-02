# cloudnet 云网络集中管理

`cloudnet` 面向管理多个阿里云账号和地域的网络运维团队。管理员可以从业务台账定位公网域名、证书、源站负载和网络出口，也可以从一条路由、一张证书或一个共享后端组反查使用方。命令行和 Go 库共用同一个本地 SQLite 工作区。

## 开始使用

[v0.1.0 发布页](https://github.com/gatework/cloudnet/releases/tag/v0.1.0) 提供 macOS 和 Linux 的 amd64、arm64 命令行包及 SHA256SUMS。使用 Go 1.26 或更高版本也可以直接安装 CLI。

```sh
go install github.com/gatework/cloudnet/cli/cmd/cloudnet@v0.1.0
cloudnet --version
```

Go 应用可独立引入核心库或阿里云适配器。

```sh
go get github.com/gatework/cloudnet@v0.1.0
go get github.com/gatework/cloudnet/providers/aliyun@v0.1.0
```

在源码根目录运行以下命令。日常构建使用模块声明的已发布依赖。`make check` 分别验证三个模块，再用临时工作区联测当前源码。

```sh
make build
make check
make verify-cli
./bin/cloudnet capabilities --product cloudfw
./bin/cloudnet capabilities vswitch create --json
./bin/cloudnet --offline workflow validate --file examples/network/cen-cross-account.json
```

更新 SDK 之后，可用 `make catalog` 对照当前编译目录与阿里云 OpenAPI 元数据重新生成 RAM 权限、原生必填参数和运维清单。

用一份合成快照走完一次值班查询。下列操作只读写本地临时目录。

```sh
demo_dir="$(mktemp -d)"
cn() { ./bin/cloudnet --offline --db "$demo_dir/network.db" "$@"; }
cn snapshot import examples/offline/snapshot.json
cn ledger import --file examples/offline/ownership.csv
cn ledger import --file examples/offline/ownership.csv --apply
cn ledger list --service 商城入口
cn cert expiring --within 30d --include-bindings
cn edge trace --domain static.example.test --path /assets/main.js
cn impact --resource 1111111111111111/cn-hangzhou/certificate/9001
cn --account 1111111111111111 --region cn-hangzhou path --from-vpc vpc-hub --from 10.10.1.8 --to 10.20.1.9 --protocol tcp --port 443
cn state backup "$demo_dir/backup.db"
./bin/cloudnet --offline --db "$demo_dir/restored.db" state restore "$demo_dir/backup.db"
```

固定快照的查询还原当时可见的资源和业务登记。上例在导入快照后登记了负责人，要查看刚导入的归属，使用当前台账。样例中，跨账号去程和回程均有路由证据，公网 SNAT 的会话与回程则需要运行时证据。[完整离线验收步骤](examples/offline/README.md)

## 操作入口

| 管理员任务 | 命令 |
| --- | --- |
| 查产品支持哪些动作、字段、RAM 权限与原生接口 | `capabilities [KIND [ACTION]] --json` |
| 查看配置，核对身份，按账号、地域和产品盘点 | `account list --offline`、`account check --account ALIAS`、`sync --account ALIAS --kind vpc,vswitch`、`sync --region cn-shanghai --product alb` |
| 查实物、认领或移交责任、按业务与环境导出 | `ledger list/show/assign/import/export/history` |
| 对账、比对两次盘点与登记、核查问题是否已解决 | `ledger reconcile`、`ledger diff FROM TO`、`check --since FROM --snapshot TO` |
| 定位路由、上游业务、边缘回源与配置缺口 | `path`、`impact`、`edge trace` |
| 查证书到期和使用方，核验实际端点 | `cert expiring`、`cert verify --address HOST --sni DOMAIN --port 443 --expected-sha256 HEX` |
| 取得待接入 CDN/DCDN 域名的验证内容并核对所有权 | `edge ownership challenge DOMAIN`、`edge ownership verify DOMAIN --method dnsCheck` |
| 对照 DNS、查询边缘与源站错误率等指标 | `edge dns --domain DOMAIN --expected CNAME`、`edge metrics --resource REF --metric origin-codes` |
| 审阅单项变更、执行、核验及查回执 | `change validate/plan/show/apply/verify/resume/receipt/history` |
| 编排授权、建连、证书轮换、验证及切流 | `workflow validate/plan/show/apply/status/resume` |
| 离线复查实测 TLS、DNS、运行指标及指纹差异 | `observation list`、`observation show ID` |
| 管理固定批次和可恢复副本 | `snapshot import/list/show`、`state backup/restore` |

## 账号与运行方式

将账号配置放入 `$XDG_CONFIG_HOME/cloudnet/accounts.yaml`，或使用 `--config FILE` 指定。默认工作区位于 `$XDG_STATE_HOME/cloudnet/cloudnet.db`。未设置这两个变量时分别使用 `~/.config` 和 `~/.local/state`。[双账号配置样例](examples/accounts.yaml)

- `account` 填账号 UID，命令行 `--account` 可使用配置别名。变更和资源引用写稳定的账号 UID。资源简写为 `账号/地域/类型/原生标识`，全局资产的地域写 `global`。
- `regions` 管理区域性网络资源。`certificate_regions` 单独指定 CAS 证书库地域，默认 `cn-hangzhou`；跨地域绑定通过原生证书标识关联。`global_region` 选择全局客户端的服务接入地域。
- 凭证由官方凭证链、环境引用、RAM 角色或 OIDC 提供。配置可写 `access_key_env`、`secret_key_env`、`token_env`，或 `role_arn`、`oidc_provider_arn`、`oidc_token_file`。程序通过 STS 检查实际账号。用于证书共享的接收账号需有单独的可读配置。
- 查询默认使用 SQLite。`--snapshot ID` 固定批次，`--live` 在支持的查询前重新采集。联机刷新、DNS、TLS、云端变更与 `--offline` 互斥。离线模式允许显式导入样例、更新本地业务登记及备份工作区。
- `--json` 输出同一版本化信封，业务结果在 `result` 中。退出码 0 表示完成，1 表示运行错误或采集不完整，2 表示参数错误，3 表示发现问题，4 表示结果尚待核验，130 表示取消。应同时读取覆盖记录与回执。

## 值班操作细节

- `capabilities --product slb` 列出 CLB 的资源与操作。指定类型和动作后，`inputs` 与 `secret_references` 给出意图文件可填写的字段，`access.required_parameters` 给出该原生 API 声明的必填字段。适配器会从目标引用填写账号作用域、地域、原生标识或组合标识中的字段。产品文档列出的条件必填项还需结合场景核对。
- `sync --region cn-shanghai --kind vpc` 盘点配置中具备该地域的账号。指定账号与地域无交集时，命令返回 2。`--region global` 选择全局资源，`--product` 和 `--kind` 可组合使用。盘点子资源时会自动读取所需父资源；指定工作地域时，适用的全局资源仍按账号读取一次。
- `ledger list --live --kind vpc --json` 输出采集后可见的台账。读取失败时，退出码及 `freshness.incomplete_scopes` 标明失败范围，`freshness.snapshot_id` 可用于复查。`snapshot show ID --json > snapshot.json` 的结果可以直接交给另一工作区的 `snapshot import snapshot.json`。导出实物与业务登记的往返使用 `ledger export` 和 `ledger import`。
- 在变更窗口前用 `change validate --file FILE` 或 `workflow validate --file FILE` 检查字段、SDK 请求、依赖和回读条件。这两条命令只需意图文件。实际执行使用 `plan` 从目标账号读取基线，审阅摘要后再 `apply`。工作流中的每一步选择其目标资源的账号。
- 历史证书盘点使用所选批次的观测时间。用 `cert verify --ca-file roots.pem` 可核验企业 CA 签发的端点，再用 `observation show ID` 复查实际握手结果。端点实测可指定地址、端口和 SNI，完整选项见 `cert verify --help`。

## 运维资料

- [领域模型、实现结构与扩展方式](docs/design.md)
- [按产品和资源类型列出的日常运维清单](docs/operations.md)
- [跨账号 CEN、NAT 边界防火墙、双向路由变更](examples/network/README.md)
- [公网证书、负载交付与 CDN、DCDN、ESA 联动](examples/delivery/README.md)
- [本地验收证据及后续实云验收范围](docs/acceptance.md)
- [开发规范、CI 与多模块发布](docs/release.md)
- [运维术语](GLOSSARY.md) · [变更记录](CHANGELOG.md)
