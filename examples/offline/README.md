# 单机离线验收

[snapshot.json](snapshot.json) 是一份合成的阿里云控制面快照，时间固定为 2026-12-01。它包含两个账号、48 项资源、77 条关系与 43 项采集覆盖记录。账号 `1111111111111111` 托管 CEN、边缘入口、证书与公网出口；账号 `2222222222222222` 托管另一端 VPC 和一台 CLB。所有域名使用 `.test`，公网样例地址使用文档地址段。

在仓库根目录执行以下命令。编译出的 CLI、SQLite 数据库和 WAL 均存放于新建临时目录。查询固定读同一份快照，无需阿里云凭证。

```sh
demo_dir="$(mktemp -d)"
GOWORK=off go -C cli build -o "$demo_dir/cloudnet" ./cmd/cloudnet
demo() { "$demo_dir/cloudnet" --db "$demo_dir/demo.db" --offline --json "$@"; }
demo snapshot import examples/offline/snapshot.json
show_demo() { demo --snapshot offline-aliyun-network-v1 "$@"; }
```

| 检查 | 命令（使用上面的 shell 函数） | 预期输出 |
| --- | --- | --- |
| 跨账号去程与回程 | `show_demo --account 1111111111111111 --region cn-hangzhou path --from-vpc vpc-hub --from 10.10.1.8 --to 10.20.1.9 --protocol tcp --port 443` | `routing-configured`。去程经 `tr-attach-hub`、`tr-attach-spoke`，回程相反。两端各有独立的 vSwitch、VPC 路由表和 TR 关联。 |
| NAT 的可见边界 | `show_demo --account 1111111111111111 --region cn-hangzhou path --from-vpc vpc-hub --from 10.10.1.8 --to 203.0.113.77 --protocol tcp --port 443` | 选中 `rte-hub-default`、`ngw-hub`、`snat-hub`。会话及公网回程缺少运行时证据，状态为 `unknown`，退出码 4。 |
| 查证书影响 | `show_demo impact --resource 1111111111111111/cn-hangzhou/certificate/9001` | 5 个使用端涉及 ALB、NLB、CDN、DCDN 和 ESA。 |
| 查看已过期证书 | `show_demo cert expiring --within 30d --include-bindings` | CAS 证书 `9001` 状态为 `expired`，其到期日为 2020-01-01。 |
| 查 CDN 的回源 | `show_demo --account 1111111111111111 edge trace --domain static.example.test --path /assets/main.js` | 匹配 CDN 证书绑定，HTTPS 回源地址匹配 `alb-shop`。 |
| 查 DCDN 的回源 | `show_demo --account 1111111111111111 edge trace --domain legacy.example.test --path /assets/main.js` | 匹配存量 DCDN 域名和证书绑定，回源地址匹配 `nlb-stream`。 |
| 查 ESA 的回源 | `show_demo --account 1111111111111111 edge trace --domain api.example.test --path /assets/main.js` | 匹配 ESA 代理记录、站点证书和回源 `alb-shop`。 |
| 查到期证书及采集缺口 | `show_demo check` | 以快照日期为准列出 4 个 `certificate_expiry`，分别对应 CAS 证书、ESA 证书、CDN 和 DCDN 域名证书绑定。另有 1 个 `collection_incomplete`，对应 `cdn-bandwidth=denied`。退出码 3。 |
| 跟踪每项发现 | `show_demo check --since offline-aliyun-network-v1` | 使用同一批次作基线和目标时，4 个到期发现为 `still_open`，1 个权限缺口为 `unverified`，退出码 3。 |
| 查资源及其依赖 | `show_demo ledger show 1111111111111111/cn-hangzhou/certificate/9001` | 返回首次和最近观测时间、来源快照，以及带观测时间的入向和出向关系。 |
| 核对台账比较基线 | `demo ledger diff offline-aliyun-network-v1 offline-aliyun-network-v1` | 相同固定快照的 `changes` 为空，退出码 0。 |

`show_demo snapshot show offline-aliyun-network-v1` 可查看每条原始关系和覆盖状态。路径查询只验证快照内的路由配置。NAT、VPC 防火墙开关在样例中均为关闭，互联网边界保护记录为开启；端点实际收到的证书、真实请求、转发及日志仍需要独立观测。
