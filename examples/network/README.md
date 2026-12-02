# 云网络工作流

本目录的 JSON 可直接用于 `cloudnet workflow plan --file`。复制对应示例，替换所有账号 UID、地域、可用区和带有 `example` 的对象标识。每个账号配置各自的认证 profile；跨账号的步骤按 `target.account` 选择凭证。CEN 资产属于全局作用域，其它两个示例中的资产按地域读取。创建步骤的目标 ID 是本次操作的本地名称，后续步骤引用云端回执给出的资源 ID。

在配置好本地 CLI 的环境下，以下命令以跨账号接入为例。运行 `plan` 会读取在线资产并保存本地计划，`apply` 会按摘要执行实际写操作。每一步的回执与云端状态通过 `status` 查看。已提交步骤在等待云端收敛时使用 `resume` 复核。

```sh
cloudnet workflow plan --file ./cen-cross-account.json
cloudnet workflow show WORKFLOW_ID
cloudnet workflow apply WORKFLOW_ID --confirm WORKFLOW_DIGEST
cloudnet workflow status WORKFLOW_ID
cloudnet workflow resume WORKFLOW_ID
```

## 跨账号 VPC 接入企业版转发路由器

[cen-cross-account.json](cen-cross-account.json) 使用两个独立的云账号。账号 `2222222222222222` 拥有 VPC 和两个交换机。账号 `1111111111111111` 拥有 CEN、杭州企业版 TR 和一张预先选定的 TR 路由表。两个交换机应位于 TR 支持的可用区，留有创建连接网卡所需的可用地址；事先确认跨账号付费主体及连接、数据处理费用。[阿里云跨账号 VPC 连接](https://www.alibabacloud.com/help/en/cen/user-guide/connect-vpcs)

| 步骤 | 写入或读取 | 继续条件 |
| --- | --- | --- |
| grant | VPC 所有方调用 `vpc/grant-cen`，传入 CEN ID、CEN 所有方 UID 和 VPC 类型。 | VPC 侧授权列表出现指定 CEN 与所有方。 |
| visible_to_hub | CEN 所有方用自身角色读取全局 `cen-vpc-grant`。复合资源 ID 依次包含 CEN ID、VPC 所有方、VPC ID。 | 对方账号可观察到同一条授权。同步未完成时保留待验证步骤。 |
| attach | CEN 方调用 `tr-vpc-attachment/create`，提供 TR、VPC、VPC 所有方、两个可用区及其交换机。 | 使用新连接 ID 读到 `Attached`，检查所有方、可用区与交换机。 |
| associate | 目标 TR 路由表关联新连接。 | 在该表的关联列表中核对连接 ID、表 ID 及状态。 |
| propagate | 允许这张 TR 路由表学习该连接发布的路由。 | 在传播列表中核对同一对 ID 及活动状态。 |

示例关闭 `AutoPublishRouteEnabled`。根据业务前缀逐项检查 VPC 去程、远端回程及 CEN 路由策略。如连接已关联到其他表，先查明其业务流量和当前关联，再单独规划 `replace-association`；对已存在的连接应使用实际 attachment ID。基础版 TR 使用不同的路由模型，CLI 可采集 `basic-cen-route`，上述企业版关联/传播步骤仅适用于企业版。下线的顺序为检查依赖、撤销传播、解除关联、删除连接并由 VPC 所有方撤权。[企业版路由传播](https://www.alibabacloud.com/help/en/cen/user-guide/route-learning)

## 公网 NAT 网关接入边界防火墙

[nat-firewall.json](nat-firewall.json) 在同一账号和地域使用已有的公网 NAT 网关、VPC、专用交换机和路由表，按 ENI 架构配置。先核对云防火墙已开通、地域支持、授权数量、可用 SNAT 配额。专用交换机应与网关同 VPC、同可用区，有足够的地址空间和空闲 IP，已关联专用路由表，且没有其他业务接入。海外站和中国站公布的 EIP 上限可能不同，中国站文档给出 20，国际站文档给出 10；目标账号的云端诊断决定能否继续。[中国站开通条件](https://help.aliyun.com/zh/cloud-firewall/cloudfirewall/nat-firewalls) · [国际站开通条件](https://www.alibabacloud.com/help/en/cloud-firewall/cloudfirewall/nat-firewalls)

1. `nat-gateway/precheck-firewall` 针对指定网关发起 Cloud Firewall 原生检查。读取同网关、同地域且时间晚于本次提交的结果；状态为 `passed` 方可继续。分页失败、无权限、检查仍运行或结果陈旧，均不足以证明前提成立。
2. `nat-firewall/create` 选择 `FirewallSwitch=close` 和专用交换机，登记需要切换的默认路由。创建、开墙前都会复查 NAT 为公网类型，属于目标 VPC，已有 EIP 和 SNAT、无 DNAT，且至少一张 VPC 路由表以该网关为 IPv4 默认下一跳。创建完成后从新防火墙 ID 读回 `closed`。
3. `nat-firewall/switch` 以 `Switch=open` 切换指定路由。关闭时另行规划 `Switch=close`。在进入窗口前保存原始路由和正反向应用基线，切换可能引起长连接短暂中断。开墙后应核对 `normal`、所选引流路由、业务交换机默认路由、专用表指向 NAT 的默认路由、跨 VPC 业务的回程和业务端到端观测。

若计划报告 `dnat-rule` 和具体条目 ID，先反查该公网地址、协议、端口、后端及业务负责人。仍承担入站流量的 DNAT 可以继续留在原网关，并为出站路径规划独立公网 NAT。需要迁移时，先验证替代入站入口，获准下线后单独规划对应 `dnat-rule/delete`，重新采集并复检，再开展引流。产品创建的 SNAT 和引流路由由云防火墙管理。GWLB 架构还需按产品能力核对主备可用区及其交换机 CIDR，不能直接套用此 ENI 示例。[阿里云 CreateSecurityProxy 模型](https://github.com/alibabacloud-go/cloudfw-20171207/blob/v12.0.0/client/create_security_proxy_request_model.go)

## 双向路由下一跳调整

[route-return-path.json](route-return-path.json) 使用两条已经存在的 VPC 自定义路由。先变更返回源网段的条目，回读 `NextHopType` 和 `NextHopId`，再变更前往目的网段的条目。分别确认两张表与受影响交换机的关联，目标网络接口的转发能力、可用区、目的前缀、旧下一跳和连接跟踪状态。示例的先后顺序仅适合业务允许该中间状态的变更窗口；有状态设备需要另行规划双向流量迁移。

```sh
cloudnet --account 1111111111111111 --region cn-hangzhou sync --kind vpc,vswitch,route-table,route-entry
cloudnet --account 1111111111111111 --region cn-hangzhou path --from-vpc vpc-source-example --from 10.10.1.8 --to 10.20.2.9 --protocol tcp --port 443
```

根据变更前后采集的快照，检查最长前缀、ECMP 成员、对端回程、NAT 和防火墙策略。涉及 CEN 或其他产品时，在同一次采集中加入相应种类及账号，或使用全部种类。对证据不足的跳点保留未知结论，使用实际业务请求及流日志补验。失败后查看已收敛步骤与旧下一跳，使用对应的反向变更重新计划。自动学习路由、系统条目、依赖不完整或保护已启用时，先到其所有方核查或调整传播策略，再处理具体变更。

## 替换应用交换机并交接业务

一个应用当前运行在 `vsw-app-old-example`，关联自定义路由表 `vtb-app-example`。示例在同一 VPC、同一可用区准备替代交换机，保留旧交换机和旧负载运行。将 `10.10.2.0/24` 替换为经过 IPAM 核对的可分配网段。示例适用于 IPv4 和自定义路由表；涉及 IPv6、不同可用区、系统路由表或网络 ACL 时，将目标配置及相应证据列入本次迁移。

1. **确认迁移对象。** 从旧交换机 ID 运行 `cloudnet impact --resource 1111111111111111/cn-hangzhou/vswitch/vsw-app-old-example`。列出各负载的归属方、旧地址与访问端点，以及引用旧网段或具体 IP 的 LB 后端、SNAT、访问控制策略和回程路由。向 ECS、容器平台、托管数据库和托管网络接口的所有方逐一核对资源清单。
2. **准备网络。** 使用 [vswitch-prepare.json](vswitch-prepare.json) 运行 `workflow plan`。工作流确认旧交换机的有效路由表，创建新交换机并核对 VPC、可用区、CIDR 和 `Available` 状态，再把新交换机关联到既有的自定义表。末步从新交换机独立读回 `route_table_id`。从 `workflow status` 保存 `provision` 步骤返回的实际交换机 ID。
3. **交接给工作负载所有方。** 将新旧交换机 ID、地址规划、路由表、ACL、放行来源、SNAT 范围和回退目标交给应用负责人。由拥有相应产品权限的团队，在新交换机上新增、重建或迁移工作负载，按产品能力注册新后端、检查健康、逐步转流并排空旧连接。如果访问策略只包含旧网段，应在转流前规划并测试新网段。保存负载或 ENI ID、源与目标交换机、健康结果、流量切换时间及责任人。
4. **验收与回退。** 从新旧负载分别验证业务入口和出口，用固定快照对照去回程，并用业务探测或流日志核对真实转发。若新路径失败，由所有方恢复旧后端、权重或服务入口；确认旧负载的健康、真实业务响应和会话稳定后，保留新网络现场用于定位。网络侧的 `Available`、剩余 IP 数和 `impact` 空列表均无法证明第三方 ENI 已排空。
5. **按实际结果退役一个交换机。** 在观察窗口结束、所有方确认没有剩余 ENI 或负载、保留侧能承载业务后，单独使用 [vswitch-retire.json](vswitch-retire.json) 生成新计划。迁移成功时 `vsw-retain-example` 填新 ID、`vsw-retire-example` 填旧 ID；回退完成且决定释放新资源时互换两者，并交换示例中的保留网段和退役网段。填写两端真实且不同的 CIDR；将相同交换机误填到两个位置时，它无法同时满足两个网段检查。工作流复查双方路由关联和网段，解除待退役交换机的自定义路由表，再请求删除并回读其消失。厂商报告依赖仍占用时，保留失败回执；向具体产品所有方核查，恢复任何仍需服务的路由关联，确认排空后重新计划。

准备和退役使用两份独立计划。当前适配器可独立读取 VPC、交换机和路由等资产，尚未提供第三方工作负载交接回执及所有 ENI 的权威清单，因此网络管理员需要在两份计划之间获得所有者验收记录。
