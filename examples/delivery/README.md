# 公网证书轮换与边缘迁移

这些模板使用虚构的账号 ID、站点、域名、证书及指纹。通过 `cloudnet workflow plan --file <模板>` 审阅步骤，用工作流摘要执行 `workflow apply`，用 `workflow status` 检查回执，用 `workflow resume` 继续等待中的核验。涉及生产流量与计费的变更应在实际账号明确输入、变更窗口和负责人后执行。

## 轮换边缘证书

`rotate-edge-certificate.yaml` 将 PEM 证书链及对应私钥从环境引用导入 CAS，用同账号和同证书库地域签发的资源 ID 更新 CDN 域名，再以业务域名做真实 SNI 握手并与新叶证书的 SHA-256 对照。DCDN 用 `dcdn-domain`。准备环境变量时保留 PEM 换行；只把新证书的公开指纹写进模板。旧证书需保留至其他消费方逐一换绑、回读并完成回退观察窗。因绑定或握手异常需要回退时，用先前记录的旧 CertId、CertRegion 重新运行绑定步骤，并核对旧叶指纹。

## CDN 与 DCDN 迁移到 ESA

两个 `migrate-*-to-esa.yaml` 模板分别控制来源产品。示例采用同一账号中已激活、已购买套餐的 CNAME 接入 ESA 站点。站点管理员提供真实 SiteId、ESA 分配的 CNAME 和证书库地域。域名管理员控制公网权威 DNS。源站管理员提供入口地址、监听协议、端口、回源 Host/SNI、源站证书链和健康响应。记录业务域名、原 CNAME、TTL、ALB/CLB/外部源站标识、原缓存及安全配置和基线观测窗口。

先核实当前资源包是否允许来源域名与目标站点并存。出现域名互斥或所有权验证时，由双方账号持有人办理阿里云的站点接入、验证或迁移流程。将执行脚本的账号 ID与上述实际归属分别核实，跨账号场景需在新账户准备可用证书并替换对应步骤的账号。

示例创建代理记录、按域名设置 HTTPS 回源 Host 与 SNI，并绑定已有 CAS 证书。在修改权威 DNS 前，用真实分配的目标入口进行带原域名 SNI 的握手验证，同时对代表性 URL 在目标入口验证应用内容、协议和缓存响应。逐项人工映射源站优先级、动态/静态策略、缓存键与 TTL、条件规则优先级、回源鉴权、WAF/ACL、限流与自定义头。遇到 ESA 无等价行为的规则，由业务负责人书面接受替代配置或延后迁移。保存源端配置及可回切的 DNS 记录。迁移模板中的 DNS 核验步骤会等待外部 DNS 管理员切换，它只读取当前递归解析器返回的最终规范名称。如 ESA 分配的 CNAME 自身还有后续 CNAME，请使用已核验的最终目标。

切换后一并比较跨地区 DNS、终端证书、真实页面、4xx/5xx、回源状态、带宽与缓存命中率。单次 DNS 或 TLS 核验只能说明该观测点的情况。先留出业务要求的观测窗口，再允许执行停止源服务步骤。想保留明确的人工窗口，可以在计划前把 `stop-source` 移到单独的工作流，保留同一 DNS 与 TLS 核验。出现异常时先恢复旧服务，再由权威 DNS 管理员恢复原记录，核实旧入口的真实流量。源资源删除需要在独立变更中确认源已停用、DNS 已迁移或撤销以及保留窗口已结束。

## 共享阿里云签发的证书

`share-certificate.yaml` 使用源账号申请共享，使用接收账号各自通过 STS 校验的凭证查询同地域证书库，核对新增可见证书的叶证书 SHA-256。两个账号须属于同一实名认证主体且位于相同站点，资格由阿里云审核。源账号保有管理权，接收方用当地证书 ID 绑定产品；接收方 ID 可能不同于源证书 ID。可接受使用权的范围、人员与产品由双方负责人确认。私钥无需在两个配置间传递。跨站点、上传/同步证书与再次共享的限制见[阿里云证书共享说明](https://help.aliyun.com/zh/ssl-certificate/upload-an-ssl-certificate)。

## CLB 七层迁入 ALB，四层迁入 NLB

`migrate-clb-https-to-alb.yaml` 使用现有专用 ALB HTTPS 监听和服务器组，按请求域名与路径转发。`migrate-clb-tcp-to-nlb.yaml` 使用现有 NLB TCP 监听及其已绑定服务器组，后端继续处理 TLS。示例各含一个服务器成员。将所有成员、权重、探测协议及端口按实际业务扩展后再计划；如果成员已加入目标组，改用成员读回检查。两份模板均把公网 DNS 切换留给域名管理员，等待目标入口及服务端指纹可见，旧监听保留至回退窗口结束。

| 来源信息 | ALB 七层迁移 | NLB 四层迁移 |
|---|---|---|
| CLB 地址、VPC、vSwitch、内外网属性 | 确认目标跨区子网、地址族、带宽、回源网络和已分配 DNS 名 | 确认各可用区地址、业务白名单、客户端源地址与回包路径 |
| 默认/虚拟/主备组、端口、权重 | 创建等效 ALB 服务器组，核实健康探测、会话保持、慢启动与后端协议 | 用 TCP/UDP 服务器组复核调度、健检、跨区转发、连接排空和源 IP 保留，单独处理主备切换语义 |
| 域名、URL、默认后端 | 按 CLB 实际主机/路径匹配重建 ALB 优先级和默认动作，抽查匹配、未匹配、同级冲突与重定向 | HTTP 规则保留在应用或上游七层入口 |
| CLB `ServerCertificateId`、域名扩展、CA | ALB 默认和 SNI 使用本账号可用的 CAS 完整标识。逐域名核对 SAN/指纹。CLB 本地证书 ID 不能填入 ALB | TCP/UDP 透传继续由应用提供证书。另行设计 TCPSSL 卸载时，用 `nlb-listener` 的 `set-default-certificate` / `add-sni-certificate` 和 CAS 标识，并明确下游协议与信任边界 |
| 客户端双向认证 | 若源监听启用 mTLS，示例中的单向认证检查须改为 `set-client-trust`（`CaEnabled: true`，`CaCertificates: [{CertificateId: <目标CA标识>}]`）。验证信任客户端成功、无证书及不可信客户端失败 | TCP 透传的客户端认证由后端完成。TCPSSL 监听的 `set-client-trust` 接受 `CaEnabled` 与 `CaCertificateIds`，需要独立检查目标 CA 及正/负客户端握手 |

目标健康门只在阿里云明确给出每个组的健康检查已启用、异常成员列表，并且异常总数为零时通过。关闭健康检查、缺失字段或权限不足时，运维人员应先补齐探测证据。DNS 对比使用当前递归解析器的最终规范名称。直接使用 CLB IP 的客户端、来源为 A 记录的业务以及 UDP/非 TLS 协议需要分别安排地址迁移、协议级业务拨测和客户端配合。公网证书核验不能证明 mTLS 客户端鉴别或业务请求成功。

切换前用原业务 Host/SNI 直连目标地址对代表路径和长连接抽测。记录各入口当前基线、监听、证书、DNS TTL 与回退地址。切换后在代表性网络检查错误率、请求延迟、目标成员健康、连接数及原入口流量。异常时把权威 DNS 或上游流量权重恢复到旧入口，保留新实例排查。旧监听与旧组在确认长连接排空、所有调用方已切换且保留窗结束后单独退役，删除前复核同一 CLB 上的其他业务。

## 任务回读与验收边界

| 变更 | 控制面回读 | 业务侧证据 |
|---|---|---|
| ALB/NLB/CLB 监听启停、默认或扩展证书、客户端信任 | 监听状态、已关联证书 ID/角色、CA 开关及 CA 列表；CLB 区分域名扩展和默认监听 | 每个域名以实际 SNI 测试，mTLS 另用可信/不可信客户端 |
| ALB/NLB 成员、健康检查、ALB 转发策略 | 通过原任务 ID 查询结果，核对成员及端口权重、健康配置、规则条件或动作 | 使用监听健康证据和业务请求观察到正常响应 |
| CLB 后端组、默认成员与路由规则 | 读取当前所属监听或组的实际成员与规则；替换时同时核对旧成员消失、保留成员和新属性 | 观察真实流量、原会话及回退路径 |
| CAS 申请、吊销、共享和部署任务 | 申请到达订单及域名验证阶段；吊销查证书状态；共享由接收方比对公开 SHA-256；部署计划按联系人 ID、证书 ID、资源 ID 核对，另查 worker 的执行/回滚状态 | CA 审核与 DCV 由业务方完成；终端拿到新证书和实际信任链需独立核验 |
| CDN/DCDN 启停、回源、配置、证书 | 读取域名状态、目标源列表、白名单配置值、HTTPS 开关和 CAS ID/地域或上传证书的公开指纹 | 业务 Host/SNI 访问源站和边缘分别验证，查命中率与 HTTP 状态；边缘只返不透明公钥时需核对终端指纹 |
| CDN/DCDN/ESA 刷新与预热 | 比对服务返回的任务 ID 及输入 URL/对象摘要，逐个等完成状态；提交前按产品检查可查的配额 | 回源日志、样本 URL 响应头与响应内容用于确认缓存效果 |
| ESA 站点、代理、源池、缓存和回源规则、证书 | 站点登记和激活各自核验，代理记录读数据与源类型；按站点/原生子 ID 查池与规则；证书用 CAS 标识或公开指纹核验；免费证书申请等待各域名的新签发证据 | NS/CNAME 在权威 DNS 处实施，复杂表达式、鉴权、流量覆盖和人工迁移阶段由各业务所有者核验 |

私钥、联系人个人信息与签名 URL 无需作为核验输出。缺少可见的目标资源、权限、终端探测或完整配置时，保留待核验结果，并排查缺失证据。计划和回执中的资源或请求 ID 可用于与阿里云支持交叉核对。

## CAS 公网证书续签和已购订阅签发

先从证书仓库地域（如 `cn-hangzhou`）定位旧证书和所有绑定端点，记录现有证书 ID、指纹、到期时间和回退目标。V1 资源包的操作对象为订单号，V2 订阅的操作对象为 `InstanceId`，最终部署使用签发证书的 `CertificateId`。准备、提交和部署分别产生回执。

### V1 使用已购资源包续签

对 `certificate-order` 的原订单执行 `renew-package-order`，请求参数为空。预检从 `ListUserCertificateOrder` 核对原订单为 `cpack/WILLEXPIRED`，从 `DescribeCertificateState` 确认已签发，并对原订单的 `ProductCode` 调用 `DescribePackageState` 验证已购额度有余量。历史购买订单、配额读取失败及额度不足都会阻止提交。成功调用 `RenewCertificateOrderForPackageRequest` 可能消耗已有资源包额度；回执保存新的 `OrderId`，只有按此 ID 读到对应的资源包订单后才确认续签订单创建。

新订单通常先处于 `PAYED`（待申请）。根据该订单的申请要求在 CAS 完成提交及域名验证；查询 `certificate-validation`、订单状态与签发后的 `CertificateId`。旧订单的已签发状态不能确认新证书已颁发。模板未开放 V1 付费购买订单、资源包采购或订阅续费支付。[阿里云 V1 续订接口](https://help.aliyun.com/zh/ssl-certificate/developer-reference/api-cas-2020-04-07-renewcertificateorderforpackagerequest)

### V2 在已购实例上准备并提交证书申请

下例为 `workflow plan --file` 的输入。替换账号、仓库地域和实例 ID。使用已有联系人的 ID，若实例已配置联系人，可以省略 `ContactIdList`。选择 `GenerateCsrMethod=upload` 时，将 CSR 通过 `Csr: env:CAS_PUBLIC_CSR` 引用传入；默认 `online` 由 CAS 创建 CSR。填写和提交均以实例现有订阅权益为前提；平台检查付费实例、有效期和申请状态，并拒绝重复提交正在审核的申请。

[已购订阅签发工作流](apply-certificate-subscription.yaml)

`prepare-application` 调用 `UpdateInstance`，并从同一实例的详情逐项核对请求配置。`apply-certificate` 调用 `ApplyCertificate`，原生响应只返回请求号。需人工完成 DNS 或 HTTP 验证时，运行以下采集命令查看域名、验证类型、记录名和公开申请进度；验证值交由该证书的 CAS/DNS 所有方从授权界面取得。

```sh
cloudnet --account 1111111111111111 --region cn-hangzhou sync --kind certificate-instance,certificate-instance-detail,certificate
cloudnet workflow status WORKFLOW_ID
cloudnet workflow resume WORKFLOW_ID
```

`resume` 按原实例回读 `GetInstanceDetail`，核对本次提交后的申请和颁发记录，或者晚于提交时间的新证书有效期起点，再用 CAS 证书列表核对新证书 ID 所属实例。CA 审核中、只看到旧证书、授权不足或无法区分新旧签发时，回执继续等待。实例详情的 `issued` 关系连接到签发证书；以新证书 ID 发起单独部署，核对各端点绑定、SNI 及线上指纹。续签期间保留旧部署以备回退。签发路径仅调用已购权益的证书申请接口，订阅延期和增购额度由独立计费流程办理。[UpdateInstance](https://help.aliyun.com/zh/ssl-certificate/developer-reference/api-cas-2020-04-07-updateinstance) · [ApplyCertificate](https://help.aliyun.com/zh/ssl-certificate/developer-reference/api-cas-2020-04-07-applycertificate)

## ESA 测试环境、生产升级与回滚

通过 `esa-version-management` 查看 `GetSite` 返回的 `VersionManagement`。站点已购买支持版本管理的套餐时，可以用 `enable` 启用；阿里云创建版本 0 和默认生产环境。`esa-version` 记录配置版本、父版本、线上状态及使用环境。`esa-environment` 记录当前/前一版本、原生优先级和默认环境标识。`esa-version-cache-rule` 和 `esa-version-origin-rule` 用 `站点ID/版本号/规则ID` 区分同站点不同版本。环境名使用 API 的真实返回值，生产环境可通过 `IsDefault` 识别。[版本管理说明](https://help.aliyun.com/zh/edge-security-acceleration/esa/user-guide/version-management-overview/)

先将 `stage-esa-version.yaml` 中的站点、开发环境名称、测试域名及规则改为实际值。模板克隆现有版本，在副本中创建测试缓存规则，并将新版本部署到第一测试环境。用满足该环境流量筛选器的请求，验证实际缓存行为、源站日志、响应内容和未匹配请求；控制面确认版本已部署与真实业务验证分别记录。`create-environment` 可以用简单域名或路径规则创建测试环境，与指定的相邻环境并列排序。复杂筛选器在台账中保留摘要。

完成测试后，独立审阅 `promote-esa-version.yaml`。核实来源环境和下一环境的真实名称、排序与候选版本号。`promote` 把来源环境的版本升级到相邻的下一环境，要求填写目标环境的 `SiteVersion` 核验值。生产之前还有灰度环境时，逐级升级并验证。`rollback-esa-version.yaml` 以当前生产环境为目标，期望版本填写实测 `PreSiteVersion`。每次发布或回退后，均回读 `ListEnvironments` 的目的环境版本与 `ListVersions` 的就绪状态。执行前再次核对原生顺序和版本，其他运维主体改变拓扑时需重新规划。[环境升级 API](https://www.alibabacloud.com/help/en/edge-security-acceleration/esa/api-esa-2024-09-10-upgradeenvironmentversion) [环境回滚 API](https://help.aliyun.com/zh/edge-security-acceleration/esa/api-esa-2024-09-10-rollbackenvironmentversion)

## 尚未接入的 CDN/DCDN 域名归属验证

`cloudnet edge ownership challenge image.example.com --account <账号> --product cdn` 读取该账号申请接入域名的公开挑战值。在产品指定主域的权威 DNS 发布 `verification` TXT 记录，或由源站管理员在主域网站根目录放置 `/verification.html`。多个层级及公共后缀场景以产品给出的主域为准。DNS 或文件可见后执行 `cloudnet edge ownership verify image.example.com --account <账号> --product cdn --method dnsCheck`；文件验证使用 `fileCheck`，存量全站加速使用 `--product dcdn`。两条命令均可在添加域名前执行。核验通过后，由独立的 `create` 变更添加加速域名。标准 CDN 的验证响应带回挑战内容时状态为 `unconfirmed`，DCDN 依据其独立验证 API 的成功或错误响应判断。[CDN 原生验证约定](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-verifydomainowner) [DCDN 原生验证约定](https://help.aliyun.com/zh/edge-security-acceleration/dcdn/developer-reference/api-dcdn-2018-01-15-verifydcdndomainowner)
