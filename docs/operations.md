# 阿里云日常运维能力清单

每行表示一个可独立盘点的资源类型。动作名可以写入变更文件的 `action` 字段。使用 `cloudnet capabilities 类型 动作 --json` 查看允许输入、原生必填参数、秘密引用、SDK 版本、幂等字段、返回标识、回读和验证记录。有父资源的类型会自动读取父对象。

RAM 映射来自 OpenAPI Explorer。资源级 ARN、条件、关联权限和产品开通要求见对应 API 文档。执行计划的 `preflight_reads` 还会按账号与地域记录实际读取的接口。

## Vpc

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/Vpc/versions/2016-04-28/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `vpc` | 账号／地域 | [DescribeVpcs](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeVpcs) | create、update、delete、add-cidr、remove-cidr、grant-cen、revoke-cen |
| `vswitch` | 账号／地域 | [DescribeVSwitches](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeVSwitches) | create、update、delete |
| `route-table` | 账号／地域 | [DescribeRouteTableList](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeRouteTableList) | create、update、delete、associate、disassociate |
| `route-entry` | route-table | [DescribeRouteEntryList](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeRouteEntryList) | create、update、change-next-hop、delete |
| `eip` | 账号／地域 | [DescribeEipAddresses](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeEipAddresses) | create、update、associate、disassociate、release |
| `nat-gateway` | 账号／地域 | [DescribeNatGateways](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeNatGateways) | create、update、delete、precheck-firewall |
| `snat-rule` | nat-gateway | [DescribeSnatTableEntries](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeSnatTableEntries) | create、update、delete |
| `dnat-rule` | nat-gateway | [DescribeForwardTableEntries](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeForwardTableEntries) | create、update、delete |
| `nat-ip` | nat-gateway | [ListNatIps](https://api.aliyun.com/api/Vpc/2016-04-28/ListNatIps) | create、update、delete |
| `nat-ip-cidr` | nat-gateway | [ListNatIpCidrs](https://api.aliyun.com/api/Vpc/2016-04-28/ListNatIpCidrs) | create、update、delete |
| `vpc-cen-grant` | vpc | [DescribeGrantRulesToCen](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeGrantRulesToCen) | 采集、查询 |
| `network-acl` | 账号／地域 | [DescribeNetworkAcls](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeNetworkAcls) | 采集、查询 |
| `vpn-gateway` | 账号／地域 | [DescribeVpnGateways](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeVpnGateways) | 采集、查询 |
| `vbr` | 账号／地域 | [DescribeVirtualBorderRouters](https://api.aliyun.com/api/Vpc/2016-04-28/DescribeVirtualBorderRouters) | 采集、查询 |

## Cbn

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/Cbn/versions/2017-09-12/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `cen` | 账号全局 | [DescribeCens](https://api.aliyun.com/api/Cbn/2017-09-12/DescribeCens) | create、update、delete |
| `transit-router` | 账号／地域 | [ListTransitRouters](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouters) | create、update、delete |
| `tr-vpc-attachment` | transit-router | [ListTransitRouterVpcAttachments](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouterVpcAttachments) | create、update、change-zones、delete |
| `tr-peer-attachment` | transit-router | [ListTransitRouterPeerAttachments](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouterPeerAttachments) | create、update、delete |
| `tr-route-table` | transit-router | [ListTransitRouterRouteTables](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouterRouteTables) | create、update、delete、associate、replace-association、disassociate、enable-propagation、disable-propagation |
| `tr-route-entry` | tr-route-table | [ListTransitRouterRouteEntries](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouterRouteEntries) | create、update、delete |
| `tr-association` | tr-route-table | [ListTransitRouterRouteTableAssociations](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouterRouteTableAssociations) | 采集、查询 |
| `tr-propagation` | tr-route-table | [ListTransitRouterRouteTablePropagations](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouterRouteTablePropagations) | 采集、查询 |
| `cen-route-policy` | cen | [DescribeCenRouteMaps](https://api.aliyun.com/api/Cbn/2017-09-12/DescribeCenRouteMaps) | create、update、delete |
| `cen-vpc-grant` | cen | [DescribeGrantRulesToCen](https://api.aliyun.com/api/Cbn/2017-09-12/DescribeGrantRulesToCen) | 采集、查询 |
| `basic-cen-route` | transit-router | [DescribeCenRegionDomainRouteEntries](https://api.aliyun.com/api/Cbn/2017-09-12/DescribeCenRegionDomainRouteEntries) | 采集、查询 |
| `tr-vbr-attachment` | transit-router | [ListTransitRouterVbrAttachments](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouterVbrAttachments) | 采集、查询 |
| `tr-vpn-attachment` | transit-router | [ListTransitRouterVpnAttachments](https://api.aliyun.com/api/Cbn/2017-09-12/ListTransitRouterVpnAttachments) | 采集、查询 |

## Cloudfw

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/Cloudfw/versions/2017-12-07/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `internet-firewall-asset` | 账号／地域 | [DescribeAssetList](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeAssetList) | enable、disable |
| `nat-firewall` | 账号／地域 | [DescribeNatFirewallList](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeNatFirewallList) | create、update、switch、delete |
| `vpc-firewall` | 账号／地域 | [DescribeTrFirewallsV2List](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeTrFirewallsV2List) | create、update、delete |
| `vpc-firewall-diversion` | vpc-firewall | [DescribeTrFirewallV2RoutePolicyList](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeTrFirewallV2RoutePolicyList) | create、update、delete |
| `basic-cen-firewall` | 账号／地域 | [DescribeVpcFirewallCenList](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeVpcFirewallCenList) | create、update、switch、delete |
| `firewall-address-book` | 账号全局 | [DescribeAddressBook](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeAddressBook) | create、update、change-addresses、delete |
| `nat-firewall-policy-group` | 账号全局 | [DescribeNatFirewallAclGroupList](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeNatFirewallAclGroupList) | 采集、查询 |
| `vpc-firewall-policy-group` | 账号全局 | [DescribeVpcFirewallAclGroupList](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeVpcFirewallAclGroupList) | 采集、查询 |
| `internet-firewall-rule` | 账号全局 | [DescribeControlPolicy](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeControlPolicy) | create、update、reorder、delete |
| `nat-firewall-rule` | nat-firewall-policy-group | [DescribeNatFirewallControlPolicy](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeNatFirewallControlPolicy) | create、update、reorder、delete |
| `vpc-firewall-rule` | vpc-firewall-policy-group | [DescribeVpcFirewallControlPolicy](https://api.aliyun.com/api/Cloudfw/2017-12-07/DescribeVpcFirewallControlPolicy) | create、update、reorder、delete |

## Alb

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/Alb/versions/2020-06-16/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `alb` | 账号／地域 | [ListLoadBalancers](https://api.aliyun.com/api/Alb/2020-06-16/ListLoadBalancers) | create、update、delete |
| `alb-listener` | 账号／地域 | [ListListeners](https://api.aliyun.com/api/Alb/2020-06-16/ListListeners) | create、update、start、stop、delete、set-default-certificate、set-client-trust、add-sni-certificate、remove-sni-certificate |
| `alb-server-group` | 账号／地域 | [ListServerGroups](https://api.aliyun.com/api/Alb/2020-06-16/ListServerGroups) | create、update、set-health-check、add-members、remove-members、update-members、delete |
| `alb-member` | alb-server-group | [ListServerGroupServers](https://api.aliyun.com/api/Alb/2020-06-16/ListServerGroupServers) | 采集、查询 |
| `alb-certificate-binding` | alb-listener | [ListListenerCertificates](https://api.aliyun.com/api/Alb/2020-06-16/ListListenerCertificates) | 采集、查询 |
| `alb-listener-health` | alb-listener | [GetListenerHealthStatus](https://api.aliyun.com/api/Alb/2020-06-16/GetListenerHealthStatus) | 采集、查询 |
| `alb-client-trust` | alb-listener | [GetListenerAttribute](https://api.aliyun.com/api/Alb/2020-06-16/GetListenerAttribute) | 采集、查询 |
| `alb-rule` | 账号／地域 | [ListRules](https://api.aliyun.com/api/Alb/2020-06-16/ListRules) | create、update、set-forwarding、delete |

## Nlb

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/Nlb/versions/2022-04-30/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `nlb` | 账号／地域 | [ListLoadBalancers](https://api.aliyun.com/api/Nlb/2022-04-30/ListLoadBalancers) | create、update、delete |
| `nlb-listener` | 账号／地域 | [ListListeners](https://api.aliyun.com/api/Nlb/2022-04-30/ListListeners) | create、update、start、stop、delete、set-default-certificate、set-client-trust、add-sni-certificate、remove-sni-certificate |
| `nlb-server-group` | 账号／地域 | [ListServerGroups](https://api.aliyun.com/api/Nlb/2022-04-30/ListServerGroups) | create、update、set-health-check、add-members、remove-members、update-members、delete |
| `nlb-member` | nlb-server-group | [ListServerGroupServers](https://api.aliyun.com/api/Nlb/2022-04-30/ListServerGroupServers) | 采集、查询 |
| `nlb-certificate-binding` | nlb-listener | [ListListenerCertificates](https://api.aliyun.com/api/Nlb/2022-04-30/ListListenerCertificates) | 采集、查询 |
| `nlb-listener-health` | nlb-listener | [GetListenerHealthStatus](https://api.aliyun.com/api/Nlb/2022-04-30/GetListenerHealthStatus) | 采集、查询 |
| `nlb-client-trust` | nlb-listener | [GetListenerAttribute](https://api.aliyun.com/api/Nlb/2022-04-30/GetListenerAttribute) | 采集、查询 |

## Slb

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/Slb/versions/2014-05-15/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `clb` | 账号／地域 | [DescribeLoadBalancers](https://api.aliyun.com/api/Slb/2014-05-15/DescribeLoadBalancers) | create、update、add-default-members、update-default-members、remove-default-members、delete |
| `clb-listener` | 账号／地域 | [DescribeLoadBalancerListeners](https://api.aliyun.com/api/Slb/2014-05-15/DescribeLoadBalancerListeners) | create-http、update-http、create-https、update-https、create-tcp、update-tcp、create-udp、update-udp、start、stop、delete、set-default-certificate、set-client-trust、create-rules |
| `clb-sni-binding` | clb-listener | [DescribeDomainExtensions](https://api.aliyun.com/api/Slb/2014-05-15/DescribeDomainExtensions) | create、update、delete |
| `clb-rule` | clb-listener | [DescribeRules](https://api.aliyun.com/api/Slb/2014-05-15/DescribeRules) | update、delete |
| `clb-server-group` | clb | [DescribeVServerGroups](https://api.aliyun.com/api/Slb/2014-05-15/DescribeVServerGroups) | create、update、add-members、replace-members、remove-members、delete |
| `clb-primary-backup-group` | clb | [DescribeMasterSlaveServerGroups](https://api.aliyun.com/api/Slb/2014-05-15/DescribeMasterSlaveServerGroups) | create、delete |
| `clb-group-member` | clb-server-group | [DescribeVServerGroupAttribute](https://api.aliyun.com/api/Slb/2014-05-15/DescribeVServerGroupAttribute) | 采集、查询 |
| `clb-default-member` | clb | [DescribeLoadBalancerAttribute](https://api.aliyun.com/api/Slb/2014-05-15/DescribeLoadBalancerAttribute) | 采集、查询 |
| `clb-member-health` | clb | [DescribeHealthStatus](https://api.aliyun.com/api/Slb/2014-05-15/DescribeHealthStatus) | 采集、查询 |
| `clb-server-certificate` | 账号／地域 | [DescribeServerCertificates](https://api.aliyun.com/api/Slb/2014-05-15/DescribeServerCertificates) | upload、update、delete |
| `clb-ca-certificate` | 账号／地域 | [DescribeCACertificates](https://api.aliyun.com/api/Slb/2014-05-15/DescribeCACertificates) | upload、update、delete |
| `clb-primary-backup-member` | clb-primary-backup-group | [DescribeMasterSlaveServerGroupAttribute](https://api.aliyun.com/api/Slb/2014-05-15/DescribeMasterSlaveServerGroupAttribute) | 采集、查询 |

## cas

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/cas/versions/2020-04-07/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `certificate` | 账号／地域 | [ListCertificates](https://api.aliyun.com/api/cas/2020-04-07/ListCertificates) | import、delete、revoke、share |
| `certificate-order` | 账号／地域 | [ListUserCertificateOrder](https://api.aliyun.com/api/cas/2020-04-07/ListUserCertificateOrder) | request、renew-package-order、cancel-request |
| `certificate-validation` | certificate-order | [DescribeCertificateState](https://api.aliyun.com/api/cas/2020-04-07/DescribeCertificateState) | 采集、查询 |
| `certificate-csr` | 账号／地域 | [ListCsr](https://api.aliyun.com/api/cas/2020-04-07/ListCsr) | upload、delete |
| `certificate-instance` | 账号／地域 | [ListInstances](https://api.aliyun.com/api/cas/2020-04-07/ListInstances) | prepare-application、apply-certificate |
| `certificate-instance-detail` | certificate-instance | [GetInstanceDetail](https://api.aliyun.com/api/cas/2020-04-07/GetInstanceDetail) | 采集、查询 |
| `certificate-deployment` | 账号／地域 | [ListDeploymentJob](https://api.aliyun.com/api/cas/2020-04-07/ListDeploymentJob) | create、update、set-status、rollback、delete |
| `certificate-deployment-target` | certificate-deployment | [ListDeploymentJobResource](https://api.aliyun.com/api/cas/2020-04-07/ListDeploymentJobResource) | 采集、查询 |
| `certificate-deployment-worker` | certificate-deployment | [ListWorkerResource](https://api.aliyun.com/api/cas/2020-04-07/ListWorkerResource) | 采集、查询 |

## Cdn

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/Cdn/versions/2018-05-10/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `cdn-domain` | 账号全局 | [DescribeUserDomains](https://api.aliyun.com/api/Cdn/2018-05-10/DescribeUserDomains) | create、update-origins、start、stop、delete、configure、remove-config、set-certificate、purge、preload |
| `cdn-config` | cdn-domain | [DescribeCdnDomainConfigs](https://api.aliyun.com/api/Cdn/2018-05-10/DescribeCdnDomainConfigs) | 采集、查询 |
| `cdn-certificate-binding` | cdn-domain | [DescribeDomainCertificateInfo](https://api.aliyun.com/api/Cdn/2018-05-10/DescribeDomainCertificateInfo) | 采集、查询 |
| `cdn-cache-task` | cdn-domain | [DescribeRefreshTasks](https://api.aliyun.com/api/Cdn/2018-05-10/DescribeRefreshTasks) | 采集、查询 |
| `cdn-cache-quota` | 账号全局 | [DescribeRefreshQuota](https://api.aliyun.com/api/Cdn/2018-05-10/DescribeRefreshQuota) | 采集、查询 |
| `cdn-bandwidth` | cdn-domain | [DescribeDomainBpsData](https://api.aliyun.com/api/Cdn/2018-05-10/DescribeDomainBpsData) | 采集、查询 |
| `cdn-hit-rate` | cdn-domain | [DescribeDomainHitRateData](https://api.aliyun.com/api/Cdn/2018-05-10/DescribeDomainHitRateData) | 采集、查询 |
| `cdn-http-status` | cdn-domain | [DescribeDomainHttpCodeData](https://api.aliyun.com/api/Cdn/2018-05-10/DescribeDomainHttpCodeData) | 采集、查询 |

## dcdn

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/dcdn/versions/2018-01-15/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `dcdn-domain` | 账号全局 | [DescribeDcdnUserDomains](https://api.aliyun.com/api/dcdn/2018-01-15/DescribeDcdnUserDomains) | create、update-origins、start、stop、delete、configure、remove-config、set-certificate、purge、preload |
| `dcdn-config` | dcdn-domain | [DescribeDcdnDomainConfigs](https://api.aliyun.com/api/dcdn/2018-01-15/DescribeDcdnDomainConfigs) | 采集、查询 |
| `dcdn-certificate-binding` | dcdn-domain | [DescribeDcdnDomainCertificateInfo](https://api.aliyun.com/api/dcdn/2018-01-15/DescribeDcdnDomainCertificateInfo) | 采集、查询 |
| `dcdn-cache-task` | dcdn-domain | [DescribeDcdnRefreshTasks](https://api.aliyun.com/api/dcdn/2018-01-15/DescribeDcdnRefreshTasks) | 采集、查询 |
| `dcdn-cache-quota` | 账号全局 | [DescribeDcdnRefreshQuota](https://api.aliyun.com/api/dcdn/2018-01-15/DescribeDcdnRefreshQuota) | 采集、查询 |
| `dcdn-bandwidth` | dcdn-domain | [DescribeDcdnDomainBpsData](https://api.aliyun.com/api/dcdn/2018-01-15/DescribeDcdnDomainBpsData) | 采集、查询 |
| `dcdn-hit-rate` | dcdn-domain | [DescribeDcdnDomainHitRateData](https://api.aliyun.com/api/dcdn/2018-01-15/DescribeDcdnDomainHitRateData) | 采集、查询 |
| `dcdn-http-status` | dcdn-domain | [DescribeDcdnDomainHttpCodeData](https://api.aliyun.com/api/dcdn/2018-01-15/DescribeDcdnDomainHttpCodeData) | 采集、查询 |

## ESA

[官方 OpenAPI 元数据](https://api.aliyun.com/meta/v1/products/ESA/versions/2024-09-10/api-docs.json)

| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |
| --- | --- | --- | --- |
| `esa-site` | 账号全局 | [ListSites](https://api.aliyun.com/api/ESA/2024-09-10/ListSites) | create、update、verify、pause-proxy、stop、recover、delete、purge、preload、create-origin-pool、create-cache-rule、create-origin-rule、install-certificate、apply-free-certificate |
| `esa-record` | esa-site | [ListRecords](https://api.aliyun.com/api/ESA/2024-09-10/ListRecords) | create、update、set-origin、delete |
| `esa-origin-pool` | esa-site | [ListOriginPools](https://api.aliyun.com/api/ESA/2024-09-10/ListOriginPools) | update、delete |
| `esa-certificate` | esa-site | [ListCertificates](https://api.aliyun.com/api/ESA/2024-09-10/ListCertificates) | rotate、delete |
| `esa-cache-rule` | esa-site | [ListCacheRules](https://api.aliyun.com/api/ESA/2024-09-10/ListCacheRules) | update、reorder、delete |
| `esa-origin-rule` | esa-site | [ListOriginRules](https://api.aliyun.com/api/ESA/2024-09-10/ListOriginRules) | update、reorder、delete |
| `esa-purge-task` | esa-site | [DescribePurgeTasks](https://api.aliyun.com/api/ESA/2024-09-10/DescribePurgeTasks) | 采集、查询 |
| `esa-preload-task` | esa-site | [DescribePreloadTasks](https://api.aliyun.com/api/ESA/2024-09-10/DescribePreloadTasks) | 采集、查询 |
| `esa-traffic` | esa-site | [DescribeSiteTimeSeriesData](https://api.aliyun.com/api/ESA/2024-09-10/DescribeSiteTimeSeriesData) | 采集、查询 |
| `esa-version-management` | esa-site | [GetSite](https://api.aliyun.com/api/ESA/2024-09-10/GetSite) | enable、create-environment |
| `esa-version` | esa-version-management | [ListVersions](https://api.aliyun.com/api/ESA/2024-09-10/ListVersions) | clone、update-description、delete、create-cache-rule、create-origin-rule |
| `esa-environment` | esa-version-management | [ListEnvironments](https://api.aliyun.com/api/ESA/2024-09-10/ListEnvironments) | set-filter、set-version、promote、rollback、delete |
| `esa-version-cache-rule` | esa-version | [ListCacheRules](https://api.aliyun.com/api/ESA/2024-09-10/ListCacheRules) | update、reorder、delete |
| `esa-version-origin-rule` | esa-version | [ListOriginRules](https://api.aliyun.com/api/ESA/2024-09-10/ListOriginRules) | update、reorder、delete |
