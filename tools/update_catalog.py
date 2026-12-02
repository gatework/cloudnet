"""Refresh the Chinese operator index and Aliyun RAM mappings from the built CLI."""

import json
import re
import subprocess
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "providers/aliyun"
PRODUCTS = {
    "vpc": "Vpc", "cbn": "Cbn", "cloudfw": "Cloudfw", "alb": "Alb", "nlb": "Nlb",
    "slb": "Slb", "cas": "cas", "cdn": "Cdn", "dcdn": "dcdn", "esa": "ESA",
}


def fetch_product(item):
    product, name = item
    manifest = (ADAPTER / "go.mod").read_text()
    pattern = rf"(github.com/alibabacloud-go/{product}-(\d{{4}})(\d{{2}})(\d{{2}})(?:/v\d+)?)\s+(v\S+)"
    module, year, month, day, release = re.search(pattern, manifest).groups()
    version = f"{year}-{month}-{day}"
    url = f"https://api.aliyun.com/meta/v1/products/{name}/versions/{version}/api-docs.json"
    with urllib.request.urlopen(url, timeout=35) as response:
        document = json.load(response)
    return product, (document, module, release, version, url)


def main():
    binary = ROOT / "bin/cloudnet"
    catalog = json.loads(subprocess.check_output([binary, "capabilities", "--json"]))["result"]
    kinds = defaultdict(list)
    methods = defaultdict(set)
    writes = defaultdict(set)
    for resource in catalog:
        product = resource["product"]
        kinds[product].append(resource)
        methods[product].add(resource["list"])
        for action in resource["actions"] or []:
            methods[action["access"]["product"]].add(action["method"])
            writes[action["access"]["product"]].add(action["method"])
            for read in action.get("additional_readback", []):
                methods[read["product"]].add(read["method"])
    # Include detail and async reads dispatched outside the enumerable kind registry.
    reads = set()
    for source in ADAPTER.glob("*.go"):
        if not source.name.endswith("_test.go"):
            reads.update(re.findall(r'"((?:Get|List|Describe)[A-Z][A-Za-z0-9]+)"', source.read_text()))
    with ThreadPoolExecutor(max_workers=5) as pool:
        products = dict(pool.map(fetch_product, PRODUCTS.items()))
    access = {}
    lines = [
        "# 阿里云日常运维能力清单", "",
        "每行表示一个可独立盘点的资源类型。动作名可以写入变更文件的 `action` 字段。"
        "使用 `cloudnet capabilities 类型 动作 --json` 查看允许输入、原生必填参数、秘密引用、SDK 版本、幂等字段、返回标识、回读和验证记录。"
        "有父资源的类型会自动读取父对象。", "",
        "RAM 映射来自 OpenAPI Explorer。资源级 ARN、条件、关联权限和产品开通要求见对应 API 文档。"
        "执行计划的 `preflight_reads` 还会按账号与地域记录实际读取的接口。", "",
    ]
    for product, resources in kinds.items():
        document, module, release, version, url = products[product]
        name = document["info"]["product"]
        apis = document["apis"]
        selected = methods[product] | reads.intersection(apis)
        mapping = {}
        required = {}
        for method in sorted(selected):
            entry = apis.get(method)
            if entry is None:
                raise ValueError(f"Official metadata is missing {name}.{method}")
            if method in writes[product]:
                names = [p["name"] for p in entry.get("parameters", [])
                         if (p.get("schema") or {}).get("required") is True]
                required[method] = sorted(names)
            actions = entry.get("ramActions") or []
            mapping[method] = sorted({item["ramAction"]["action"] for item in actions})
        access[product] = dict(Product=name, Version=version, SDKModule=module,
                               SDKVersion=release, Methods=mapping, Required=required)
        lines.extend([f"## {name}", "", f"[官方 OpenAPI 元数据]({url})", "",
                      "| 资源类型 | 作用域或父资源 | 读取接口 | 受控操作 |", "| --- | --- | --- | --- |"])
        for resource in resources:
            method = resource["list"]
            scope = resource.get("parent") or ("账号全局" if resource["global"] else "账号／地域")
            actions = "、".join(a["name"] for a in resource["actions"] or []) or "采集、查询"
            link = f"https://api.aliyun.com/api/{name}/{version}/{method}"
            lines.append(f"| `{resource['kind']}` | {scope} | [{method}]({link}) | {actions} |")
        lines.append("")
    (ADAPTER / "access.json").write_text(json.dumps(access, indent=2, sort_keys=True) + "\n")
    (ROOT / "docs/operations.md").write_text("\n".join(lines))


if __name__ == "__main__":
    main()
