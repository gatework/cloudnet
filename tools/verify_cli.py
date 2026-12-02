"""Run operator workflows against the built binary, a temporary DB and synthetic evidence."""

import argparse
import csv
import io
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "bin/cloudnet"
FIXTURE = ROOT / "examples/offline/snapshot.json"


def verify(work):
    db = work / "state.db"
    config = work / "profiles.json"
    accounts = {"hz": ("1111111111111111", "cn-hangzhou"),
                "sh": ("2222222222222222", "cn-shanghai")}
    profiles = {alias: dict(account=uid, regions=[region], certificate_regions=[region],
                            access_key_env="CLOUDNET_ABSENT_AK", secret_key_env="CLOUDNET_ABSENT_SK")
                for alias, (uid, region) in accounts.items()}
    config.write_text(json.dumps({"accounts": profiles}))
    env = {"PATH": os.defpath, "HOME": str(work), "XDG_CONFIG_HOME": str(work / "config"),
           "XDG_STATE_HOME": str(work / "state")}
    invocations = 0

    def run(*args, status=0, machine=True, database=db):
        nonlocal invocations
        cmd = [BINARY, "--db", database, "--config", config]
        if machine:
            cmd.append("--json")
        p = subprocess.run([*cmd, *args], cwd=work, env=env, text=True,
                           capture_output=True, timeout=35)
        invocations += 1
        if p.returncode != status:
            raise AssertionError(f"{args}: expected {status}, got {p.returncode}: {p.stderr}")
        if machine and p.stdout:
            document = json.loads(p.stdout)
            assert document["schema"].startswith("cloudnet.") and document["generated"]
            return document
        return p.stdout

    def result(*args, **kwargs):
        return run(*args, **kwargs)["result"]

    # Catalog and invalid operations must also work before the first sync.
    profile, = result("--offline", "--region", "cn-shanghai", "account", "list")
    assert profile["alias"] == "sh" and profile["account"] == accounts["sh"][0]
    assert "CLOUDNET_ABSENT" not in json.dumps(profile)
    assert run("account", "check", status=2) == ""
    catalog = result("capabilities")
    assert {"vpc", "cbn", "cloudfw", "alb", "nlb", "slb", "cas", "cdn", "dcdn", "esa"} <= {
        kind["product"] for kind in catalog}
    assert len(catalog) == len({kind["kind"] for kind in catalog})
    assert {c["product"] for c in result("capabilities", "--product", "cdn")} == {"cdn"}
    action = result("capabilities", "vswitch", "create")
    assert action["method"] == "CreateVSwitch"
    assert {"VpcId", "ZoneId"} <= set(action["access"]["required_parameters"])
    table = run("capabilities", machine=False)
    assert "PRODUCT" in table and "vpc" in table and "sdk_contract_test" not in table
    for args in [("bad-command",), ("ledger", "bad-command"), ("capabilities", "typo"),
                 ("capabilities", "vpc", "typo"), ("sync", "--account="),
                 ("--account", "hz", "snapshot", "list"), ("sync", "--kind", "typo"),
                 ("sync", "--product", "cdn", "--kind", "vpc"),
                 ("sync", "--account", "hz", "--region", "cn-shanghai", "--kind", "vpc"),
                 ("path", "--live", "--from-vpc", "v", "--from", "10.0.1.2",
                  "--to", "10.0.2.3", "--protocol", "bogus"),
                 ("ledger", "show", "hz//vpc/example", "--live")]:
        assert run(*args, status=2) == ""
    assert not db.exists()

    ref = dict(provider="aliyun", account=accounts["hz"][0], region="cn-hangzhou",
               kind="vswitch", id="new-subnet")
    intent = work / "change.json"
    def validate(params, status):
        intent.write_text(json.dumps(dict(target=ref, action="create", parameters=params)))
        return run("change", "validate", "--file", intent, "--offline", status=status)

    validate({"CidrBlock": "10.1.0.0/24"}, 2)
    assert validate({"CidrBlock": "10.1.0.0/24", "VpcId": "vpc-demo", "ZoneId": "cn-hangzhou-h"},
                    0)["result"]["valid"]
    # Representative product actions whose SDK fields used to be unreachable.
    for protocol in ("http", "https"):
        port = 80 if protocol == "http" else 443
        target = dict(ref, kind="clb-listener", id=f"lb-demo/{protocol.upper()}/{port}")
        params = dict(LoadBalancerId="lb-demo", ListenerPort=port, Bandwidth=-1, BackendServerPort=8080)
        if protocol == "https":
            params["ServerCertificateId"] = "cert-demo"
        intent.write_text(json.dumps(dict(target=target, action=f"create-{protocol}", parameters=params)))
        assert run("change", "validate", "--file", intent, status=2) == ""
        params["HealthCheck"] = "off"
        intent.write_text(json.dumps(dict(target=target, action=f"create-{protocol}", parameters=params)))
        assert result("change", "validate", "--file", intent)["valid"]
    for kind, resource, action, params, required in [
            ("esa-record", "42", "update", {"Ttl": 300}, {"Data": {"Value": "old.example.test"}}),
            ("esa-environment", "101/dev", "set-filter", {"Rule": "true"}, {"ReadOnly": False})]:
        target = dict(provider="aliyun", account=ref["account"], kind=kind, id=resource)
        intent.write_text(json.dumps(dict(target=target, action=action, parameters=params)))
        assert run("change", "validate", "--file", intent, status=2) == ""
        intent.write_text(json.dumps(dict(target=target, action=action, parameters=params | required)))
        assert result("change", "validate", "--file", intent)["valid"]
    for file in sorted([*(ROOT / "examples/network").glob("*.json"),
                        *(ROOT / "examples/delivery").glob("*.yaml")]):
        assert result("workflow", "validate", "--file", file, "--offline")["valid"]
    assert not db.exists()

    snap = json.loads(FIXTURE.read_text())
    snap_id = snap["id"]
    uid, region = accounts["hz"]
    assert result("snapshot", "import", FIXTURE)["id"] == snap_id
    assert len(result("ledger", "list")) == len(snap["resources"])
    assert len(result("--account", "hz", "--region", "global", "ledger", "list",
                      "--kind", "cdn-domain")) == 1
    issue = run("--snapshot", snap_id, "check", status=3)
    assert len(issue["result"]) == 5 and issue["freshness"]["snapshot_id"] == snap_id
    report = result("--snapshot", snap_id, "path", "--from-vpc", "vpc-hub", "--from", "10.10.1.8",
                    "--to", "10.20.1.9", "--protocol", "tcp", "--port", "443")
    assert report["verdict"] == "routing-configured"
    edge = result("--account", uid, "edge", "trace", "--domain", "static.example.test",
                  "--path", "/assets/main.js?signature=private-marker")
    assert "private-marker" not in json.dumps(edge) and "alb-shop" in json.dumps(edge)

    # Both exported representations must be valid import inputs, including integer IDs.
    exact_id = 9223372036854775807
    precision = work / "precision.json"
    snap["id"] = "round-trip"
    snap["resources"][0].setdefault("fields", {})["external_number"] = exact_id
    precision.write_text(json.dumps(snap))
    result("snapshot", "import", precision)
    copied_db = work / "copy.db"
    exported = run("snapshot", "show", snap["id"])
    bad = work / "wrong.json"
    bad.write_text(json.dumps({"schema": "cloudnet.ledger.export.v1", "result": snap}))
    assert run("snapshot", "import", bad, database=copied_db, status=2) == ""
    assert not copied_db.exists()
    for name, document in [("export.json", json.dumps(exported)),
                           ("export.yaml", run("snapshot", "show", snap["id"], machine=False))]:
        assert str(exact_id) in document
        path = work / name
        path.write_text(document)
        result("snapshot", "import", path, database=copied_db)
    assert result("snapshot", "show", snap["id"], database=copied_db) == exported["result"]

    # No credentials: only the selected account/region must have a failed read.
    sync = result("--region", "cn-shanghai", "sync", "--kind", "vpc", status=1)
    row, = sync["coverage"]
    assert (row["account"], row["region"], row["kind"], row["status"]) == (
        accounts["sh"][0], "cn-shanghai", "vpc", "failed")
    live = run("--live", "--account", "hz", "--region", region, "ledger", "list",
               "--kind", "vpc", status=1)
    gap, = live["freshness"]["incomplete_scopes"]
    assert live["freshness"]["snapshot_id"] and gap["account"] == uid and gap["kind"] == "vpc"
    cloud_global = result("--account", "hz", "--region", "global", "sync", "--kind", "cdn-domain", status=1)
    assert all(not c.get("region") for c in cloud_global["coverage"])

    # Keep spreadsheet export and database backup usable after a partial refresh.
    rows = csv.DictReader(io.StringIO(run("--snapshot", snap_id, "ledger", "export",
                                          "-o", "csv", machine=False)))
    assert len(list(rows)) == 48
    empty_scope = run("ledger", "list", "--region", "global", "--account", "hz", "--kind", "vpc")
    assert empty_scope["result"] == []
    backup = work / "backup.db"
    result("state", "backup", backup)
    restored = work / "restored.db"
    result("state", "restore", backup, database=restored)
    assert result("snapshot", "show", snap["id"], database=restored) == exported["result"]
    print(f"{invocations} CLI invocations passed in an isolated workspace")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="?", default=BINARY)
    BINARY = parser.parse_args().binary.resolve()
    with TemporaryDirectory(prefix="cloudnet-cli-") as directory:
        verify(Path(directory))
