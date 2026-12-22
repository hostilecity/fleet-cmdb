#!/usr/bin/env python3
"""The config fact manifest as the server publishes it (GET /api/v1/manifest/config), for scripts/vm-test.sh.

    test-config-manifest.py CMDB_CONFIG_DIR HOST PATH SUITE COMPONENT

Reads fact_manifest.yml and baselines/ in CMDB_CONFIG_DIR as ConfigManifest does, and adds one vendor
repository to the allow-list of every distribution: the test's own. Needs python3-yaml.
"""
import json
import os
import sys

import yaml

config, host, path, suite, component = sys.argv[1:]
DEFAULTS = {"string": {"max_length": 256}, "integer": {"minimum": -(2**53) + 1, "maximum": 2**53 - 1},
            "string_list": {"max_items": 200, "item_max_length": 256, "ordered": False}}


def read(name):
    with open(os.path.join(config, name)) as f:
        return yaml.safe_load(f)


repositories = {}
for name in sorted(os.listdir(os.path.join(config, "baselines"))):
    baseline = read(os.path.join("baselines", name))
    repositories.setdefault(baseline["distribution"], []).extend(
        {key: value for key, value in entry.items() if key != "name"} for entry in baseline["apt"]["vendor_repositories"])
for allowed in repositories.values():
    allowed.append({"host": host, "path": path, "suite": suite, "components": [component]})

manifest = read("fact_manifest.yml")
facts = [{"key": "file:" + f["path"], "type": "file_attributes", "since": f["since"], "description": f["description"]}
         for f in manifest["files"]]
facts += [{"key": "service:" + s["unit"], "type": "service_state", "since": s["since"], "description": "A systemd unit."}
          for s in manifest["services"]]
for fact in manifest["facts"]:
    fact = {**DEFAULTS.get(fact["type"], {}), **{key: value for key, value in fact.items() if key != "example"}}
    if "repositories" in fact:
        fact["repositories"] = repositories
    facts.append(fact)
json.dump({"schema_version": 1, "manifest_version": manifest["manifest_version"],
           "facts": sorted(facts, key=lambda f: f["key"])}, sys.stdout)
