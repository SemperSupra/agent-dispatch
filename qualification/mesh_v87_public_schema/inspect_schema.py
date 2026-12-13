#!/usr/bin/env python3
"""Bounded facts-only census of the published AVM/FRITZ Mesh JSON schema.

Independent public-source experiment: no private network, no node addresses,
no firmware, no server credentials, no setting-changing operation, no AVM
source body publication. Output contains only schema field/type fingerprints.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

MAX_SCHEMA_BYTES = 2 * 1024 * 1024
MAX_WALK_NODES = 150000
MAX_DEPTH = 48
INTERESTING = (
    "schema_version", "nodes", "uid", "node_interfaces", "node_links",
    "device_mac_address", "mesh_role", "is_meshed", "ip_addresses",
    "cur_availability_rx", "cur_availability_tx", "11k_friendly",
    "11v_friendly", "steering_enabled", "node_1_uid", "node_2_uid",
    "node_interface_1_uid", "node_interface_2_uid", "type", "state",
    "version", "value", "attributes",
)
REQUIRED = ("schema_version", "nodes", "node_interfaces", "node_links")

class Refusal(ValueError):
    pass


def read_schema(raw: bytes):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_SCHEMA_BYTES:
        raise Refusal("INVALID_SCHEMA_SIZE")
    def unique(items):
        out = {}
        for name, value in items:
            if name in out:
                raise Refusal("DUPLICATE_SCHEMA_KEY")
            out[name] = value
        return out
    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                            parse_constant=lambda s: (_ for _ in ()).throw(Refusal("NONFINITE")))
    except (ValueError, UnicodeError) as err:
        raise Refusal("INVALID_SCHEMA_JSON") from err
    if not isinstance(parsed, dict):
        raise Refusal("SCHEMA_NOT_OBJECT")
    return parsed


def discover_fields(schema):
    fields: dict[str, list[dict]] = {k: [] for k in INTERESTING}
    walked = 0
    stack = [(schema, "$", 0)]
    while stack:
        value, path, depth = stack.pop()
        walked += 1
        if walked > MAX_WALK_NODES or depth > MAX_DEPTH:
            raise Refusal("SCHEMA_TRAVERSAL_BUDGET")
        if isinstance(value, dict):
            properties = value.get("properties")
            if isinstance(properties, dict):
                for name, child in properties.items():
                    if name in fields and isinstance(child, dict) and len(fields[name]) < 8:
                        types = child.get("type")
                        if isinstance(types, str):
                            types = [types]
                        if isinstance(types, list):
                            types = [t for t in types if isinstance(t, str)][:8]
                        else:
                            types = []
                        enums = child.get("enum")
                        if not isinstance(enums, list):
                            enums = []
                        enums = [x for x in enums if isinstance(x, (str, int, bool))
                                 and len(str(x)) <= 32][:16]
                        fields[name].append({
                            "at": path[:160], "type": types, "enum": enums,
                            "hasRef": isinstance(child.get("$ref"), str),
                            "hasItems": isinstance(child.get("items"), dict),
                            "requiredInParent": name in value.get("required", [])
                                if isinstance(value.get("required"), list) else False,
                        })
            for key, child in value.items():
                if isinstance(child, (dict, list)):
                    stack.append((child, path + "/" + str(key), depth + 1))
        elif isinstance(value, list):
            for idx, child in enumerate(value):
                if isinstance(child, (dict, list)):
                    stack.append((child, path + "/" + str(idx), depth + 1))
    return fields, walked


def evaluate(raw: bytes, source_url: str, git_revision: str):
    schema = read_schema(raw)
    fields, walked = discover_fields(schema)
    missing = [x for x in REQUIRED if not fields[x]]
    return {
        "schema": "cre.public.mesh-schema-v87-evidence/v1",
        "qualification": "PASS_PUBLIC_SCHEMA_FIELD_CENSUS" if not missing
                         else "NOT_QUALIFIED_REQUIRED_FIELDS_ABSENT",
        "sourceURL": source_url,
        "sourceSha256": hashlib.sha256(raw).hexdigest(),
        "sourceBytes": len(raw),
        "producerGitRevision": git_revision,
        "publishedSchemaDraft": str(schema.get("$schema", "UNKNOWN"))[:200],
        "publishedSchemaId": str(schema.get("$id", schema.get("id", "UNKNOWN")))[:200],
        "rootFieldNames": sorted(list(schema.get("properties", {}).keys()))[:100]
            if isinstance(schema.get("properties"), dict) else [],
        "fieldDeclarations": fields,
        "walkedSchemaNodes": walked,
        "requiredFieldNamesAbsent": missing,
        "privateSourceCopied": False,
        "originalSchemaUploaded": False,
        "liveTargetAccess": False,
        "vendorMeshMembershipEstablished": False,
        "configurationMutationAuthority": "NONE",
        "scope": "PUBLIC_SCHEMA_FIELD_CENSUS_ONLY",
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path)
    ap.add_argument("receipt", type=Path)
    ap.add_argument("revision")
    args = ap.parse_args()
    source_url = "https://fritz.support/resources/Mesh-Topology_Schema_v8.7.json"
    try:
        outcome = evaluate(args.source.read_bytes(), source_url, args.revision)
    except (Refusal, OSError) as err:
        outcome = {
            "schema": "cre.public.mesh-schema-v87-evidence/v1",
            "qualification": "NOT_QUALIFIED",
            "failureClass": type(err).__name__,
            "scope": "PUBLIC_SCHEMA_FIELD_CENSUS_ONLY",
            "configurationMutationAuthority": "NONE",
        }
    with args.receipt.open("x", encoding="utf-8") as stream:
        json.dump(outcome, stream, indent=2, sort_keys=True, ensure_ascii=False)
        stream.write("\n")
    print(outcome["qualification"])
    return 0 if outcome["qualification"] == "PASS_PUBLIC_SCHEMA_FIELD_CENSUS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
