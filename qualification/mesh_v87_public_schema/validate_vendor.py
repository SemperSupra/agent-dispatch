#!/usr/bin/env python3
"""Independent standards conformance for public Mesh v8.7 JSON instances.

Generate only synthetic placeholder nodes/interfaces under the vendor's exact
published JSON Schema. No real FRITZ data, addresses, sessions or firmware.
The receipt records source hash, result and limited error diagnostics only.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

from jsonschema import validators
from jsonschema.exceptions import SchemaError

class Refusal(ValueError):
    pass

def synth(schema: dict, field="root", depth=0):
    if depth>30:
        raise Refusal("SYNTH_DEPTH")
    if "const" in schema:
        return schema["const"]
    if isinstance(schema.get("enum"),list) and schema["enum"]:
        return schema["enum"][0]
    choices=schema.get("type", [])
    if isinstance(choices,str):choices=[choices]
    if not choices:
        if isinstance(schema.get("properties"),dict):
            choices=["object"]
        else:
            raise Refusal("SYNTH_UNSUPPORTED_SCHEMA")
    if "object" in choices:
        properties=schema.get("properties",{})
        required=schema.get("required",[])
        if not isinstance(properties,dict) or not isinstance(required,list):
            raise Refusal("SYNTH_INVALID_OBJECT")
        return {p:synth(properties[p],p,depth+1) for p in required if p in properties}
    if "array" in choices:
        return []
    if "string" in choices:
        if "mac" in field.lower():
            return "02:11:22:33:44:55"
        if field in ("value", "ip_address"):
            return "192.0.2.2/24"
        if field=="uid": return "synthetic-snapshot-uid"
        return "synthetic"
    if "integer" in choices or "number" in choices:
        lo=schema.get("minimum",0)
        return max(0,lo) if isinstance(lo,(int,float)) else 0
    if "boolean" in choices: return False
    if "null" in choices: return None
    raise Refusal("SYNTH_UNSUPPORTED_TYPE")

def error_code(error):
    return {
      "validator": str(error.validator)[:36],
      "path": ".".join(str(x) for x in error.absolute_path)[:160],
      "schemaPath": ".".join(str(x) for x in error.absolute_schema_path)[:160],
    }

def evaluate(raw:bytes, revision:str):
    if len(raw)>2*1024*1024 or not raw: raise Refusal("SCHEMA_BYTES")
    vendor=json.loads(raw)
    cls=validators.validator_for(vendor)
    cls.check_schema(vendor)
    checker=cls(vendor)
    digest=hashlib.sha256(raw).hexdigest()
    zero={"schema_version":"8.7","nodes":[]}
    wrong={"schema_version":"8.8","nodes":[]}
    zero_errors=list(checker.iter_errors(zero))
    wrong_errors=list(checker.iter_errors(wrong))
    root=vendor.get("properties",{})
    node_desc=root.get("nodes",{}).get("items",{})
    instance=synth(node_desc,"node")
    instance["uid"]="synthetic-node"
    instance["device_mac_address"]="02:11:22:33:44:55"
    one={"schema_version":"8.7","nodes":[instance]}
    node_errors=list(checker.iter_errors(one))
    iface_result="NOT_ATTEMPTED"
    iface_errors=[]
    link_result="NOT_ATTEMPTED"
    link_errors=[]
    if not node_errors:
        iface_desc=node_desc.get("properties",{}).get("node_interfaces",{}).get("items",{})
        if isinstance(iface_desc,dict):
            ifac=synth(iface_desc,"interface")
            ifac["uid"]="synthetic-interface"
            ifac["type"]="LAN"
            ifac["node_uid"]="synthetic-node"
            with_iface=json.loads(json.dumps(one))
            with_iface["nodes"][0]["node_interfaces"]=[ifac]
            iface_errors=list(checker.iter_errors(with_iface))
            iface_result="PASS" if not iface_errors else "NOT_QUALIFIED"
            if not iface_errors:
                link_desc=iface_desc.get("properties",{}).get("node_links",{}).get("items",{})
                if isinstance(link_desc,dict):
                    link=synth(link_desc,"link")
                    link.update(uid="synthetic-link",type="LAN",state="CONNECTED",
                      node_1_uid="synthetic-node",node_2_uid="synthetic-node",
                      node_interface_1_uid="synthetic-interface",
                      node_interface_2_uid="synthetic-interface")
                    with_iface["nodes"][0]["node_interfaces"][0]["node_links"]=[link]
                    link_errors=list(checker.iter_errors(with_iface))
                    link_result="PASS" if not link_errors else "NOT_QUALIFIED"
    return {
      "schema":"cre.public.mesh-v87-instance-conformance/v1",
      "sourceSha256":digest,"sourceBytes":len(raw),"sourceRevision":revision,
      "vendorDraft":str(vendor.get("$schema","UNKNOWN"))[:120],
      "emptyTopologyAccepted":not zero_errors,
      "wrongVersionRejected":bool(wrong_errors),
      "oneSyntheticNodeAccepted":not node_errors,
      "syntheticInterfaceConformance":iface_result,
      "syntheticLinkConformance":link_result,
      "nonconformingMinimalNode": [error_code(x) for x in node_errors[:5]],
      "nonconformingInterface": [error_code(x) for x in iface_errors[:5]],
      "nonconformingLink": [error_code(x) for x in link_errors[:5]],
      "schemaPassed":not zero_errors and bool(wrong_errors),
      "liveRouterData":False,"extractedVendorSchemaPublished":False,
      "publishedSyntheticNodeData":False,
      "physicalMeshMembershipEstablished":False,"mutationAuthority":"NONE",
      "qualificationScope":"OFFICIAL_SCHEMA_SYNTHETIC_INSTANCE_ONLY",
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original_schema",type=Path)
    p.add_argument("receipt",type=Path)
    p.add_argument("revision")
    args=p.parse_args()
    try:
        result=evaluate(args.original_schema.read_bytes(),args.revision)
    except (OSError,Refusal,ValueError,SchemaError) as exc:
        result={
          "schema":"cre.public.mesh-v87-instance-conformance/v1",
          "schemaPassed":False,
          "failureClass":type(exc).__name__,
          "mutationAuthority":"NONE",
        }
    with args.receipt.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2)
        f.write("\n")
    print("PUBLIC_SCHEMA_INSTANCE_PASS" if result["schemaPassed"]
          else "PUBLIC_SCHEMA_INSTANCE_NOT_QUALIFIED")
    return 0 if result["schemaPassed"] else 2

if __name__=="__main__":
    raise SystemExit(main())
