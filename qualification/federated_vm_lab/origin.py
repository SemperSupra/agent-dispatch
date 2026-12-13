#!/usr/bin/env python3
"""Independent origin availability census. No vendor firmware extraction, execution or publication."""
import json, pathlib, sys, tempfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"federated_device_lab"))
from acquire import acquire

targets=[
    ("repeater-3000","8.25","https://download.avm.de/fritzwlan/fritzrepeater-3000/deutschland/fritz.os/FRITZ.Repeater_3000-08.25.image",23848960),
    ("powerline-1240-ax","275.08.25","https://download.avm.de/fritzpowerline/fritzpowerline-1240-ax/deutschland/fritz.os/FRITZ.Powerline_1240_AX.275.08.25.image",26368000),
    ("powerline-1220-current","3.10.00-8","https://download.avm.de/fritzpowerline/fritzpowerline-1220/deutschland/fritz.os/fritz.powerline_1220_cm9_3_10_00_tr069_8.image",1058642),
    ("powerline-1220-historical","3.0.0.0-7","https://download.avm.de/fritzpowerline/fritzpowerline-1220/deutschland/fritz.os/fritz.powerline_1220_cm9_3_00_00_tr069_7.image",1084206),
]
with tempfile.TemporaryDirectory(prefix="origin-census-") as tmp:
    records=[acquire(t,pathlib.Path(tmp)) for t in targets]
for r in records:
    print("ORIGIN_R64",r["device"],r["version"],r["status"],r.get("observedBytes","UNKNOWN"),r.get("sha256","UNKNOWN"),r.get("container","UNKNOWN"),r.get("httpStatus","NONE"))
passed=all(r["status"]=="ORIGIN_BYTES_SIZE_MATCH_HASHED" for r in records[:3])
historical=records[3]
# A known HTTP 404 is an availability observation, never successful acquisition.
historical_observed=historical["status"]=="ORIGIN_BYTES_SIZE_MATCH_HASHED" or historical.get("httpStatus")==404
result=dict(schema="public.origin-availability-census/v2",records=records,
            currentCandidatesAcquired=passed,historicalAvailabilityObserved=historical_observed,
            historicalAcquired=historical["status"]=="ORIGIN_BYTES_SIZE_MATCH_HASHED",
            persistentCustody=False,signatureVerified=False,vendorPayloadUploaded=False,
            firmwareExecution=False)
pathlib.Path(sys.argv[1]).write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
raise SystemExit(0 if passed and historical_observed else 2)
