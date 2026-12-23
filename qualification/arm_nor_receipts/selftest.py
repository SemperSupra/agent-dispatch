"""Synthetic receipt validator controls only."""
import copy
from receipts import validate
expected={"positive":"p","negative":"n"}
row={"mode":"parallel","before":expected,"after":expected,"children":{"positive":{"launch_ns":1,"spawn_return_ns":2,"wait_return_ns":9,"exit_code":0,"serial_sha256":"a"*64},"negative":{"launch_ns":3,"spawn_return_ns":4,"wait_return_ns":10,"exit_code":0,"serial_sha256":"b"*64}},"parallel_poll":{"positive":{"sample_start_ns":5,"sample_end_ns":6,"return_code":None},"negative":{"sample_start_ns":7,"sample_end_ns":8,"return_code":None}}}
assert validate(row,expected)
for name,modify in (("bad backing",lambda x:x.update(after={"positive":"bad","negative":"n"})),("failed child",lambda x:x["children"]["positive"].update(exit_code=1)),("reversed timestamps",lambda x:x["children"]["negative"].update(wait_return_ns=1)),("missing sample",lambda x:x["parallel_poll"].pop("positive")),("poll after wait",lambda x:x["parallel_poll"]["positive"].update(sample_end_ns=11))):
    bad=copy.deepcopy(row);modify(bad)
    try:validate(bad,expected)
    except ValueError:print("REJECT",name)
    else:raise AssertionError(name)
print("PASS synthetic receipt controls")
