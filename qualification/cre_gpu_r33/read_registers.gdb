# Read only: attach to the disposable emulator, report explicitly available registers.
# Never write memory/registers, set breakpoints, or read the interrupt ACK register.
python
import gdb,json
names=("pc","sp","cpsr","DAIF","CurrentEL","SPSR_EL1","ELR_EL1","VBAR_EL1","SCR_EL3","HCR_EL2","CNTHCTL_EL2","CNTVOFF_EL2","CNTFRQ_EL0","CNTPCT_EL0","CNTVCT_EL0","CNTP_CTL_EL0","CNTP_CVAL_EL0","CNTV_CTL_EL0","CNTV_CVAL_EL0","CNTHP_CTL_EL2","CNTHP_CVAL_EL2","TPIDR_EL1","SP_EL0")
for t in gdb.selected_inferior().threads():
    try:
        t.switch()
    except Exception:
        continue
    r={}
    for name in names:
        try:
            v=gdb.parse_and_eval("$"+name)
            if v.type.code==gdb.TYPE_CODE_VOID:
                r[name]=None
            else:
                r[name]=hex(int(v)&((1<<64)-1))
        except Exception:
            r[name]=None
    print("CRE_REGISTER_THREAD "+json.dumps({"num":t.num,"ptid":list(t.ptid),"name":t.name,"registers":r},sort_keys=True))
end
