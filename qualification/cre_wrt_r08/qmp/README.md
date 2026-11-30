# R08 QMP sensor/actuator experiment

Actual public QEMU ARM process, no kernel, no flash, no physical NIC, no RF. QMP available only on a disposable Unix-domain socket. The harness observes the QMP greeting and actual state transitions `paused → running → paused`, including an invalid command negative control. All findings report exact QEMU version/arguments, state and response events. A green QMP result qualifies a **real generic QEMU control interface**, not the CRE's native runtime integration or a Marvell device model.

IMPORTANT: QMP is inherently privileged and does not implement CRE's least-authority policy. Production CRE must enforce its own policy membrane ahead of any QMP action, expose only enumerated safe commands, bind per-session Unix sockets, and audit every request/receipt. This experiment does **not** claim arbitrary QMP commands are safe.
