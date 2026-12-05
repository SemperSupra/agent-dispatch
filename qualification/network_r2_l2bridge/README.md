# R2 — genuine Linux kernel L2 path with *synthetic* participants

This public-safe RDTE test runs in a **disposable GitHub-hosted Ubuntu VM**. It creates three isolated Linux network namespaces: a synthetic upstream gateway/DHCP server, a bridge-only AP node with two veth ports and one Linux bridge, and a synthetic client that obtains an address over DHCP.

It uses the actual kernel bridge and veth dataplane, BusyBox DHCP client, dnsmasq server and ICMP. A reversible veth link disconnection MUST interrupt ICMP and re-enabling it MUST restore connectivity. The AP namespace has no routed address or IPv4 forwarding. DHCP and ICMP use RFC 2544 benchmarking addresses, not a real household network.

This does **not** exercise real WRT3200 chipset/radio/driver firmware, FRITZ!OS or its Mesh enrollment, hardware Roaming 802.11k/v/r or physical RF. The test **cannot** qualify any real-device capability, interface semantics, upstream project activation or native FRITZ!Mesh membership.

Security: public standalone shell fixtures only; no private repository checkout, secrets, operator network, proprietary binaries, real router, outbound private endpoints or persistent hosted resources. Scripts clean namespaces and processes on exit. Public runner packages from Ubuntu repositories only.

This is an independent kernel dataplane proving primitive that may later be reused by the product when **both** upstream gates are met in the owning private DLE; no new coordination or product claim is conferred by a green CI run.
