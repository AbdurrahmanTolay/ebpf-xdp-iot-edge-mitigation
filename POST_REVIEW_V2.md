# Post-review V2 correctness branch (not part of the IEEE submission)

This branch contains **proposed** corrections motivated by reviewers of manuscript IoT-77810-2026. The frozen 28-run evidence and submitted code on main have **not** been overwritten.

## Changed packet classification
- TCP: classify only SYN (with optional ECE/CWR), without ACK, FIN, RST, PSH, or URG; require a minimum TCP data offset. TCP fragments are passed.
- ICMP: classify IPv4 ICMP **echo requests** (type 8, code 0), not echo replies or ICMP error/control messages. IPv4 ICMP fragments are passed.
- UDP and controller logic are **unchanged**; controller continues to evaluate one configured source IP.

## Static host-side unit tests
Run on a normal Linux host:
```sh
cc -std=c11 -Wall -Wextra -Werror tests/test_packet_classification.c -o /tmp/test_packet_classification
/tmp/test_packet_classification
```
These tests exercise the shared C predicates, **not XDP hook attachment or real packet forwarding**. They do not validate BPF compilation, verifier acceptance, ICMP PMTUD on the wire, actual policy transitions, or performance. Those require new controlled Raspberry Pi experiments.

## Required before new journal claims
1. Compile and attach XDP on the intended Pi 4 kernel; record compiler/kernel versions and compiled binary SHA-256.
2. Replay real packets for all flag combinations and ICMP types, including malformed/truncated headers and fragmentation.
3. Test PASS/DROP/recovery for echo requests, TCP initial SYN, and preserved ICMP errors in a forwarding topology.
4. Independently capture run-to-commit-to-object hashes and create a **new** experiment registry.
