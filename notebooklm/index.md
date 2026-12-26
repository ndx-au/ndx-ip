---
okf_version: "0.2"
---

# Overview

* [ndx-ip Manual](../docs/index.md) - Architecture, deployment modes, tutorials, and reference guides for the ndx-ip sovereign IPv6 overlay.

# Guide

* [Getting started](../docs/getting-started.md) - Install Go 1.27.5, provision your first sovereign network with ndxctl, and run the Mode 0 proving demo.
* [Embedded overlay tutorial](../docs/embedded-overlay-tutorial.md) - Embed ndx-ip inside Go applications and multi-instance NDX Sentinel meshes using pure-Go WireGuard and hybrid TLS 1.3.
* [NAT relay tutorial](../docs/nat-relay-tutorial.md) - Connect outbound-only peers behind firewalls using ndx-relay over hybrid TLS 1.3 WebSockets and HybridBind.
* [Directory HA and DNS tutorial](../docs/directory-ha-dns-tutorial.md) - Deploy Mode 1 standalone and Mode 2 Raft ndx-ipd clusters with live ZoneDelta streams and *.ndx.internal DNS.
* [Broker isolation tutorial](../docs/broker-isolation-tutorial.md) - Isolate WireGuard and TLS private keys in ndx-netd for privilege-separated Go services, containers, and non-Go runtimes.

# Playbook

* [Security and recovery playbook](../docs/security-recovery-playbook.md) - Operate 2-of-3 root recovery, live peer revocation, clone quarantine response, and forward-only rollback safely.
* [External Qualification Drills](../docs/qualification-drills.md) - Operator runbook for executing separate-UID broker isolation, multi-host NAT relay traversal, and native OpenBSD/FreeBSD/macOS qualification drills.

# Reference

* [API and CLI reference](../docs/api-reference.md) - Reference for ndx-ip Go packages, protocol wire kinds, error codes, trust pins, and CLI commands.

# Decision

* [Relay authentication and endpoint identity](../docs/decisions/0001-relay-bind.md)
* [Directory publication and recovery](../docs/decisions/0002-directory-publication.md)
* [Strict post-quantum WireGuard transport (PQ_STRICT)](../docs/decisions/0003-pq-strict-transport.md)
* [Compacted authority checkpoints and dynamic `ndx-ipd` operations](../docs/decisions/0004-compacted-checkpoints-and-dynamic-directory.md)

# Generated

* [ndx-ip Documentation](ndx-ip.md) - Hierarchical concatenation of the ndx-ip manual and ADRs for NotebookLM.
