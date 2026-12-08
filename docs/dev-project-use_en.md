# Netxfw Development & Architecture Guide: How to Locate and Use Documentation

This guide helps developers and system maintainers quickly locate the system architecture, core flows, and Go source implementations in the repository's `docs/` directory.

---

## 1. Documentation Map

| Document | Coverage |
| :--- | :--- |
| [10-01_architecture.md](10-appendix/10-01_architecture.md) | DDD layering, hexagonal interfaces, fine-grained data path packages, and BPF Map structure definitions |
| [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md) | System overview, packet processing flow, hot reload flow, component interaction, BPF Map structure, and directory layout |
| [10-03_packet_filter_flow.md](10-appendix/10-03_packet_filter_flow.md) | The 8 logical phases (Phase 0-7) of kernel-space XDP filtering |
| [10-04_summary_packet_filter.md](10-appendix/10-04_summary_packet_filter.md) | Quick-reference summary of the packet filter flow |
| [03-01_cli.md](03-quick-start/03-01_cli.md) | CLI command manual and call graphs |
| [09-03_api_reference.md](09-api-reference/09-03_api_reference.md) | REST API reference |

---

## 2. Core Flow Index

### 2.1 Dataplane and Control Plane Startup, Hot Reload
* Design details: the architecture layers and data path package sections of [10-01_architecture.md](10-appendix/10-01_architecture.md).
* Flow diagrams: "System Architecture Overview" and "Hot Reload Flow" in [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md).
* Code entry points: `cmd/netxfwagent`, `cmd/netxfwdp`, `internal/daemon/`, `internal/datapath/xdp/backend/`.
* Hot reload: userspace `ConfigCache` uses `Migrator` to iteratively copy Map data and update Links during capacity changes or incremental reloads, achieving seamless atomic replacement.

### 2.2 Network Interface Attach/Detach
* Static diagrams: "System Architecture Overview" and "Component Interaction" in [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md).
* Implementation: [lifecycle_xdp.go](../internal/datapath/xdp/backend/lifecycle_xdp.go):
  1. **Atomic hot update**: detect an existing Link via `link.LoadPinnedLink`, then call `Update` to hot-replace bytecode.
  2. **Multi-mode fallback attachment**: try `Offload` (hardware offload) → `Native` (driver mode) → `Generic` (generic mode), then call `Pin` for persistence.
  3. **TC attachment**: call `link.AttachTCX` to attach `TcEgress` to the egress direction for outbound connection tracking.

### 2.3 Security Policy Rule Sync
* Component interaction: "Component Interaction" in [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md).
* Using `PortModule` as an example ([port.go](../internal/daemon/engine/port.go)):
  1. **Fetch**: call `m.rule.List` to pull existing rules from the active BPF Map.
  2. **Diff and clean**: compute the diff against the desired configuration and call `m.rule.RemoveIPPortRule` to remove redundant mappings.
  3. **Sync write**: iterate over the latest policy set and call `m.rule.AddIPPortRule` to write new rules to the kernel.

---

## 3. Kernel-Space Packet Filter Flow

* [10-03_packet_filter_flow.md](10-appendix/10-03_packet_filter_flow.md) details the **8 logical phases** (Phase 0-7) of the XDP hook (`xdp_firewall`) processing packets: Bogon filtering, whitelist passthrough, dynamic/static blacklist matching, IP rate limiting, connection tracking, IP+Port granular control, and default policy.
* [10-04_summary_packet_filter.md](10-appendix/10-04_summary_packet_filter.md) provides a quick-reference summary of the same flow.
* Kernel entry: [netxfw.bpf.c](../bpf/netxfw.bpf.c).
* Userspace sync: initialization and sampling-based updates of global caches (e.g. `cached_default_deny`), and incremental update mechanisms for BPF Maps such as `lock_list`, `whitelist`, and `ip_port_rules`, are described in [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md).

---

## 4. Mapping & Index Reference Table

| Business/System Flow | docs/ Document Section | Core Go Source / Implementation |
| :--- | :--- | :--- |
| **System Layered Architecture (DDD)** | [10-01_architecture.md:L125-198](10-appendix/10-01_architecture.md#L125-L198) | Entire `internal/` directory structure |
| **Dataplane Startup & eBPF Loading** | [10-01_architecture.md:L200-215](10-appendix/10-01_architecture.md#L200-L215), [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md) | [xdp_manager.go](../internal/datapath/xdp/backend/xdp_manager.go) |
| **Network Interface Attachment (XDP/TC)** | [10-02_architecture_diagrams.md:L63-69](10-appendix/10-02_architecture_diagrams.md#L63-L69) | [lifecycle_xdp.go](../internal/datapath/xdp/backend/lifecycle_xdp.go) |
| **Rule Deployment & Map Sync** | [10-02_architecture_diagrams.md:L232-306](10-appendix/10-02_architecture_diagrams.md#L232-L306) | [port.go](../internal/daemon/engine/port.go) |
| **Packet Filter Core Logic** | [10-03_packet_filter_flow.md](10-appendix/10-03_packet_filter_flow.md) & [10-04_summary_packet_filter.md](10-appendix/10-04_summary_packet_filter.md) | [netxfw.bpf.c](../bpf/netxfw.bpf.c) (kernel filter entry) |

---

## 5. Summary & Recommendations

> [!TIP]
> **When should you read the system design architecture documentation?**
> When modifying business logic, adding extension modules, or adjusting basic configuration parameters, prioritize [10-01_architecture.md](10-appendix/10-01_architecture.md) to ensure changes comply with DDD and hexagonal architecture layering.

> [!IMPORTANT]
> **When should you read the dynamic flow diagrams?**
> When optimizing eBPF resource loading, troubleshooting network interface attachment issues, or debugging incremental rule deployment performance, prioritize [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md) and use its component interaction diagrams to navigate to the corresponding source code.
