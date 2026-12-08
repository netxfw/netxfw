# Netxfw 开发与架构指南：如何定位与使用文档

本指南帮助开发人员与系统维护人员在本仓库 `docs/` 目录中快速定位系统架构、核心流程与 Go 源码实现。

---

## 一、 文档分工

| 文档 | 覆盖内容 |
| :--- | :--- |
| [10-01_architecture.md](10-appendix/10-01_architecture.md) | DDD 分层、六边形接口、数据通路细粒度分包与 BPF Map 结构定义 |
| [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md) | 系统整体架构、数据包处理流程、配置热重载流程、组件交互图、BPF Map 结构与目录结构 |
| [10-03_packet_filter_flow.md](10-appendix/10-03_packet_filter_flow.md) | 内核态 XDP 过滤的 8 个逻辑阶段（Phase 0-7） |
| [10-04_summary_packet_filter.md](10-appendix/10-04_summary_packet_filter.md) | 数据包过滤流程速查摘要 |
| [03-01_cli.md](03-quick-start/03-01_cli.md) | CLI 命令手册与调用图 |
| [09-03_api_reference.md](09-api-reference/09-03_api_reference.md) | REST API 参考 |

---

## 二、 核心流程索引

### 2.1 数据面与控制面的启动、配置热重载
* 设计说明：[10-01_architecture.md](10-appendix/10-01_architecture.md) 的架构层次与数据通路分包章节。
* 流程图示：[10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md) 的「系统整体架构」与「配置热重载流程」。
* 代码入口：`cmd/netxfwagent`、`cmd/netxfwdp`、`internal/daemon/`、`internal/datapath/xdp/backend/`。
* 热重载机制：用户空间 `ConfigCache` 在容量变化或增量重载时，通过 `Migrator` 完成 Map 数据迭代复制与 Link 更新，实现无缝原子替换。

### 2.2 网卡挂载与卸载（Attach/Detach）
* 静态图示：[10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md) 的「系统整体架构」与「组件交互图」。
* 实现：[lifecycle_xdp.go](../internal/datapath/xdp/backend/lifecycle_xdp.go)：
  1. **原子热更新**：通过 `link.LoadPinnedLink` 检测现有 Link，调用 `Update` 热替换字节码。
  2. **多模式后备挂载**：依次尝试 `Offload`（硬件卸载）→ `Native`（驱动模式）→ `Generic`（通用模式），并调用 `Pin` 持久化。
  3. **TC 挂载**：调用 `link.AttachTCX` 将 `TcEgress` 程序挂载到 egress 方向，支持出站连接跟踪。

### 2.3 安全策略规则同步（Sync）
* 组件交互见 [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md) 的「组件交互图」。
* 以 `PortModule` 为例（[port.go](../internal/daemon/engine/port.go)）：
  1. **拉取**：调用 `m.rule.List` 从活跃 BPF Map 中拉取旧规则。
  2. **计算差值并清理**：与期望配置计算差集，调用 `m.rule.RemoveIPPortRule` 删除冗余映射。
  3. **同步写入**：遍历最新策略集，调用 `m.rule.AddIPPortRule` 将新规则写入内核。

---

## 三、 内核态数据包过滤流程

* [10-03_packet_filter_flow.md](10-appendix/10-03_packet_filter_flow.md) 详细描述 XDP 钩子（`xdp_firewall`）处理数据包时的 **8 个逻辑阶段**（Phase 0-7：Bogon 过滤、白名单放行、动态/静态黑名单匹配、IP 限速、连接跟踪、IP+Port 精细化控制及默认策略）。
* [10-04_summary_packet_filter.md](10-appendix/10-04_summary_packet_filter.md) 提供同一流程的速查摘要。
* 内核态入口：[netxfw.bpf.c](../bpf/netxfw.bpf.c)。
* 用户态同步：全局缓存（如 `cached_default_deny`）的初始化与按采样周期更新，以及 `lock_list`、`whitelist`、`ip_port_rules` 等 BPF Map 的增量更新机制，见 [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md)。

---

## 四、 映射与索引对照表

| 业务/系统流程 | docs/ 对应文档章节 | 核心 Go 源码 / 实现位置 |
| :--- | :--- | :--- |
| **系统分层架构 (DDD)** | [10-01_architecture.md:L125-198](10-appendix/10-01_architecture.md#L125-L198) | 整个 `internal/` 目录结构划分 |
| **数据面启动与 eBPF 加载** | [10-01_architecture.md:L200-215](10-appendix/10-01_architecture.md#L200-L215)、[10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md) | [xdp_manager.go](../internal/datapath/xdp/backend/xdp_manager.go) |
| **网卡接口挂载 (XDP/TC)** | [10-02_architecture_diagrams.md:L63-69](10-appendix/10-02_architecture_diagrams.md#L63-L69) | [lifecycle_xdp.go](../internal/datapath/xdp/backend/lifecycle_xdp.go) |
| **规则下发与 Map 同步** | [10-02_architecture_diagrams.md:L232-306](10-appendix/10-02_architecture_diagrams.md#L232-L306) | [port.go](../internal/daemon/engine/port.go) |
| **数据包过滤核心逻辑** | [10-03_packet_filter_flow.md](10-appendix/10-03_packet_filter_flow.md) & [10-04_summary_packet_filter.md](10-appendix/10-04_summary_packet_filter.md) | [netxfw.bpf.c](../bpf/netxfw.bpf.c)（内核态过滤入口） |

---

## 五、 总结建议

> [!TIP]
> **什么时候阅读系统设计架构文档？**
> 修改业务逻辑、添加扩展模块或调整基础配置参数时，优先阅读 [10-01_architecture.md](10-appendix/10-01_architecture.md)，确保修改符合 DDD 与六边形架构分层。

> [!IMPORTANT]
> **什么时候阅读动态流程图？**
> 优化 eBPF 资源加载、排查网卡挂载异常、或调试规则增量下发性能时，优先阅读 [10-02_architecture_diagrams.md](10-appendix/10-02_architecture_diagrams.md)，并结合其中的组件交互图跳转到对应源码。
