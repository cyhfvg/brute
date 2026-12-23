# brute 文档索引

本文档是 `brute` 项目文档的总入口。阅读约定为「索引式 / 渐进式」：先读本索引了解文档结构与待办，再按需打开对应专题文档，避免一次加载全部内容。

## 文档

| 文档 | 说明 |
| ---- | ---- |
| [README.md](../README.md) | 英文用户手册：安装、协议、全局选项、MCP 与用法示例 |
| [README.zh-CN.md](../README.zh-CN.md) | 中文用户手册（与英文版同步） |
| [development.md](development.md) | 开发过程说明：协议实现细节、认证/错误分类、调度、凭据库、代理、局域网 Gitea CI 与 Release CI 等 |
| [MCP.example.md](MCP.example.md) | MCP 工具与自然语言提问对照示例 |
| [refactor.md](refactor.md) | 改进与新功能 backlog（按 P0/P1/P2/P3 优先级排序，重构唯一待办来源） |
| [TODO.md](TODO.md) | 手动标记TODO（待办来源） |

## Backlog / 未决项

待办事项的权威来源是 [refactor.md](refactor.md)，按 `P0`（高价值低成本）、`P1`（高价值中成本）、`P2`（长期/受依赖阻塞）、`P3`（工程与质量）分级。

> 新增文档时请先在本索引登记入口，再在对应专题文档内展开细节；删除文档时同步更新本索引。
