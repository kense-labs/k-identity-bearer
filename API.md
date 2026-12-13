# 访问令牌提取接口草案

建议导入名为 `identity_bearer`。以下为讨论用伪签名，未承诺 K ABI。

```text
parse_token(input, options) -> Result
bearer_diagnostic(error) -> Diagnostic
```

| 契约 | 含义 |
| --- | --- |
| 输入 | 身份声明与本地策略，首个夹具使用「为访问令牌提取构造最小有效身份声明与本地策略，调用 parse_token。对照组覆盖有效身份、缺失字段和过期记录」 |
| 成功 | 返回授权结果及原因，可按[验收用例](ACCEPTANCE.md)复核 |
| 失败 | 保留错误分类和出错上下文。未知主体默认不获授权 |
| 生命周期 | 调用方持有输入。跨调用保存的数据须显式复制或转移所有权 |

## Kubernetes Bootstrap Token 接口

对照上游 `k8s.io/cluster-bootstrap/token/{api,util}`：

- `bootstrap_id_valid`、`bootstrap_secret_valid`、`bootstrap_token_parse`：校验并解析 `[a-z0-9]{6}.[a-z0-9]{16}` 格式令牌，失败不修改输出。
- `bootstrap_token_generate`：使用 `os::random_bytes` 与拒绝采样无偏生成 6+16 令牌。
- `bootstrap_secret_name`：返回 `bootstrap-token-<id>`。
- `bootstrap_group_valid`、`bootstrap_groups_valid`：强制所有附加组以 `system:bootstrappers:` 为前缀且无重复（拒绝 `system:masters` 等越权组）。
- `bootstrap_authenticate`：按单值 Bearer 头、恒定字节异或比较、`usage-bootstrap-authentication` 标志、有效期和附加组前缀约束鉴权，成功才写入 `system:bootstrap:<id>` 与组列表。
