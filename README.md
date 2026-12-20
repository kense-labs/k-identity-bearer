# k-identity-bearer

K0486 · 访问令牌提取 · **v0.2.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按 RFC 6750 解析单个 Authorization 值，要求调用方提供全部未合并的字段，令牌上限 16384 字节。提取成功不授予身份。可另用本地可信 SHA-256 指纹表检查唯一主体、有效区间和撤销。新增 Kubernetes cluster-bootstrap 令牌（[a-z0-9]{6}.[a-z0-9]{16}）解析、无偏随机生成、Secret 命名、system:bootstrappers: 附加组前缀强制及带用途与有效期的鉴权。仅适用于高熵令牌，未提供 TLS、JWT 验签、远程内省或编译器恒定时间保证。

## 架构与安装

根门面 [`identity_bearer.k`](identity_bearer.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import identity_bearer;`：

```sh
k add kense-labs/k-identity-bearer --version "^0.2.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](identity_bearer.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：保留原 256 项 Bearer 头、有效区间、授权表与头数量组合；新增 64 项 Bootstrap Token 解析与命名组合、64 项附加组前缀与防越权组合及 64 项 Bootstrap 鉴权状态组合，共 448 项。真实 kube-apiserver 引导令牌联测另行记录。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
