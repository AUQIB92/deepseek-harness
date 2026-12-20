---
description: "ctx.credentials 的 PQC 凭据保险库提供方：ML-KEM-1024 混合封装、ML-DSA-65 签名头、AES-256-GCM 记录，默认锁定。"
kind: "package-reference"
---

# @deepseek-ai/dsh-credentials-vault

[English](README.md) | 中文

## 概述

`dsh-credentials-vault` 是一个后量子凭据存储，以 `ctx.credentials` 接口替代明文本地文件实现该能力。保险库以通行短语创建，初始锁定，空闲时自动锁定，锁定时将主密钥清零。主密钥既被 scrypt 通行短语 KEK 封装，也被 ML-KEM-1024 + X25519 混合封装（HKDF-SHA384 组合器）独立封装；解锁须先验证两种封装以及头部的 ML-DSA-65 签名，之后才可读取任何机密。凭据值与记录是 `vault_pqc` 存储域中的 AES-256-GCM 信封（每条独立 DEK），每个操作都会向 SHA-256 哈希链审计日志追加记录（`verifyAudit`）。

## 目录

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)
- [Dev Note](#dev-note)

-----

<a id="use-this-package"></a>
## Use this package

以本提供方替代 `@deepseek-ai/dsh-credentials-local`（同一组合中 `credentials` 服务仅一份），并置于带存储后端的组合中：

```yaml
- name: '@deepseek-ai/dsh-credentials-vault'
  config:
    autoLockMinutes: 15
    scryptN: 32768
```

| 字段 | 默认值 | 含义 |
|---|---|---|
| `autoLockMinutes` | `15` | 解锁后保险库空闲多少分钟自动锁定；`0` 表示禁用自动锁定 |
| `scryptN` | `32768` | 新保险库的 scrypt CPU/内存成本参数（2 的幂，最小 1024） |
| `bootstrapKeyPath` | _（未设置）_ | 启动机器密钥文件的绝对路径（首次使用时以 `0600` 创建）；未设置则禁用启动层 |
| `bootstrapScopes` | 主机内部作用域 | 保险库锁定时由启动层服务的记录作用域 |

### 生命周期

```ts
await ctx.credentials.create('correct horse battery')   // once per profile; leaves the vault unlocked
await ctx.credentials.set(credentialRef('MY_API_KEY'), 'sk-…')
await ctx.credentials.lock()
await ctx.credentials.unlock('correct horse battery')
const status = ctx.credentials.status()                  // no secret material, safe for UIs
const audit = ctx.credentials.verifyAudit()              // hash-chain verdict
await ctx.credentials.changePassphrase(oldPass, newPass) // re-wraps master + identity keys
```

创建要求运行时支持 ML-KEM 封装（基于 OpenSSL 3.5 或更新版本的 Node）；否则以 `VAULT_PQC_UNAVAILABLE` 大声失败——不存在静默的纯对称降级。锁定时，`resolve` 与 `readRecord` 对保险库所持条目抛出 `VAULT_LOCKED`；而 `describe`、`describeRecord` 与 `listRecords` 仍可从信封元数据回答（记录类型明文存储，值从不如此）。保险库未持有的引用回退到启动环境层，与本地存储的分层方式一致。错误通行短语以 `VAULT_WRONG_PASSPHRASE` 失败；被篡改的头部通过 ML-DSA 检查时以 `VAULT_HEADER_TAMPERED` 失败；被篡改的密文通过 GCM 认证时以 `VAULT_INTEGRITY` 失败。

### 安全说明

- 通行短语从不存储、记录、审计，也不进入模型上下文。本包刻意不提供模型工具。
- ML-DSA 头部签名是保险库自身身份密钥下的防篡改证据，而非外部信任锚：能重写整个头部并以新密钥重新签名的攻击者仍需要通行短语才能一致地解封装身份私钥，且审计链会记录尝试序列。
- 256 位密钥的 AES-256-GCM 对 Grover 算法约保留 128 位安全性；ML-KEM-1024 是 NIST 五类 KEM 参数集。
- 主机启动层：`bootstrapScopes`（默认主机的身份令牌与远程登录作用域）的记录以本地机器密钥文件封装而非通行短语，使主机基础设施在用户保险库锁定或未初始化时仍可启动。该层以同一操作系统用户为信任边界，防止这些记录随同步的配置文件暴露；用户凭据与所有其他记录从不使用该层。启动层操作以 `bootstrap-modify` / `bootstrap-delete` 记入审计日志。
- 灵感来源：MausBot（桌面端以操作系统加密存储按 Bot 的凭据、禁止机密访问的有界控制面）与 Orca（Bot 凭据视为数据而非指令、导入从不触碰密钥文件）：本保险库在提供方边界强制执行这些产品部分靠约定执行的内容。

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>实现细节——点击展开</summary>

一个保险库拥有一个随机主密钥。创建时生成长期 ML-KEM-1024、X25519 与 ML-DSA-65 密钥对；私钥半部以通行短语封装后存入已签名头部。主密钥被封装两次——一次由 scrypt KEK，一次由 ML-KEM 共享机密、临时 X25519 交换与 KEM 密文三者的 HKDF-SHA384 组合器——因此解锁必须成功解封装才能继续。每条凭据使用全新随机 DEK，并以主密钥派生的记录密钥封装，保险库 id 与条目键作为 GCM AAD。所有变更在单条操作链上串行执行；审计条目在同一锁内于每个已提交操作之后追加。

### Source map

| File | Role |
|---|---|
| [`src/index.ts`](src/index.ts) | `VaultCredentialProvider`：凭据接口、生命周期、审计链 |
| [`src/crypto.ts`](src/crypto.ts) | ML-KEM+X25519 混合封装、ML-DSA 签名、scrypt/HKDF/AES-GCM 助手 |
| [`src/storage.ts`](src/storage.ts) | `vaultDomainSpec` 与存储记录模式 |
| [`src/types.ts`](src/types.ts) | 仅客户端安全的保险库类型 |
| [`src/error.ts`](src/error.ts) | `VaultError` 及其封闭代码联合 |

</details>

## Model Experience

### 按操作解析的凭据值

#### 模型所见内容

无直接内容：本包不注册任何工具或提示词片段。间接地，按操作解析凭据的消费方（例如为请求进行身份验证的 LLM 适配器）代用户使用这些值；完整机密值从不进入模型上下文、工具结果或会话日志。`ctx.credentials` 接口传递引用与记录，`describe` 系列调用仅返回存在性事实。

#### Token 影响

零：本包无任何文本进入模型请求。

#### KV Cache 影响

独立：保险库读写从不触及请求前缀，本包不会使提供方缓存复用失效。

## Known Limitations and Deferred Work

- 解锁需要永不经过会话日志的通行短语输入界面；安全界面提示（及操作系统钥匙串解锁选项）尚为待办工作。在此之前，解锁是主机侧服务调用。
- 混合封装在每次解锁时作为自检执行，但导出 ML-KEM 身份用于跨设备恢复尚未开放。
- 自动锁定基于保险库操作的空闲时间，而非主机活动。
- 每个配置文件一个保险库；按 Bot 的凭据作用域（Bot 仅可解析自身授权）随 bot 生命周期阶段加入。

<a id="dev-note"></a>
### 开发备注

None.
