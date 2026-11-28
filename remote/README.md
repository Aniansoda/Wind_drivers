# windrpc — Wind_driver 局域网远程调用层 (双机协同)

让局域网内另一台设备通过加密协议调用本机 wind.ko 驱动接口，实现双机协同
读取/写入游戏数据、装页 hook、改陀螺仪等。

## 编译

```bash
# 目标设备 (arm64, 动态链接)
aarch64-linux-gnu-gcc-13 -O2 -o wndr windrpc.c

# 或静态链接 (避免依赖差异)
aarch64-linux-gnu-gcc-13 -O2 -static -o wndr windrpc.c
```

宿主机自测 (验证加密实现, RFC 8439 向量):

```bash
cc -O2 -o wndr_host windrpc.c && ./wndr_host selftest   # 期望输出 selftest OK
```

## 用法

**目标设备** (跑游戏 + wind.ko, 需 root):

```bash
su -c './wndr serve 7200 <64位hex密钥>'
```

**协同设备** (局域网内任意机器):

```bash
./wndr call <目标IP> 7200 <64位hex密钥> <命令> ...
```

密钥 = 32 字节的 64 位十六进制字符, 两端必须一致。可用
`openssl rand -hex 32` 生成 (或 `python3 -c "import os;print(os.urandom(32).hex())"`)。

## 命令

| 命令 | 参数 | 说明 |
|---|---|---|
| hello | — | 握手探测 |
| bind | pid | 绑定目标进程 |
| unbind | — | 解绑 |
| read | pid addr size | 读目标进程内存 (hex 输出) |
| write | pid addr hex | 写目标进程内存 |
| mode | 0\|1 | 0=快速 1=安全读取模式 |
| modulebase | pid name | 查模块基址 |
| pagehook | pid addr hexpatch | 装页 hook (自动先 bind) |
| pageunhook | pid addr | 拆页 hook |
| pagestat | — | 页 hook 统计 |
| gyro_set | x y z | 设三轴角速度 (float 位模式) |
| gyro_enable | 0\|1 | 开关陀螺仪篡改 |

## 协议 (TCP + ChaCha20-Poly1305 AEAD, RFC 8439)

- 每帧: `[u32 LE 长度][密文 ‖ 16 字节 tag]`
- 请求明文: `[u32 seq][u32 op][payload...]`
- 响应明文: `[u32 seq][i64 result][u32 out_len][out bytes]`
- nonce(12B) = `[u64 大端计数][u32 方向]`, 方向 0=请求 1=响应, 计数从 1 起
- AEAD 自带认证: 拿错密钥的包会被 poly1305 校验拒绝

## 安全边界

- 仅监听局域网 (0.0.0.0:port), 不做公网穿透
- 预共享密钥, 无密钥无法伪造请求/响应
- 每个方向独立计数 nonce, 防重放

## 说明

- 内核态驱动接口本身不鉴权, 本层只负责跨设备转发 + 链路加密
- OP_CLONEBP_SET / OP_CLONEBP_GET_CONFIG / OP_WRITE_BATCH 首版返回 -ENOTSUP
  (内嵌指针无法跨进程序列化), 走 OP_PAGE_HOOK 或单次 WRITE_MEM 路径即可
