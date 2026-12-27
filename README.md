# tun2icmp

> [!WARNING]
> 本项目仅为技术概念验证，仅供学习和研究。请勿将其用于任何违反您所在国家或地区法律法规的行为，使用者须自行承担由此产生的一切责任。
>
> This project is a technical proof of concept, intended for study and research only. Do not use it for any activity that violates the laws or regulations of the country or region where you live. You are solely responsible for how you use it.

把网络流量装进 ping 包（ICMP Echo）里传输的 VPN。

- 用 Rust 编写。握手、加密和防重放由 [gotatun-noise](https://github.com/mullvad/gotatun)（WireGuard 协议库）完成，TUN 和 ICMP 收发是自己的实现。
- 客户端只发 Echo Request，服务端只发 Echo Reply，因此能像普通 ping 一样穿过 NAT。
- 目前只支持 Linux，外层只支持 IPv4。

## 安装

在每台机器上用 root 运行：

```sh
curl -fsSL -o install.sh https://raw.githubusercontent.com/K4NAgod/tun2icmp/main/install.sh
bash install.sh
```

脚本依次完成这些步骤：

1. 从本仓库下载源码，在机器上编译。缺少的编译工具会临时安装。
2. 删除源码、Rust 编译器和临时安装的软件包，只留下编译好的程序。
3. 用问答的方式配置服务端或客户端，并设成开机自启的 systemd 服务。

先装服务端，最后会显示一行**连接码**；再装客户端，把连接码粘贴进去。连接码里有客户端的私钥，请像密码一样保管。

下载 Rust 编译器和依赖包之前，脚本会测试连接速度，并让你选择官方源或中国大陆镜像（中国科学技术大学）。源码始终从 GitHub 下载。

编译需要约 2 GB 磁盘空间。可用内存不足 1.5 GB 时，脚本会临时增加 2 GB 交换空间，也要占用磁盘。自动安装编译工具只支持 Debian、Ubuntu 等使用 apt 的系统，其他系统请先装好 `gcc`、libc 头文件和 `curl`。

服务端需要 `nft`，脚本可以代为安装，安装后会保留。云服务器还要在安全组里放行入站 ICMP。

### 更新、管理和卸载

安装后用 `tun2icmp-ctl` 打开菜单，也可以直接执行：

| 命令 | 作用 |
|---|---|
| `tun2icmp-ctl status` | 查看服务状态和客户端列表 |
| `tun2icmp-ctl add` | 在服务端添加客户端，生成新的连接码 |
| `tun2icmp-ctl update` | 有新提交时重新下载、编译并替换，配置不变；新版本无法启动时自动退回旧版本 |
| `tun2icmp-ctl config` | 重新配置，旧配置会备份 |
| `tun2icmp-ctl uninstall` | 卸载程序、服务、NAT 规则、配置和密钥，可以选择保留配置 |

配置保存在 `/etc/tun2icmp/tun2icmp.conf`，手动修改后执行 `systemctl restart tun2icmp`。日志用 `journalctl -u tun2icmp` 查看。

### 使用自己编译的程序

内存或磁盘太小的机器可以跳过编译。在别的电脑上编译出静态链接的 Linux 程序，Windows 上也行。需要 Rust 1.95、[zig](https://ziglang.org) 和 `cargo install cargo-zigbuild`：

```sh
rustup target add x86_64-unknown-linux-musl
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

把 `target/x86_64-unknown-linux-musl/release/tun2icmp` 拷到目标机器，再运行：

```sh
TUN2ICMP=./tun2icmp bash install.sh install
```

## 手动配置

两端各生成一对密钥：

```sh
./tun2icmp genkey | tee private.key | ./tun2icmp pubkey
```

服务端 `server.conf`：

```ini
[Interface]
PrivateKey = <服务端私钥>
Address = 10.9.0.1/24

[Peer]
PublicKey = <客户端公钥>
AllowedIPs = 10.9.0.2/32
```

客户端 `client.conf`（写了 `Endpoint` 的一方就是客户端）：

```ini
[Interface]
PrivateKey = <客户端私钥>
Address = 10.9.0.2/24

[Peer]
PublicKey = <服务端公钥>
Endpoint = <服务端 IPv4 或域名>
AllowedIPs = 0.0.0.0/0
```

两端都用 root 运行：

```sh
./tun2icmp run -c server.conf
```

要让客户端经服务端上网，还需在服务端打开转发和 NAT（把 `eth0` 换成实际网卡）：

```sh
sysctl -w net.ipv4.ip_forward=1
nft 'table ip t2i { chain post { type nat hook postrouting priority srcnat; ip saddr 10.9.0.0/24 oifname "eth0" masquerade; }; }'
```

### 可选设置

| 位置 | 设置 | 默认 | 说明 |
|---|---|---|---|
| Interface | `Name` | `t2i0` | 网卡名 |
| Interface | `MTU` | `1400` | 1500 字节的链路上最大 1436 |
| Interface | `Mode` | `auto` | 仅客户端：`auto`、`loose` 或 `strict` |
| Interface | `MaxWindow` | `1024` | 仅客户端：严格模式的在途请求上限，最大 2048 |
| Peer | `PresharedKey` | 无 | 同 WireGuard |
| Peer | `PersistentKeepalive` | 客户端 25 | 同 WireGuard |

`run -v` 输出调试日志，`run -stats 1` 每秒输出一次模式和窗口。

## 原理

```
| IP 20 | ICMP 8: type code checksum id seq | "T2" 类型 参数 | WireGuard 报文 |
```

服务端不能主动发包，只能回复客户端的请求。一个请求能换几个回复取决于路径上的 NAT 和防火墙：

- **宽松模式**：回复数量不限。服务端一直沿用最近一次请求的 id 和 seq，客户端空闲时每 5 秒发一个空请求保活。
- **严格模式**：一个请求只放行一个回复。每个请求就是服务端的一个下行额度，先到先用，5 秒过期。服务端在回复里报告剩余额度，客户端据此调整在途请求数。下行上限约为 `MaxWindow × 包长 / RTT`。
- **自动模式**：先按严格模式工作，同时发探测请求让服务端回复三次。收到两个以上就切到宽松模式，之后每 30 秒复查一次。

服务端运行期间会设置 `net.ipv4.icmp_echo_ignore_all=1`，普通 ping 由程序代答，退出时恢复。如果进程崩溃或被 `kill -9`，需要手动改回 0。

### 性能

上行、下行各一个线程，每个线程从一次系统调用到下一次系统调用处理完一整批包，中间没有队列：

- TUN 开启 TCP 和 UDP 的分段卸载（GSO/GRO），一次读写最多 64 KB。UDP 部分需要 Linux 6.2。
- ICMP 用 `recvmmsg` / `sendmmsg` 收发，每批最多 128 个包。
- 接收方向原地解密，合并小包时不复制数据。

#### 公网实测

两台单核 Debian 13 虚拟机，位于不同机房，往返延迟 56 ms，中间没有 NAT。单位 Mbit/s，下行 / 上行：

| 测试 | 直连 | 隧道 |
|---|---|---|
| TCP 单流 | 449 / 441 | 373 / 364 |
| TCP 4 流 | 1705 / 1704 | 510 / 411 |
| TCP 4 流，严格模式 | – | 192 / 370 |
| 同上，`MaxWindow = 2048` | – | 323 / 383 |

- 隧道增加的延迟约 0.3 ms。上行跑满时，ping 从 56 ms 升到 70–80 ms。
- 在隧道里以固定速率发 UDP，100 Mbit/s 以内没有丢包，300 Mbit/s 时最多丢 0.1%。
- 这条线路没有单独限制 ICMP。上限来自虚拟机网络，每秒约 4–5 万个包，直连 UDP 也停在这里。
- 每项只测了几秒，最长的一次是 25 秒。家用宽带没有测过，那里的路由器和运营商可能限制得更严。

#### 程序本身的上限

两端、NAT 和 iperf3 都在同一台单核虚拟机（Xeon Gold 6258R）里，用 `lab.sh speed` 测试，不经过真实网络。单位 Mbit/s：

| 场景 | 下行 / 上行 |
|---|---|
| 宽松，RTT 0 ms | 1228 / 1225 |
| 严格，RTT 0 ms | 710 / 1206 |
| 宽松，RTT 40 ms | 550 / 545 |
| 严格，RTT 40 ms | 246 / 550 |
| 同上，`MaxWindow = 2048` | 354 / 553 |

## 测试

单元测试是 `cargo test`，只能在 Linux 上运行；交叉编译时用 `cargo zigbuild --tests`，再把产物拿到 Linux 上执行。`test/lab.sh` 在一台 Linux 上用网络命名空间搭出“客户端 — NAT — 服务端 — 外网”，其中 NAT 只放行 ICMP。它不改动主机自身的网络设置，流量也不出本机：

```sh
TUN2ICMP=./tun2icmp bash test/lab.sh func a strict 40 1   # 严格 NAT，RTT 40 ms，单向丢包 1%
```

其他子命令见脚本开头。

## 已知限制

- 隧道头没有认证。能伪造源地址并猜中 16 位 id 的人可以干扰严格模式的下行，但不能解密或注入数据。
- 没有拥塞控制和前向纠错，丢包交给内层协议处理。线路如果按包数限制 ICMP，隧道里的 TCP 会明显降速。
- 每个对端的加密只用一个核，因为 gotatun-noise 不支持并行。
- 严格防火墙的状态表如果被撑满，下行会停顿几秒，直到失效的额度过期。

## 许可证

gotatun 的几个库使用 MPL-2.0 许可证，分发编译好的程序时要告知对方如何获取它们的源码。
