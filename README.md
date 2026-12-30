<div align="center">

# CKMS

### Custom KMS — 企业级 Microsoft KMS 激活服务器

**KMS v4 / v5 / v6 全协议兼容** · **Anti-CC 防护** · **GeoIP 地区过滤** · **远程集中管理** · **Web 控制台**

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-green.svg)](#三支持平台)
[![Protocol](https://img.shields.io/badge/KMS-v4%20%2F%20v5%20%2F%20v6-red.svg)](#二核心特性)
[![OneKey](https://img.shields.io/badge/service-install%20%2F%20uninstall-yellow.svg)](#73-一键安装系统服务)

</div>

---

## 一、概述

> **CKMS (Custom KMS)** 是一个与 Microsoft KMS (Key Management Service) 协议完全兼容的激活服务器。

本项目基于 [vlmcsd](https://github.com/Wind4/vlmcsd) 核心深度扩展，内置 **Anti-CC 防护**、**ACL 访问控制**、**GeoIP 地区过滤**、**远程集中管理** 与 **PHP Web 管理后台**，覆盖单机部署到多服务器集群运维的完整场景。

- **作者**：xuanlove
- **协议**：MIT（详见 [LICENSE](LICENSE)）
- **下载**：[GitHub Releases](https://github.com/xuanlove/ckms/releases)

---

## 二、核心特性

> 兼容全系 Windows / Office / Visio / Project 产品激活，开箱即用。

| 能力 | 说明 |
|:---|:---|
| **协议兼容** | KMS v4 / v5 / v6 全版本支持，MS RPC 与简单 Socket 双传输层 |
| **Anti-CC 防护** | 滑动窗口计数限流，单 IP 超限自动拒绝，防止激活接口被恶意刷量 |
| **ACL 访问控制** | IP 白名单 / 黑名单，支持单 IP、IP 段、CIDR 子网掩码 |
| **GeoIP 过滤** | 基于本地 MMDB 数据库（GeoLite2 / DB-IP Lite）按 ISO 国家码限制激活地区，**不依赖外部接口** |
| **远程管理** | 心跳上报 + 配置双向同步，HMAC-SHA256 签名认证，防重放防篡改 |
| **Web 控制台** | PHP 管理后台：服务器列表 / 黑白名单 / 参数配置 / 申请审批一站式管理 |
| **一键服务** | `ckmsd install` / `uninstall` 自动完成部署、服务注册、防火墙放行 |
| **日志系统** | 按天滚动写入，自动清理过期日志，保留天数可配置 |
| **热重载** | 运行中发送 `SIGHUP` 即可重载配置，**无需重启服务** |
| **多平台** | Linux (amd64 / i386 / arm64) + Windows (x86 / x64)，预编译二进制开箱即用 |

---

## 三、支持平台

预编译二进制已发布至 [GitHub Releases](https://github.com/xuanlove/ckms/releases)，下载即用。

| 系统 | 架构 | 传输层 | 链接方式 |
|:---|:---|:---|:---|
| **Linux** | x86_64 (amd64) | Socket / MS RPC | 全静态（glibc + OpenSSL） |
| **Linux** | i386 | Socket | 全静态（glibc + OpenSSL） |
| **Linux** | ARM64 (aarch64) | Socket | 全静态（glibc + OpenSSL） |
| **Windows** | x64 | Socket / MS RPC | 原生 PE |
| **Windows** | x86 | Socket | 原生 PE |

> 默认使用内置加密（`CRYPTO=internal`）+ 静态链接 OpenSSL TLS，**零外部依赖**，无需安装 OpenSSL 即可运行，`https://` 开箱即用。
> 发布包中 Linux 二进制为**全静态可执行文件**（glibc 与 OpenSSL 均静态链接，无任何 `GLIBC_2.xx` 版本要求），可直接运行在 CentOS 7 等旧系统（glibc 2.17）与最新发行版上。
> `dist/windows/amd64/`（旧构建产物）附带 `libcrypto-3-x64.dll`、`libssl-3-x64.dll`、`libwinpthread-1.dll`，与可执行文件放在同一目录即可。

---

## 四、快速开始

### 4.1 启动服务端

```bash
# Linux
chmod +x ckmsd
./ckmsd                              # 默认监听 0.0.0.0/[::]:1688

# Windows（管理员 cmd）
ckmsd.exe                            # 前台运行
```

### 4.2 验证连接

```bash
./ckms                               # 测试本地 127.0.0.1:1688
./ckms 192.168.1.10:1688             # 测试远端服务器
./ckms -v                            # 输出详细信息
./ckms -l Windows                    # 查看可用应用清单
```

### 4.3 客户端激活

**Windows**（管理员 cmd）：

```cmd
slmgr /skms <服务器IP>:1688
slmgr /ipk <GVLK>
slmgr /ato
slmgr /xpr                              :: 查看激活状态
```

**Office**（进入 Office 安装目录）：

```cmd
cscript ospp.vbs /sethst:<服务器IP>
cscript ospp.vbs /setprt:1688
cscript ospp.vbs /inpkey:<GVLK>
cscript ospp.vbs /act
```

> GVLK（批量授权密钥）列表详见 [man/vlmcsd.7](man/vlmcsd.7)。

---

## 五、编译教程

### 5.1 环境依赖

| 依赖 | 用途 | 安装命令 (Debian/Ubuntu) |
|:---|:---|:---|
| gcc / clang | 主编译器 | `apt-get install build-essential` |
| GNU make | 构建工具 | `apt-get install make` |
| libssl-dev | HTTPS 远程管理 TLS（默认启用，必需） | `apt-get install libssl-dev` |
| gcc-multilib | i386 交叉编译（可选） | `apt-get install gcc-multilib libc6-dev-i386` |
| gcc-aarch64-linux-gnu | ARM64 交叉编译（可选） | `apt-get install gcc-aarch64-linux-gnu` |
| MinGW-w64 | Windows 交叉编译（可选） | `apt-get install gcc-mingw-w64-x86-64 gcc-mingw-w64-i686` |

### 5.2 本机编译

```bash
make                                  # 仓库根目录直接编译，输出到 bin/
# 或
cd src && make                        # 输出到 ../bin/
```

编译产物：

| 产物 | 说明 |
|:---|:---|
| `bin/vlmcsd` | KMS 服务端 |
| `bin/vlmcs` | KMS 客户端 |
| `bin/vlmcsdmulti` | 多调用二进制（`make allmulti`） |
| `lib/libkms.a` | 静态库（可被第三方程序调用） |

### 5.3 全平台一键构建

仓库自带 `build-release.sh`，一次生成 5 个平台二进制并输出到 `release/`（全部内置 TLS，静态链接 OpenSSL；Linux 版本使用 `-static -no-pie` 全静态链接 glibc，兼容 CentOS 7 / glibc 2.17 等旧系统；首次运行会自动下载并交叉编译 OpenSSL 3.0.16 静态库到 `/tmp/ossl`；同时下载离线 GeoIP 数据库 `Merged-IP.mmdb` 并自动生成内含该库的 `ckms-<平台>.zip` 发布包）：

```bash
./build-release.sh                    # Linux amd64/i386/arm64 + Windows x64/x86
```

> `build-all.sh` / `build-linux.sh` 为 Linux 三架构开发脚本，其中的 WSL 路径（`/mnt/d/...`）需按实际环境修改。

### 5.4 Docker 多架构构建

`Dockerfile.build` 在容器内运行 `build-release.sh`，同时构建多架构静态链接版本（含 TLS），提供 `export-amd64` / `export-i386` / `export-arm64` / `export-all` 导出阶段：

```bash
docker build -f Dockerfile.build --target export-amd64 -o ckms-amd64 .
```

### 5.5 编译选项

通过 `make KEY=VALUE` 传入（定义于 `src/config.h` / `GNUmakefile`）：

| 选项 | 默认值 | 说明 |
|:---|:---|:---|
| `CRYPTO` | `internal` | 加密后端：`internal` / `openssl` / `openssl_with_aes` / `openssl_with_aes_soft` / `windows` / `polarssl` |
| `HAVE_SSL` | `1` | 远程管理 TLS（默认开启，需 OpenSSL）；`HAVE_SSL=0` 仅用于显式关闭 TLS 的特殊场景 |
| `THREADS` | `1` | 启用 pthreads 线程模型；Anti-CC / 自动封禁 / 远程管理依赖此模式，仅无 pthreads 平台才设 `THREADS=0` |
| `MAX_THREADS` | `16` | 最大并发连接数 |
| `USE_MSRPC` | `0` | Windows 下启用 MS RPC 传输（更高兼容性） |
| `PROGRAM_NAME` | `bin/vlmcsd` | 服务端输出路径 |
| `CLIENT_NAME` | `bin/vlmcs` | 客户端输出路径 |
| `MULTI_NAME` | `bin/vlmcsdmulti` | 多调用二进制输出路径 |
| `STRIP` | `1` | 是否 strip 调试符号（`STRIP=0` 保留符号） |

**编译示例：**

```bash
# 默认即启用 TLS（HAVE_SSL=1，需 libssl-dev）

# 自定义输出名称
make PROGRAM_NAME=bin/ckmsd CLIENT_NAME=bin/ckms

# Windows x64 交叉编译
make CC=x86_64-w64-mingw32-gcc PROGRAM_NAME=bin/ckmsd.exe CLIENT_NAME=bin/ckms.exe

# Windows x86 交叉编译
make CC=i686-w64-mingw32-gcc PROGRAM_NAME=bin/ckmsd.exe CLIENT_NAME=bin/ckms.exe

# Linux i386 交叉编译
make CC=gcc CFLAGS=-m32 LDFLAGS=-m32

# Linux ARM64 交叉编译
make CC=aarch64-linux-gnu-gcc
```

> 更多 OpenSSL 与构建细节见 [README.openssl](README.openssl) 和 [README.compile-and-pre-built-binaries](README.compile-and-pre-built-binaries)。

---

## 六、配置文件

CKMS 通过 `config.ini`（INI 格式）统一配置扩展功能。使用 `-i` 指定路径，运行中发送 `SIGHUP` 可**热重载**。

```ini
; ===============================
;  Anti-CC 防护
; ===============================
MaxRequests=20                  ; 单 IP 时间窗口内最大请求数，超出即拒绝
WindowMinutes=1                 ; 时间窗口（分钟）

; ===============================
;  远程管理
; ===============================
RemoteEnable=false              ; 启用心跳上报 + 配置同步
RemoteUrl=http://localhost/ckms/web/api/
RemoteApiKey=your-api-key-here  ; 认证密钥（需与 Web 后台一致）

; ===============================
;  公网 IP 发现
; ===============================
RemoteIPEnable=false            ; 启用后通过探针获取真实公网 IP（NAT 穿透）

; ===============================
;  GeoIP 过滤
; ===============================
GeoFilterEnable=false           ; 启用按国家码过滤
GeoAllowCountries=              ; 允许的国家码，逗号分隔，如 CN,US,JP
GeoIPDatabase=                  ; 本地 MMDB 路径；留空则自动查找工作目录下 geoip.mmdb /
                                ; Merged-IP.mmdb（发布包内置）/ GeoLite2-City.mmdb /
                                ; GeoLite2-Country.mmdb / dbip-city-lite.mmdb /
                                ; dbip-country-lite.mmdb

; ===============================
;  日志
; ===============================
LogEnabled=true                 ; 启用日志
LogRetentionDays=30             ; 保留天数（0 = 永久保留）
LogDir=Log                      ; 日志目录（相对程序目录）
```

> 所有字段均为可选，缺失时使用上述默认值。

---

## 七、使用方式

### 7.1 服务端命令行参数

| 参数 | 说明 |
|:---|:---|
| `-L <addr:port>` | 指定监听地址，可多次使用 |
| `-P <port>` | 指定默认端口（需在 `-L` 之前使用） |
| `-o0\|1\|2\|3` | 公网防护等级（`0`=无 / `1`=仅私网监听 / `2`=拒绝公网连接 / `3`=1+2） |
| `-i <file>` | 加载 INI 配置文件 |
| `-D` | 前台运行（默认以守护进程在后台运行；systemd 场景需 `-D`） |
| `-e` | 日志同时输出到 stdout（便于调试 / systemd 日志） |
| `-p <file>` | 写入 PID 文件 |
| `-t <sec>` | TCP 连接超时（默认 30 秒） |
| `-m <n>` | 最大并发客户端数 |
| `-d` | 处理完一个请求后立即断开 |
| `-F0\|1` | 是否允许绑定未配置的 IP（`1`=允许） |
| `-x0\|1` | 退出行为（`0`=尽力运行 / `1`=严格退出） |
| `-s` | Windows 下注册为 NT 服务（原生方式） |
| `-V` | 显示版本信息 |
| `-h` | 显示帮助 |

**常用启动示例：**

```bash
./ckmsd                                    # 默认监听 0.0.0.0/[::]:1688
./ckmsd -i /path/to/config.ini             # 加载 INI 配置
./ckmsd -L 192.168.1.10:1688               # 指定监听地址
./ckmsd -o1                                # 仅监听私网地址（公网不可达）
./ckmsd -o3                                # 最高防护：仅私网 + 拒绝公网
./ckmsd -D -p /var/run/ckmsd.pid           # 前台运行 + PID 文件
./ckmsd -m 100 -t 10                       # 限制 100 并发，10 秒超时
./ckmsd -h                                 # 查看全部选项
```

### 7.2 客户端调试

```bash
./ckms                                     # 测试 127.0.0.1:1688
./ckms 192.168.1.10:1688                   # 测试远端
./ckms .example.com                        # 通过 DNS SRV 自动发现
./ckms -v                                  # 详细信息
./ckms -l Windows                          # 查看可用应用清单
```

### 7.3 一键安装系统服务

> **推荐方式**：自动完成二进制部署、配置生成、服务注册、开机自启与防火墙放行。

```bash
sudo ./ckmsd install                       # Linux：部署到 /opt/ckmsd，注册 systemd / init.d 服务并启动
sudo ./ckmsd uninstall                     # Linux：卸载服务并清理
```

```cmd
ckmsd.exe install                          :: Windows：部署到 C:\ckmsd，注册 NT 服务并启动
ckmsd.exe uninstall                        :: Windows：卸载服务并清理
```

| 平台 | 部署位置 | 服务方式 | 附加动作 |
|:---|:---|:---|:---|
| Linux | `/opt/ckmsd/ckmsd` + `/opt/ckmsd/config.ini` | systemd `ckms.service`（或 `/etc/init.d/ckms`） | 放行 TCP 1688（firewalld / ufw / iptables） |
| Windows | `C:\ckmsd\ckmsd.exe` + `C:\ckmsd\config.ini` | NT 服务「CKMS KMS Server」（自动启动） | 放行 TCP 1688（netsh advfirewall） |

> 安装时会自动复制可执行文件同目录的 `config.ini`；不存在则生成默认配置。Linux 日志默认位于 `/opt/ckmsd/Log`，Windows 位于 `C:\ckmsd\Log`。

### 7.4 多调用二进制

通过软链接复用同一可执行文件，节省磁盘空间：

```bash
ln -s vlmcsdmulti vlmcsd
ln -s vlmcsdmulti vlmcs
./vlmcsdmulti vlmcsd -L 0.0.0.0:1688
./vlmcsdmulti vlmcs  127.0.0.1
```

### 7.5 热重载配置

```bash
kill -HUP $(cat /var/run/ckmsd.pid)
```

---

## 八、Web 管理后台

### 8.1 部署

```bash
cp -r web /var/www/html/ckms
chown -R www-data:www-data /var/www/html/ckms/data
chmod -R 755 /var/www/html/ckms/data
```

访问 `http://your-host/ckms/`，**默认密码 `admin123`**（首次登录后请立即修改）。

> 发布包 `ckms-<平台>.zip` 内已附带最新 `web/` 目录与 `Merged-IP.mmdb`，可直接复制部署；Web 端会自动使用 `/opt/ckmsd/Merged-IP.mmdb`（或其他命中路径），无需重复拷贝数据库。具体查找路径见 8.5 节。

> **保护 data 目录**：`web/data/` 存放 API Key、密码哈希与黑白名单，禁止直接访问。
> Apache 由内置 `data/.htaccess` 自动拦截；**nginx 必须手动加规则**；PHP 内置服务器用 `router.php`：
>
> ```nginx
> location ^~ /ckms/web/data/ { deny all; }
> ```
>
> ```bash
> php -S 0.0.0.0:8080 -t /var/www/html/ckms/web /var/www/html/ckms/web/router.php
> ```

### 8.2 功能一览

| 模块 | 功能 |
|:---|:---|
| **登录安全** | 密码哈希校验 + CSRF Token；同 IP 连续 5 次失败锁定 5 分钟（`login_fails.json` 计数） |
| **仪表盘** | 服务器总数 / 在线 / 离线 / 心跳超时 / 当前时间，实时刷新 |
| **服务器管理** | 添加服务器（自动生成 API Key）、复制 / 重置 Key、删除；展示地址、地区（GeoIP 反查）、版本、最后心跳、状态、封禁数（可点击查看封禁 IP 列表） |
| **黑白名单** | 在线编辑白名单 / 黑名单，支持单 IP、IP 段、CIDR 子网；白名单 IP 不受限速和封禁影响 |
| **系统设置** | 时区、Anti-CC 参数（最大请求 / 分钟窗口）、日志保留天数、离线超时秒数、GeoIP 过滤开关与国家码、状态页可见内容开关 |
| **申请管理** | 查看用户自助提交的白名单申请（时间 / IP / 备注 / 联系方式），支持删除 |
| **修改密码** | 在线修改管理员密码 |
| **公开状态页** | `/ckms/status.php` 实时展示服务器状态，支持「申请白名单」弹窗提交 |

### 8.3 API 接口

| 接口 | 方法 | 鉴权 | 说明 |
|:---|:---|:---|:---|
| `api/heartbeat.php` | POST | `x-api-key` + HMAC 签名 | 接收心跳：版本、监听地址、封禁 IP 列表 |
| `api/config.php` | GET | `x-api-key` + HMAC 签名 | 下发白名单、黑名单、Anti-CC / 日志 / GeoIP 配置 |
| `api/apply.php` | POST | 无 | 用户提交白名单申请（`ip` / `remark` / `email`） |
| `api/geo.php` | GET | 无 | `?ip=` 反查归属地（本地 MMDB）；支持逗号分隔批量 `?ip=a,b,c` 返回 `{"results":{...}}` |
| `api/blocked.php` | GET | 无（受 `show_blocked` 限制） | `?idx=` 按需获取某节点封禁 IP 列表（状态页打开封禁弹窗时调用） |
| `api/status.php` | GET | 无 | 状态 JSON（含各节点服务端解析的 `location`）；`?light=1` 不返回 `blocked_ips` 数组以减小轮询体积；匿名仅返回管理员开启的可见项；管理员会话返回完整数据 |
| `api/_lock.php` | - | - | 公共库：`flock` + 临时文件 rename 的崩溃安全原子 JSON 读写（自动 `.bak` 恢复） |

### 8.4 数据持久化

| 文件 | 内容 |
|:---|:---|
| `servers.json` | 服务器列表（名称、API Key、心跳、版本、地址、封禁 IP） |
| `whitelist.txt` | 白名单 |
| `blacklist.txt` | 黑名单 |
| `applications.json` | 白名单申请记录 |
| `admin.json` | 管理员密码哈希与全局配置 |
| `login_fails.json` | 登录失败计数（防爆破） |

> 所有 JSON 读写均通过 `_lock.php` 完成：`flock` 串行化 + 临时文件 `rename` 原子替换 + `.bak` 备份，进程崩溃不会损坏数据。

### 8.5 GeoIP 本地数据库

Web 后台的 IP 归属地展示与服务端 GeoIP 过滤均使用**本地 MMDB 数据库**，不再请求任何外部 HTTP 接口。默认采用并**内置** [NetworkCats/Merged-IP-Data](https://github.com/NetworkCats/Merged-IP-Data) 的 `Merged-IP.mmdb`（含国家/省市中文名、ASN、代理/CDN 等合并数据）：

| 程序 | 数据库位置 |
|:---|:---|
| 发布包 | 各平台 `ckms-<平台>.zip` 已内置 `Merged-IP.mmdb` 及 `web/`；`ckmsd install` 会自动复制数据库到 `/opt/ckmsd/Merged-IP.mmdb`（Windows 为 `C:\ckmsd\Merged-IP.mmdb`） |
| 服务端（`ckmsd`） | 工作目录下的 `Merged-IP.mmdb` 自动加载；也可在 `config.ini` 设置 `GeoIPDatabase=/path/to/xxx.mmdb` |
| Web（`api/geo.php`） | 自动查找：`web/data/`、`web/` 上级目录、`/opt/ckmsd/`、`C:\ckmsd\` 下的同名 MMDB；也可通过环境变量 `CKMS_GEOIP_DB` 或 `web/data/geoip_path.txt`（写入数据库路径）指定 |

> Web 端节点地区由 `api/status.php` 在服务端解析（匿名访客也能显示地区，无需暴露节点地址）：查询结果写入节点记录的 `geo_ip` / `geo_location` 缓存字段——**节点 IP 不变时直接读取缓存，IP 变化时重新查询并更新**。封禁 IP 归属仅在**点击 IP 时**查询；IP 归属查询结果同时缓存在 `web/data/geo_cache.json`（数据库更新后自动失效）。

- **自动查找顺序**：`geoip.mmdb`、`Merged-IP.mmdb`、`GeoLite2-City.mmdb`、`GeoLite2-Country.mmdb`、`dbip-city-lite.mmdb`、`dbip-country-lite.mmdb`
- **支持格式**：任意 MaxMind MMDB（`Merged-IP.mmdb`、GeoLite2 Country/City、DB-IP Country/City Lite）
- **Web 展示**：优先中文（`zh-CN`），无中文时回退英文，展示「国家 省 城市」
- **服务端过滤**：仅读取 ISO 国家码（`country.iso_code`，无则取 `registered_country`），用于 `GeoAllowCountries` 比对；数据库缺失时记录告警并按失败关闭策略拦截非白名单客户端
- **数据许可**：`Merged-IP.mmdb` 由 NetworkCats/Merged-IP-Data 合并生成（项目 MIT），其数据源包含 GeoLite2 / IPinfo Lite（CC BY-SA 4.0）、DB-IP / GeoNames（CC BY 4.0）等，分发时请遵守对应许可并保留署名

---

## 九、远程管理与心跳

启用 `RemoteEnable=true` 后，`ckmsd` 自动与远端管理后台保持双向同步：

| 周期 | 方向 | 内容 |
|:---|:---|:---|
| **每 120 秒** | 上报 → | 心跳：版本、监听地址、封禁 IP 列表、在线状态 |
| **每 600 秒** | ← 拉取 | 配置：白名单、黑名单、Anti-CC 参数、日志保留、GeoIP 配置 |

### 认证机制

`ckmsd` 对每次心跳与配置请求自动签名，服务端校验签名与时间戳，有效防止重放和未授权访问：

| Header | 说明 |
|:---|:---|
| `x-api-key` | 服务器 API Key（管理后台生成） |
| `x-nonce` | 每次请求随机生成；服务端记录已用 nonce（`data/nonces.json`），有效期内重复即拒绝 |
| `x-timestamp` | 当前 Unix 时间戳，服务端仅接受 ±300 秒内的请求 |
| `x-signature` | `HMAC-SHA256(path\|nonce\|timestamp, api_key)`（十六进制） |

### 配置流程

```
1. Web 后台「添加服务器」 → 获得 API Key
2. 填入 config.ini 的 RemoteApiKey
3. 设置 RemoteEnable=true，RemoteUrl 指向 web/api/ 目录
4. 重启 ckmsd 或发送 SIGHUP 热重载
```

> **排查离线**：启用 `RemoteEnable=true` 且 `LogEnabled=true` 后，启动日志会打印 `CKMS v1.4.11 startup: config_loaded=1 remote_enabled=1 url=... tls=built-in`；随后每 120 秒心跳、600 秒同步。若 `remote_enabled=0`，请检查 `config.ini` 中 `RemoteEnable` 是否为 `true`。
> **域名解析**：为避免静态二进制经 glibc `getaddrinfo` 触发系统 NSS 模块 dlopen（会引入第二套 libc 导致崩溃），`RemoteUrl` 与 `RemoteIPEnable` 探测域名的解析已绕开 NSS：仅使用数字 IP、`/etc/hosts` 与 `/etc/resolv.conf` 配置的 DNS 服务器（支持 IPv4/IPv6 nameserver 与 search 域）。仅能通过 NSS 模块解析的名称（如 mDNS `.local`、企业 NSS）请写入 `/etc/hosts` 或直接使用 IP。
> **崩溃诊断**：若进程异常退出（如 `Floating point exception` / `Segmentation fault`），`<LogDir>/ckms_crash.log`（默认 `Log/ckms_crash.log`）与 stderr 会记录 `=== CKMS ... FATAL CRASH ... ===`，包含信号、故障地址与 `rip` 寄存器；用 `addr2line -e ckmsd -f -C 0x<rip>` 可定位到具体源码行。
> 常见日志线索：`ERROR: Remote: cannot resolve host ...`（DNS）、`ERROR: Remote: cannot connect to ...`（网络/端口）、`ERROR: Remote TLS handshake ... failed`（TLS）、`WARNING: Remote POST /api/heartbeat.php -> HTTP 401/403/404 ...`（时间偏差/Key/路径）、`WARNING: Heartbeat NOT delivered`（心跳未送达）。

### 日志查看

日志按天写入 `LogDir`，默认 `Log/YYYYMMDD.log`（install 安装后 Linux 为 `/opt/ckmsd/Log/`，Windows 为 `C:\ckmsd\Log\`）。

```bash
# Linux：业务日志（心跳/配置同步/封禁/远程错误）
tail -n 100 -f /opt/ckmsd/Log/$(date +%Y%m%d).log

# Linux：systemd 服务启动日志与标准输出（-e 模式）
journalctl -u ckms -n 100 --no-pager
journalctl -u ckms -f

# Linux：前台运行调试（日志同时输出到终端，Ctrl+C 退出）
/opt/ckmsd/ckmsd -D -e -i /opt/ckmsd/config.ini

# 确认当前运行的是新版二进制
/opt/ckmsd/ckmsd -V
```

```powershell
# Windows：查看日志目录与当天日志
Get-ChildItem C:\ckmsd\Log
Get-Content -Wait -Tail 50 "C:\ckmsd\Log\$(Get-Date -Format yyyyMMdd).log"
```

> Web 后台侧可查看 `web/data/servers.json` 的 `last_heartbeat` 是否更新，或检查 nginx/apache 访问日志中是否有 `POST /api/heartbeat.php`。

---

## 十、注意事项

### ⚠ 安全

> **部署后务必执行以下安全配置。**

- **修改默认密码**：Web 后台默认密码 `admin123`，部署后立即修改
- **保护 API Key**：`RemoteApiKey` 等同于服务器身份凭证，切勿泄露
- **端口管控**：1688 端口暴露公网时，务必启用 Anti-CC 和白名单，防止被滥用
- **启用 HTTPS**：所有构建默认内置 TLS，直接用 `https://` 作为 `RemoteUrl` 即可（`http://` 下 API Key 为明文传输）

### ⚠ 数据

- `web/data/` 目录需对 Web 服务器用户可读写，建议定期备份
- 所有 JSON 写入通过 `flock` 文件锁保护，但请勿手动并发编辑数据文件

### ⚠ 编译

- **TLS 默认开启**：所有构建默认启用 TLS（`HAVE_SSL=1`），`https://` 开箱即用。本机 `make` 需要 `libssl-dev`；发布包与 `build-release.sh` 使用静态链接的 OpenSSL 3.0.16，零外部运行库依赖。仅当刻意需要无 TLS 二进制时才 `make HAVE_SSL=0`
- **i386 编译**：需 `gcc-multilib` + `libc6-dev-i386`（或 `gcc-i686-linux-gnu`），使用 `make CFLAGS=-m32 LDFLAGS=-m32`
- **MinGW 编译**：原生 PE，不依赖 Cygwin。TLS 启用时需额外链接 `-lssl -lcrypto -lcrypt32 -lbcrypt` 等系统库（`build-release.sh` 已自动处理）
- **MS RPC**：仅 Windows 下可用（`make USE_MSRPC=1`），提供与原生 KMS 更高的兼容性

### ⚠ 运行

- **充值计数**：KMS 服务器需达到最小客户端计数才会响应激活（Windows 25 个，Office 5 个）。可用 `ckms` 手动发送请求充值
- **防火墙**：`install` 会自动放行 TCP 1688；手动部署时需自行放行；启用远程管理时确保 `ckmsd` 可访问 `RemoteUrl`
- **日志磁盘**：日志按天写入 `LogDir`，注意磁盘空间。`LogRetentionDays=0` 表示永久保留
- **NAT 环境**：`RemoteIPEnable=false` 时上报本地网卡 IP；服务器在 NAT 后时启用该项可上报真实公网 IP（探针：`ip.xuanlove.host` / `ip.3322.net`）
- **公网防护**：生产环境建议使用 `-o3`（仅私网监听 + 拒绝公网连接），获得最高安全等级

---

## 十一、文档

`man/` 目录提供完整的 man page：

| 文件 | 内容 |
|:---|:---|
| `vlmcsd.7` | KMS 概念与快速上手 |
| `vlmcsd.8` | `ckmsd` 全部命令行选项 |
| `vlmcs.1` | `ckms` 客户端使用 |
| `vlmcsdmulti.1` | 多调用二进制说明 |
| `vlmcsd.ini.5` | INI 配置文件语法 |
| `vlmcsd-floppy.7` | `floppy144.vfd` 启动盘使用 |

---

## 十二、目录结构

```
ckms/
├── src/                          # 核心源码
│   ├── ckms_config.c             #   INI 配置加载 + 热重载
│   ├── ckms_acl.c                #   Anti-CC + 黑白名单
│   ├── ckms_log.c                #   按天日志 + 自动清理
│   ├── ckms_remote.c             #   心跳上报 + 配置同步
│   ├── ckms_dns.c                #   无 NSS 的本地 DNS 解析（/etc/hosts + resolv.conf）
│   ├── ckms_geoip.c              #   本地 MMDB GeoIP 数据库读取
│   ├── ckms_service.c            #   一键服务安装（Linux systemd / Windows NT）
│   ├── vlmcsd.c                  #   KMS 服务端主程序
│   ├── vlmcs.c                   #   KMS 客户端主程序
│   ├── vlmcsdmulti.c             #   多调用入口
│   ├── kms.c / crypto.c          #   KMS 协议与加密
│   ├── rpc.c / msrpc-*.c         #   MS RPC 支持
│   ├── libkms.c                  #   静态库实现
│   ├── GNUmakefile               #   构建脚本
│   └── config.h                  #   编译时配置
├── man/                          # man page 源文件
├── web/                          # PHP 管理后台
│   ├── index.php                 #   管理面板
│   ├── status.php                #   公开状态页
│   └── api/                      #   REST API
│       ├── _lock.php             #     flock 原子 JSON 读写
│       ├── heartbeat.php         #     心跳接收
│       ├── config.php            #     配置同步
│       ├── apply.php             #     白名单申请
│       ├── _geoip.php            #     本地 MMDB GeoIP 读取
│       ├── geo.php               #     GeoIP 解析（本地数据库）
│       └── status.php            #     状态查询
├── etc/                          # 示例配置（vlmcsd.ini / vlmcsd.kmd）
├── ckms_dist/                    # 预编译多平台二进制（动态）
├── ckms_dist_static/             # 预编译静态链接版本
├── dist/                         # 打包输出（含 Windows DLL）
├── release/                      # 发布构建产物（5 平台 + zip + 内置 Merged-IP.mmdb）
├── config.ini                    # CKMS 默认配置
├── GNUmakefile                   # 主构建入口
├── Makefile                      # BSD make 兼容包装
├── Dockerfile.build              # Docker 多架构构建
├── build-all.sh                  # Linux 三架构交叉编译（开发用）
├── build-linux.sh                # Linux 构建脚本（开发用）
├── build-release.sh              # 全平台发布构建脚本
└── README*                       # 文档
```

---

## 十三、协议与致谢

- 本项目使用 **MIT 协议**，详见 [LICENSE](LICENSE)
- 核心 KMS 实现源自 [vlmcsd](https://github.com/Wind4/vlmcsd)（Hotbird64）
- Debian / Docker 子模块分别托管在 `Wind4/vlmcsd-debian`、`Wind4/vlmcsd-docker`

---

<div align="center">

**CKMS** · 由 xuanlove 维护

</div>
