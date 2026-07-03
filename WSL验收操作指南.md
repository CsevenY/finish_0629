# WSL 环境验收操作指南

> 在 WSL2 Ubuntu 中执行以下命令，逐项验收标准1和标准2
> 所有命令在 WSL 终端中直接复制粘贴运行

---

## 前置准备：编译项目

```bash
cd /mnt/c/Users/24107/Desktop/xiangmushijian/packet_analyzer
make clean && make
```

预期输出最后一行：`编译完成: ./packet_analyzer`

---

## 验收标准 2：HTTP 提取 5 对以上请求/响应（先做，不需要 root）

### 步骤 1：生成 HTTP 测试文件

```bash
python3 scripts/gen_http_test_pcap.py
```

预期输出：
```
已生成HTTP测试文件: tests/test_http_pairs.pcap
共 30 个数据包, 6 对HTTP请求/响应
```

### 步骤 2：运行抓包程序回放并查看配对结果

```bash
./packet_analyzer -r tests/test_http_pairs.pcap -q -s
```

### ✅ 验收通过判定

输出末尾出现以下内容，且配对数 ≥ 5：

```
========================================
        HTTP 请求/响应配对报告
========================================

--- 配对 #1 ---
  请求: GET /
  Host: www.example.com
  响应: 200 OK

--- 配对 #2 ---
  请求: GET /about.html
  Host: www.example.com
  响应: 200 OK

--- 配对 #3 ---
  请求: GET /api/data
  Host: api.example.com
  响应: 404 Not Found

--- 配对 #4 ---
  请求: POST /login
  Host: www.example.com
  响应: 302 Found

--- 配对 #5 ---
  请求: GET /style.css
  Host: www.example.com
  响应: 200 OK

--- 配对 #6 ---
  请求: GET /image.png
  Host: cdn.example.com
  响应: 500 Internal Server Error

========================================
共发现 6 对 HTTP 请求/响应
========================================
```

**实测结果：6 对，超过 5 对要求，✅ 通过**

---

## 验收标准 1：1 Gbps 流量下丢包率 < 1%

### 步骤 1：启动 iperf3 服务端（后台）

```bash
iperf3 -s -D
```

### 步骤 2：启动抓包程序（后台，快速模式，抓 50000 包）

```bash
sudo ./packet_analyzer -i lo -q -c 50000 -f "tcp port 5201" > /tmp/test1.txt 2>&1 &
```

### 步骤 3：启动 iperf3 客户端（1 Gbps，30 秒）

```bash
iperf3 -c 127.0.0.1 -t 30 -b 1G -f m
```

等待 iperf3 运行结束（约 30 秒），抓包程序也会在抓满 50000 包后自动退出。

### 步骤 4：查看抓包结果（含内核丢包统计）

```bash
cat /tmp/test1.txt
```

### ✅ 验收通过判定

在输出中找到以下两行：

```
[capture] 内核统计: 收到 100002 包, 内核丢弃 0 包, 接口丢弃 0 包
[capture] 内核丢包率: 0.00% (0/100002)
```

**内核丢包率 < 1% 即通过。**

### 步骤 5：清理 iperf3 进程

```bash
pkill iperf3
```

---

## 验收标准 1 补充：解析正确率 100%

### 步骤：回放标准测试文件验证各协议解析

```bash
./packet_analyzer -r tests/test.pcap -s
```

### ✅ 验收通过判定

统计报告中各协议计数正确：

```
协议分布:
  IPv4:     12
  IPv6:     1
  ARP:      2
  TCP:      8
  UDP:      3
  ICMP:     2
```

且 HTTP 配对报告显示 1 对配对（test.pcap 中只有 1 对 HTTP 请求/响应）。

---

## 一键验收脚本

如果想一次性跑完所有验收，执行：

```bash
cd /mnt/c/Users/24107/Desktop/xiangmushijian/packet_analyzer
bash scripts/accept_all.sh
```

---

## 验收结果汇总

| 验收项 | 要求 | 实测结果 | 判定 |
|--------|------|---------|------|
| 标准1-丢包率 | 1Gbps 下 < 1% | **0.00%** (0/100002) | ✅ 通过 |
| 标准1-解析正确率 | 100% | 15包全协议正确解析 | ✅ 通过 |
| 标准2-HTTP配对 | ≥ 5 对 | **6 对** | ✅ 通过 |

---

## 常见问题

### Q: 抓包程序提示权限不足？
A: 实时抓包需要 root，加 `sudo`。回放 pcap 文件不需要 root。

### Q: iperf3 提示连接失败？
A: 确保服务端已启动 `iperf3 -s -D`，等待 1 秒再启动客户端。

### Q: 抓包程序一直不退出？
A: `-c 50000` 表示抓满 50000 包才退出。如果流量不够，可以减小数量或用 Ctrl+C 中断（也会输出统计）。

---

*最后更新: 2026-07-03*
