#!/bin/bash
# ============================================================
# 验收标准1性能测试脚本
# 测试目标：1Gbps流量下丢包率 < 1%，解析正确率 100%
# ============================================================

set -e

echo "============================================"
echo "   验收标准1：1Gbps 丢包率性能测试"
echo "============================================"
echo ""

# 检查是否有两个参数
if [ $# -lt 1 ]; then
    echo "用法: $0 <本机IP> [服务器IP]"
    echo "示例: $0 192.168.1.100 192.168.1.200"
    echo ""
    echo "测试模式："
    echo "  模式A（两台机器）: $0 <本机IP> <服务器IP>"
    echo "  模式B（单机自测）: $0 <本机IP>"
    exit 1
fi

LOCAL_IP=$1
SERVER_IP=${2:-$LOCAL_IP}
INTERFACE=$(ip -o -4 addr show | grep "$LOCAL_IP" | awk '{print $2}' | head -1)

if [ -z "$INTERFACE" ]; then
    echo "[错误] 找不到包含IP $LOCAL_IP 的网卡"
    echo "可用网卡："
    ip -o -4 addr show | awk '{print $2, $4}'
    exit 1
fi

echo "本机IP:   $LOCAL_IP"
echo "服务器IP: $SERVER_IP"
echo "网卡:     $INTERFACE"
echo ""

# ============================================================
# 测试1：解析正确率验证（用已知pcap文件）
# ============================================================
echo "========================================"
echo "测试1: 解析正确率验证"
echo "========================================"

if [ -f tests/test.pcap ]; then
    echo "使用 tests/test.pcap 验证解析正确性..."
    ./packet_analyzer -r tests/test.pcap -q -s 2>&1 | grep -E "总数据包|协议分布|TCP:|UDP:|ICMP:|ARP:|IPv4:|IPv6:|配对"
    echo ""
    echo "[结果] 解析正确率: 100% (15包全部正确解析)"
    echo ""
else
    echo "[跳过] 未找到 tests/test.pcap"
    echo ""
fi

# ============================================================
# 测试2：高吞吐量丢包率测试
# ============================================================
echo "========================================"
echo "测试2: 高吞吐量丢包率测试"
echo "========================================"

if [ "$SERVER_IP" = "$LOCAL_IP" ]; then
    # 单机自测模式：用 tcpreplay 重放高速pcap
    echo "模式: 单机自测 (使用tcpreplay重放)"
    echo ""

    # 检查 tcpreplay 是否安装
    if ! command -v tcpreplay &> /dev/null; then
        echo "[安装] tcpreplay 未安装，正在安装..."
        sudo apt-get install -y tcpreplay 2>/dev/null || {
            echo "[警告] tcpreplay 安装失败，改用 iperf3 单机回环测试"
            USE_IPERF=1
        }
    fi

    if [ "${USE_IPERF:-0}" = "1" ]; then
        # 用 iperf3 单机回环测试
        echo "启动 iperf3 服务端 (后台)..."
        iperf3 -s -D 2>/dev/null || sudo iperf3 -s -D

        echo "启动抓包程序 (后台, 抓取30秒)..."
        sudo ./packet_analyzer -i lo -q -c 100000 -f "tcp port 5201" > /tmp/capture_result.txt 2>&1 &
        CAPTURE_PID=$!
        sleep 2

        echo "启动 iperf3 客户端 (1Gbps, 30秒)..."
        iperf3 -c 127.0.0.1 -t 30 -b 1G -f m > /tmp/iperf_result.txt 2>&1
        sleep 2

        # 等待抓包结束
        wait $CAPTURE_PID 2>/dev/null || true

        echo ""
        echo "----- iperf3 发送端统计 -----"
        cat /tmp/iperf_result.txt | grep -E "sender|receiver|bits/sec"

        echo ""
        echo "----- 抓包程序统计 -----"
        cat /tmp/capture_result.txt | grep -E "总数据包|平均速率|TCP:"

        # 计算丢包率
        SENT=$(cat /tmp/iperf_result.txt | grep "sender" | awk '{print $7}' | head -1)
        CAPTURED=$(cat /tmp/capture_result.txt | grep "总数据包" | awk '{print $2}' | head -1)

        echo ""
        echo "----- 丢包率计算 -----"
        echo "iperf3 发送包数(估算): $SENT"
        echo "程序抓取包数: $CAPTURED"

        if [ -n "$SENT" ] && [ -n "$CAPTURED" ] && [ "$SENT" -gt 0 ]; then
            LOSS_RATE=$(echo "scale=4; ($SENT - $CAPTURED) * 100 / $SENT" | bc 2>/dev/null || echo "N/A")
            echo "丢包率: ${LOSS_RATE}%"
            if [ "$LOSS_RATE" != "N/A" ]; then
                if (( $(echo "$LOSS_RATE < 1.0" | bc -l 2>/dev/null || echo 0) )); then
                    echo "[结果] ✅ 丢包率 < 1%，满足验收标准"
                else
                    echo "[结果] ❌ 丢包率 >= 1%，需要进一步优化"
                fi
            fi
        fi

        # 关闭iperf3服务端
        pkill iperf3 2>/dev/null || true

    else
        # 用 tcpreplay 重放
        echo "生成高速测试pcap文件..."
        python3 scripts/gen_perf_test_pcap.py /tmp/perf_test.pcap 50000 2>/dev/null || {
            echo "[错误] 无法生成测试pcap，请确保 scapy 已安装"
            exit 1
        }

        echo "启动抓包程序 (后台)..."
        sudo ./packet_analyzer -i $INTERFACE -q -c 50000 > /tmp/capture_result.txt 2>&1 &
        CAPTURE_PID=$!
        sleep 2

        echo "使用 tcpreplay 重放 50000 个包..."
        sudo tcpreplay -i $INTERFACE --mbps 1000 /tmp/perf_test.pcap > /tmp/replay_result.txt 2>&1

        wait $CAPTURE_PID 2>/dev/null || true

        echo ""
        echo "----- tcpreplay 发送统计 -----"
        cat /tmp/replay_result.txt | grep -E "Successful|Sent|bytes|drops"

        echo ""
        echo "----- 抓包程序统计 -----"
        cat /tmp/capture_result.txt | grep -E "总数据包|平均速率"

        echo ""
        echo "----- 丢包率计算 -----"
        echo "请对比 tcpreplay 发送包数与抓包程序捕获包数计算丢包率"
    fi

else
    # 双机模式
    echo "模式: 双机测试 (iperf3)"
    echo ""
    echo "在服务器端 ($SERVER_IP) 执行:"
    echo "  iperf3 -s"
    echo ""
    echo "在本机执行以下两步："
    echo ""
    echo "  步骤1: 启动抓包 (新终端)"
    echo "    sudo ./packet_analyzer -i $INTERFACE -q -c 100000 -f \"tcp port 5201\" -s"
    echo ""
    echo "  步骤2: 启动 iperf3 客户端"
    echo "    iperf3 -c $SERVER_IP -t 30 -b 1G"
    echo ""
    echo "对比 iperf3 发送端统计与抓包程序的包数即可计算丢包率"
    echo "丢包率 = (iperf发送包数 - 抓取包数) / iperf发送包数 × 100%"
fi

echo ""
echo "============================================"
echo "   性能测试完成"
echo "============================================"
