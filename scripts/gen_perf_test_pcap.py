#!/usr/bin/env python3
"""
生成高速测试PCAP文件用于丢包率测试
用法: python3 gen_perf_test_pcap.py <输出文件> <包数量>
"""
import sys
import random
try:
    from scapy.all import *
except ImportError:
    print("请先安装 scapy: pip install scapy")
    sys.exit(1)

def generate_perf_pcap(filename, count=50000):
    packets = []
    src_ip = "10.0.0.1"
    dst_ip = "10.0.0.2"
    src_port = 12345
    dst_port = 5201

    for i in range(count):
        payload_size = random.randint(64, 1400)
        pkt = (Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") /
               IP(src=src_ip, dst=dst_ip) /
               TCP(sport=src_port, dport=dst_port, flags="PA") /
               Raw(load=b"A" * payload_size))
        packets.append(pkt)

    wrpcap(filename, packets)
    print(f"已生成测试文件: {filename}")
    print(f"共 {count} 个数据包")

if __name__ == "__main__":
    output = "/tmp/perf_test.pcap"
    count = 50000
    if len(sys.argv) > 1:
        output = sys.argv[1]
    if len(sys.argv) > 2:
        count = int(sys.argv[2])
    generate_perf_pcap(output, count)
