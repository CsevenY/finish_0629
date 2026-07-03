#!/usr/bin/env python3
"""
测试PCAP文件生成脚本

生成包含多种协议的测试PCAP文件，用于验证抓包工具的解析功能。
需要安装 scapy: pip install scapy
"""

import sys
try:
    from scapy.all import *
except ImportError:
    print("请先安装 scapy: pip install scapy")
    sys.exit(1)

def generate_test_pcap(filename="test.pcap"):
    """生成包含多种协议的测试PCAP文件"""
    packets = []

    # 1. TCP SYN (三次握手第一步)
    pkt = Ether()/IP(src="192.168.1.100", dst="93.184.216.34")/TCP(sport=12345, dport=80, flags="S")
    packets.append(pkt)

    # 2. TCP SYN-ACK
    pkt = Ether()/IP(src="93.184.216.34", dst="192.168.1.100")/TCP(sport=80, dport=12345, flags="SA")
    packets.append(pkt)

    # 3. TCP ACK
    pkt = Ether()/IP(src="192.168.1.100", dst="93.184.216.34")/TCP(sport=12345, dport=80, flags="A")
    packets.append(pkt)

    # 4. HTTP GET 请求
    pkt = Ether()/IP(src="192.168.1.100", dst="93.184.216.34")/TCP(sport=12345, dport=80, flags="PA")/Raw(load="GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    packets.append(pkt)

    # 5. HTTP 响应
    pkt = Ether()/IP(src="93.184.216.34", dst="192.168.1.100")/TCP(sport=80, dport=12345, flags="PA")/Raw(load="HTTP/1.1 200 OK\r\nContent-Length: 1270\r\n\r\n")
    packets.append(pkt)

    # 6. DNS 查询
    pkt = Ether()/IP(src="192.168.1.100", dst="8.8.8.8")/UDP(sport=54321, dport=53)/DNS(rd=1, qd=DNSQR(qname="example.com"))
    packets.append(pkt)

    # 7. DNS 响应
    pkt = Ether()/IP(src="8.8.8.8", dst="192.168.1.100")/UDP(sport=53, dport=54321)/DNS(rd=1, qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34"))
    packets.append(pkt)

    # 8. ICMP Echo Request
    pkt = Ether()/IP(src="192.168.1.100", dst="8.8.8.8")/ICMP(type=8, code=0)
    packets.append(pkt)

    # 9. ICMP Echo Reply
    pkt = Ether()/IP(src="8.8.8.8", dst="192.168.1.100")/ICMP(type=0, code=0)
    packets.append(pkt)

    # 10. ARP 请求
    pkt = Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.1.100", pdst="192.168.1.1")
    packets.append(pkt)

    # 11. ARP 应答
    pkt = Ether()/ARP(op=2, hwsrc="00:aa:bb:cc:dd:ee", psrc="192.168.1.1", hwdst="00:11:22:33:44:55", pdst="192.168.1.100")
    packets.append(pkt)

    # 12. UDP (非DNS)
    pkt = Ether()/IP(src="192.168.1.100", dst="192.168.1.200")/UDP(sport=1234, dport=5678)/Raw(load="Hello UDP")
    packets.append(pkt)

    # 13. TCP FIN
    pkt = Ether()/IP(src="192.168.1.100", dst="93.184.216.34")/TCP(sport=12345, dport=80, flags="FA")
    packets.append(pkt)

    # 14. TCP RST
    pkt = Ether()/IP(src="93.184.216.34", dst="192.168.1.100")/TCP(sport=80, dport=12345, flags="R")
    packets.append(pkt)

    # 15. IPv6 TCP
    pkt = Ether()/IPv6(src="2001:db8::1", dst="2001:db8::2")/TCP(sport=11111, dport=80, flags="S")
    packets.append(pkt)

    # 写入文件
    wrpcap(filename, packets)
    print(f"已生成测试文件: {filename}")
    print(f"共 {len(packets)} 个数据包:")
    print("  - TCP SYN/SYN-ACK/ACK (三次握手)")
    print("  - HTTP GET 请求 + HTTP 响应")
    print("  - DNS 查询 + DNS 响应")
    print("  - ICMP Echo Request/Reply")
    print("  - ARP 请求 + ARP 应答")
    print("  - UDP 数据包")
    print("  - TCP FIN/RST (连接终止)")
    print("  - IPv6 TCP SYN")

if __name__ == "__main__":
    output = "tests/test.pcap"
    if len(sys.argv) > 1:
        output = sys.argv[1]
    generate_test_pcap(output)
