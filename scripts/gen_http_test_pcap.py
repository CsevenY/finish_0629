#!/usr/bin/env python3
"""
生成包含5个以上HTTP请求/响应对的测试PCAP文件
用于验证验收标准2: HTTP流量组能完整提取5个以上真实网页请求的请求/响应对
"""
import sys
try:
    from scapy.all import *
except ImportError:
    print("请先安装 scapy: pip install scapy")
    sys.exit(1)

def generate_http_test_pcap(filename="tests/test_http_pairs.pcap"):
    """生成5对HTTP请求/响应"""
    packets = []
    
    # 5个不同的HTTP请求/响应对
    http_pairs = [
        # 配对1: GET / 首页
        ("GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
         "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1270\r\n\r\n"),
        # 配对2: GET /about.html
        ("GET /about.html HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: curl/7.68.0\r\n\r\n",
         "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 512\r\n\r\n"),
        # 配对3: GET /api/data (404)
        ("GET /api/data HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
         "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n"),
        # 配对4: POST /login
        ("POST /login HTTP/1.1\r\nHost: www.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=123",
         "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\n\r\n"),
        # 配对5: GET /style.css
        ("GET /style.css HTTP/1.1\r\nHost: www.example.com\r\n\r\n",
         "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 2048\r\n\r\n"),
        # 配对6: GET /image.png (500)
        ("GET /image.png HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n",
         "HTTP/1.1 500 Internal Server Error\r\n\r\n"),
    ]
    
    base_port = 10000
    for i, (req, resp) in enumerate(http_pairs):
        port = base_port + i
        # TCP三次握手
        packets.append(Ether()/IP(src="192.168.1.100", dst="93.184.216.34")/TCP(sport=port, dport=80, flags="S"))
        packets.append(Ether()/IP(src="93.184.216.34", dst="192.168.1.100")/TCP(sport=80, dport=port, flags="SA"))
        packets.append(Ether()/IP(src="192.168.1.100", dst="93.184.216.34")/TCP(sport=port, dport=80, flags="A"))
        # HTTP请求
        packets.append(Ether()/IP(src="192.168.1.100", dst="93.184.216.34")/TCP(sport=port, dport=80, flags="PA")/Raw(load=req.encode()))
        # HTTP响应
        packets.append(Ether()/IP(src="93.184.216.34", dst="192.168.1.100")/TCP(sport=80, dport=port, flags="PA")/Raw(load=resp.encode()))
    
    wrpcap(filename, packets)
    print(f"已生成HTTP测试文件: {filename}")
    print(f"共 {len(packets)} 个数据包, {len(http_pairs)} 对HTTP请求/响应")

if __name__ == "__main__":
    output = "tests/test_http_pairs.pcap"
    if len(sys.argv) > 1:
        output = sys.argv[1]
    generate_http_test_pcap(output)
