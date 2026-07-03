/**
 * @file    test_parser.c
 * @brief   协议解析单元测试
 *
 * 构造测试数据包,验证parser.c各层解析是否正确。
 */

#include "../include/parser.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

static int test_count = 0;
static int test_pass  = 0;

#define TEST(name) printf("  [测试] %s ... ", name); test_count++
#define PASS() do { printf("通过\n"); test_pass++; } while(0)
#define FAIL(msg) do { printf("失败: %s\n", msg); } while(0)

/* 构造一个最小的TCP/IP数据包 */
static void build_tcp_packet(uint8_t *buf, int *len)
{
    /* 以太网头 (14字节) */
    uint8_t eth[14] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  /* dst MAC */
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,  /* src MAC */
        0x08, 0x00                            /* EtherType = IPv4 */
    };
    memcpy(buf, eth, 14);

    /* IPv4头 (20字节) */
    uint8_t ip[20] = {
        0x45,                          /* version=4, IHL=5 */
        0x00,                          /* TOS */
        0x00, 0x28,                    /* 总长度 40 */
        0x00, 0x01,                    /* 标识 */
        0x00, 0x00,                    /* 不分片 */
        0x40,                          /* TTL=64 */
        0x06,                          /* 协议=TCP */
        0x00, 0x00,                    /* 校验和(忽略) */
        0xc0, 0xa8, 0x01, 0x64,       /* 源IP 192.168.1.100 */
        0x5d, 0xb8, 0xd8, 0x22        /* 目的IP 93.184.216.34 */
    };
    memcpy(buf + 14, ip, 20);

    /* TCP头 (20字节) */
    uint8_t tcp[20] = {
        0x30, 0x39,                    /* 源端口 12345 */
        0x00, 0x50,                    /* 目的端口 80 */
        0x00, 0x00, 0x00, 0x01,       /* 序列号 */
        0x00, 0x00, 0x00, 0x00,       /* 确认号 */
        0x50,                          /* 数据偏移=5 (20字节) */
        0x02,                          /* 标志位 SYN */
        0xff, 0xff,                    /* 窗口大小 */
        0x00, 0x00,                    /* 校验和 */
        0x00, 0x00                     /* 紧急指针 */
    };
    memcpy(buf + 34, tcp, 20);

    *len = 54;
}

/* 构造ARP请求数据包 */
static void build_arp_packet(uint8_t *buf, int *len)
{
    /* 以太网头 */
    uint8_t eth[14] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  /* 广播MAC */
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  /* 源MAC */
        0x08, 0x06                            /* EtherType = ARP */
    };
    memcpy(buf, eth, 14);

    /* ARP头 (28字节) */
    uint8_t arp[28] = {
        0x00, 0x01,                    /* 硬件类型 Ethernet */
        0x08, 0x00,                    /* 协议类型 IPv4 */
        0x06,                          /* 硬件地址长度 */
        0x04,                          /* 协议地址长度 */
        0x00, 0x01,                    /* 操作码: 请求 */
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  /* 发送方MAC */
        0xc0, 0xa8, 0x01, 0x64,       /* 发送方IP 192.168.1.100 */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 目标MAC */
        0xc0, 0xa8, 0x01, 0x01        /* 目标IP 192.168.1.1 */
    };
    memcpy(buf + 14, arp, 28);

    *len = 42;
}

int main(void)
{
    printf("\n========== 协议解析单元测试 ==========\n\n");

    /* 测试1: TCP数据包解析 */
    {
        TEST("TCP数据包解析");
        uint8_t buf[128];
        int len;
        build_tcp_packet(buf, &len);

        packet_info_t pkt;
        parse_packet(buf, len, len, (struct timeval){0, 0}, &pkt);

        int ok = 1;
        if (pkt.eth_type != ETHERTYPE_IPV4) { FAIL("EtherType错误"); ok = 0; }
        if (pkt.ip_proto != IPPROTO_TCP) { FAIL("协议号错误"); ok = 0; }
        if (pkt.src_port != 12345) { FAIL("源端口错误"); ok = 0; }
        if (pkt.dst_port != 80) { FAIL("目的端口错误"); ok = 0; }
        if (!(pkt.tcp_flags & TH_SYN)) { FAIL("TCP标志位SYN未设置"); ok = 0; }
        if (strcmp(pkt.src_ip, "192.168.1.100") != 0) { FAIL("源IP错误"); ok = 0; }
        if (strcmp(pkt.dst_ip, "93.184.216.34") != 0) { FAIL("目的IP错误"); ok = 0; }
        if (ok) PASS();
    }

    /* 测试2: ARP数据包解析 */
    {
        TEST("ARP请求数据包解析");
        uint8_t buf[128];
        int len;
        build_arp_packet(buf, &len);

        packet_info_t pkt;
        parse_packet(buf, len, len, (struct timeval){0, 0}, &pkt);

        int ok = 1;
        if (pkt.eth_type != ETHERTYPE_ARP) { FAIL("EtherType应为ARP"); ok = 0; }
        if (strstr(pkt.proto_name, "ARP Request") == NULL) { FAIL("应为ARP Request"); ok = 0; }
        if (ok) PASS();
    }

    /* 测试3: MAC地址转字符串 */
    {
        TEST("MAC地址转字符串");
        uint8_t mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
        char buf[18];
        mac_to_string(mac, buf, sizeof(buf));
        if (strcmp(buf, "00:11:22:33:44:55") == 0) PASS();
        else FAIL("MAC字符串转换错误");
    }

    /* 测试4: TCP标志位转字符串 */
    {
        TEST("TCP标志位转字符串");
        char buf[32];
        tcp_flags_to_string(TH_SYN | TH_ACK, buf, sizeof(buf));
        if (strstr(buf, "SYN") && strstr(buf, "ACK")) PASS();
        else FAIL("标志位字符串错误");
    }

    /* 测试5: 空数据包处理 */
    {
        TEST("空数据包处理");
        packet_info_t pkt;
        parse_packet(NULL, 0, 0, (struct timeval){0, 0}, &pkt);
        if (pkt.parsed_ok == 0) PASS();
        else FAIL("空数据包应解析失败");
    }

    /* 测试6: 过短数据包处理 */
    {
        TEST("过短数据包处理");
        uint8_t small[5] = {1, 2, 3, 4, 5};
        packet_info_t pkt;
        parse_packet(small, 5, 5, (struct timeval){0, 0}, &pkt);
        if (pkt.parsed_ok == 0) PASS();
        else FAIL("过短数据包应解析失败");
    }

    printf("\n========== 测试结果 ==========\n");
    printf("通过: %d / %d\n", test_pass, test_count);
    printf("==============================\n\n");

    return (test_pass == test_count) ? 0 : 1;
}
