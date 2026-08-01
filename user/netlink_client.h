/* SPDX-License-Identifier: MIT */
#ifndef NETLINK_CLIENT_H
#define NETLINK_CLIENT_H
/*
 * netlink_client.h —— Netlink 客户端库头文件
 * ==========================================
 *
 * 【用途】
 * 提供 Netlink 通信的客户端封装，供 kdiagctl、kdiagd、bpf_loader 共用。
 *
 * 【设计思路】
 * 三个用户态程序（kdiagctl、kdiagd、bpf_loader）都需要跟 kdiag.ko 通信，
 * 所以把 socket 创建、family 解析、消息收发等公共逻辑抽到这个库中。
 */

#include <stdint.h>
#include "kdiag_uapi.h"

/* ---- kdiag_client —— 客户端连接句柄 ---- */
/*
 * 保存一次 Netlink 连接的所有上下文信息：
 *   fd:              Netlink socket 的文件描述符（"门"）
 *   family_id:       "kdiag" 协议族的数字 ID（用户态查到的"分机号"）
 *   events_mcast_id: "events" 多播组的数字 ID（用于加入多播组）
 *   seq:             消息序列号（每次发送递增，用于匹配请求与回复）
 */
struct kdiag_client {
	int      fd;               /* Netlink socket 文件描述符 */
	int      family_id;        /* "kdiag" 协议族 ID */
	int      events_mcast_id;  /* "events" 多播组 ID */
	uint32_t seq;              /* 消息序列号 */
};

/* ---- kdiag_user_event —— 用户态事件结构体 ---- */
/*
 * 与内核 struct kdiag_event 对应，但使用标准 C 类型。
 * bpf_loader 采集到事件后填充此结构，再通过 kdiag_event_report() 上报。
 */
struct kdiag_user_event {
	uint32_t pid;                     /* 进程 PID */
	uint32_t kind;                    /* 事件类型（KDIAG_KIND_SYSCALL 或 KDIAG_KIND_SCHED） */
	uint64_t value_ns;                /* 延迟值（纳秒） */
	uint64_t lost;                    /* BPF 端累计丢失事件数 */
	char     comm[KDIAG_COMM_LEN];   /* 进程名 */
	char     message[KDIAG_MSG_LEN]; /* 附加描述信息 */
};

/* ---- 客户端生命周期 ---- */

/*
 * kdiag_client_open —— 打开与 kdiag.ko 的 Netlink 连接
 * @c: 客户端句柄（输出参数，会被清零后初始化）
 * 返回值: 0=成功, <0=错误码
 *
 * 内部做了三件事：
 * 1. socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC) —— 创建通向内核的门
 * 2. bind() —— 给门贴上门牌号
 * 3. resolve_family_info("kdiag") —— 查"kdiag"的数字 ID
 */
int kdiag_client_open(struct kdiag_client *c);

/*
 * kdiag_client_close —— 关闭 Netlink 连接
 * @c: 客户端句柄
 *
 * 关闭 socket 并重置 fd 为 -1。可以安全地多次调用。
 */
void kdiag_client_close(struct kdiag_client *c);

/* ---- 事件收发 ---- */

/*
 * kdiag_client_join_events —— 加入 "events" 多播组
 * @c: 客户端句柄（必须先调 kdiag_client_open）
 * 返回值: 0=成功, <0=错误码
 *
 * 调用后，recv() 就能收到 kdiag.ko 多播的事件消息。
 * kdiagd 用这个来订阅实时事件流。
 */
int kdiag_client_join_events(struct kdiag_client *c);

/*
 * kdiag_event_report —— 向内核上报一条事件
 * @c:       客户端句柄
 * @event:   要上报的事件数据
 * @wait_ack: 是否等待内核 ACK（1=等待, 0=不等待）
 * 返回值: 0=成功, <0=错误码
 *
 * bpf_loader 从 ring buffer 读到事件后调用此函数上报。
 * wait_ack=0 时只发送不等回复（高性能模式），wait_ack=1 会阻塞等 ACK。
 */
int kdiag_event_report(struct kdiag_client *c,
                       const struct kdiag_user_event *event,
                       int wait_ack);

/*
 * kdiag_recv_event —— 接收一条多播事件
 * @c:     客户端句柄（必须先加入多播组）
 * @event: 输出参数，接收解析后的事件数据
 * 返回值: >0=成功解析, 0=无有效事件, <0=错误码
 *
 * 阻塞等待直到收到一条事件或超时。kdiagd 用这个来接收实时事件流。
 */
int kdiag_recv_event(struct kdiag_client *c, struct kdiag_user_event *event);

/* ---- CLI 命令 ---- */

/*
 * kdiag_stat_get_cli —— 执行 "stat" 命令（查询桥接计数器）
 * @c: 客户端句柄
 * 返回值: 0=成功, <0=错误码
 *
 * 发送 KDIAG_CMD_STAT_GET，等待回复，打印 event_count 和 drop_count。
 */
int kdiag_stat_get_cli(struct kdiag_client *c);

/*
 * kdiag_emit_test_cli —— 执行 "emit-test" 命令（发送一条测试事件）
 * @c:     客户端句柄
 * @event: 要发送的测试事件
 * 返回值: 0=成功, <0=错误码
 *
 * 发送 KDIAG_CMD_EVENT_REPORT 并等待 ACK。
 * 用于测试 bpf_loader → kdiag.ko → kdiagd 链路是否通畅。
 */
int kdiag_emit_test_cli(struct kdiag_client *c,
                        const struct kdiag_user_event *event);

/* ---- 工具函数 ---- */

/*
 * kdiag_kind_name —— 将事件类型枚举值转为可读字符串
 * @kind: KDIAG_KIND_SYSCALL 或 KDIAG_KIND_SCHED
 * 返回值: "syscall" / "sched" / "unknown"
 */
const char *kdiag_kind_name(uint32_t kind);

/*
 * kdiag_parse_kind —— 将字符串或数字解析为事件类型枚举值
 * @text: 输入，"syscall"、"sched" 或 "1"、"2"
 * @kind: 输出参数，接收解析后的枚举值
 * 返回值: 0=成功, <0=解析失败
 */
int kdiag_parse_kind(const char *text, uint32_t *kind);

#endif
