// SPDX-License-Identifier: MIT
/*
 * netlink_client.c —— Netlink 客户端库实现
 * ========================================
 *
 * 【本文件职责】
 * 封装用户态与 kdiag.ko 之间所有 Netlink 通信的细节：
 * 1. 消息构造：手工拼装 Netlink 三层结构（nlmsghdr → genlmsghdr → nlattr）
 * 2. 消息发送：sendto() 推送给内核
 * 3. 消息接收：recv() 拉取回复，遍历解析属性
 * 4. Family 解析：通过 Generic Netlink 控制通道查询 "kdiag" 的数字 ID
 * 5. 多播组解析：从 family 信息中提取 "events" 多播组 ID
 * 6. 属性读写工具：addattr / attr_data / attr_type / attr_copy_string
 *
 * 【使用者】
 * - kdiagctl.c: 命令行管理工具（stat, emit-test）
 * - bpf_loader.c: BPF 事件采集器（实时上报事件）
 * - kdiagd.c: 守护进程（接收多播事件，规则匹配，生成告警）
 *
 * 【设计特点】
 * 零拷贝构造：所有数据直接在 char buf[8192] 上通过指针偏移拼装，
 * 不使用任何序列化库或中间对象。
 */

#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "netlink_client.h"

/* ---- 常量 ---- */
#define NL_BUFSZ 8192  /* Netlink 消息缓冲区大小（8KB，足够容纳所有 kdiag 消息） */

/* ---- 平台兼容性补丁 ---- */
/*
 * 以下是一组条件编译宏，用于在不同 Linux 发行版之间保持兼容。
 * 不同版本的内核头文件对 Netlink 辅助宏的定义位置可能不同，
 * 如果系统头文件没定义就自己补上。
 */

#ifndef SOL_NETLINK
#define SOL_NETLINK 270  /* setsockopt 的 Netlink 层级（某些老版本头文件没定义） */
#endif

#ifndef NLA_ALIGN
#define NLA_ALIGNTO 4
#define NLA_ALIGN(len) (((len) + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1))  /* 4字节对齐 */
#endif

#ifndef NLA_HDRLEN
#define NLA_HDRLEN ((int)NLA_ALIGN(sizeof(struct nlattr)))  /* 属性头长度（对齐后） */
#endif

#ifndef NLA_OK
#define NLA_OK(nla, len) ((len) >= (int)sizeof(struct nlattr) && \    /* 属性是否完整可读 */
                          (nla)->nla_len >= sizeof(struct nlattr) && \
                          (nla)->nla_len <= (len))
#endif

#ifndef NLA_NEXT
#define NLA_NEXT(nla, attrlen) ((attrlen) -= NLA_ALIGN((nla)->nla_len), \  /* 前进到下一个属性 */
                                (struct nlattr *)(((char *)(nla)) + \
                                NLA_ALIGN((nla)->nla_len)))
#endif

#ifndef NLA_F_NESTED
#define NLA_F_NESTED (1 << 15)        /* 嵌套属性标志 */
#endif

#ifndef NLA_F_NET_BYTEORDER
#define NLA_F_NET_BYTEORDER (1 << 14) /* 网络字节序标志 */
#endif

#ifndef NLA_TYPE_MASK
#define NLA_TYPE_MASK ~(NLA_F_NESTED | NLA_F_NET_BYTEORDER)  /* 剥离标志位，只取类型号 */
#endif

/* ================================================================
 * 第 1 部分：Netlink 属性底层读写工具
 * ================================================================ */

/*
 * attr_type —— 从 nlattr 中提取"纯净的"属性类型号
 * @nla: 指向属性的指针
 * 返回值: 去掉标志位后的 nla_type 值
 *
 * nla_type 的高位可能携带 NLA_F_NESTED / NLA_F_NET_BYTEORDER 等标志，
 * 所以不能直接拿来跟 KDIAG_ATTR_XXX 比较，必须先用 NLA_TYPE_MASK 过滤。
 */
static int attr_type(const struct nlattr *nla)
{
	return nla->nla_type & NLA_TYPE_MASK;
}

/*
 * attr_data —— 获取属性中数据区的起始指针
 * @nla: 指向属性的指针
 * 返回值: 指向数据区起始位置的 void 指针
 *
 * nlattr 结构在内存中的布局：[ nlattr 头 (4字节) | 实际数据 ]
 * 此函数跳过头部，返回数据区地址。
 */
static void *attr_data(const struct nlattr *nla)
{
	return (char *)nla + NLA_HDRLEN;
}

/*
 * attr_len —— 获取属性中数据区的长度
 * @nla: 指向属性的指针
 * 返回值: 数据区字节数（不含头部）
 *
 * nla_len 是整个属性的总长度（含头），减去 NLA_HDRLEN 就是纯数据长度。
 */
static int attr_len(const struct nlattr *nla)
{
	return nla->nla_len - NLA_HDRLEN;
}

/*
 * attr_copy_string —— 从 netlink 属性中安全地复制字符串
 * @dst:     目标缓冲区
 * @dst_len: 目标缓冲区大小
 * @nla:     源属性
 *
 * 自动处理截断和 null 结尾。如果目标缓冲区不够，截断并保证以 '\0' 结尾。
 */
static void attr_copy_string(char *dst, size_t dst_len,
                             const struct nlattr *nla)
{
	size_t len;

	if (!dst || !dst_len)
		return;

	len = attr_len(nla);
	if (len >= dst_len)
		len = dst_len - 1;

	memcpy(dst, attr_data(nla), len);
	dst[len] = '\0';
}

/* ================================================================
 * 第 2 部分：消息构造 —— addattr 系列函数（"拼积木"）
 * ================================================================
 *
 * 这些函数的共同模式：
 * 1. 计算新属性所需空间（头+数据+对齐）
 * 2. 检查缓冲区剩余空间
 * 3. 定位到消息尾部
 * 4. 写入属性头 + 数据
 * 5. 更新 nlmsg_len（消息总长度）
 */

/*
 * addattr —— 向 Netlink 消息尾部追加一个属性（底层函数）
 * @nlh:    消息头指针（构造中的消息）
 * @maxlen: 缓冲区最大容量
 * @type:   属性类型号（KDIAG_ATTR_XXX）
 * @data:   要写入的数据指针
 * @len:    数据长度（字节）
 * 返回值: 0=成功, -1=缓冲区不足
 *
 * 这是所有 addattr_xxx 变体的底层实现。
 * 每次调用相当于在消息尾巴上拼接一段 [nlattr头 | 数据]。
 */
static int addattr(struct nlmsghdr *nlh, int maxlen, int type,
                   const void *data, int len)
{
	/* 算新属性总共需要多少字节（头 + 数据，各自 4 字节对齐） */
	int attr_total = NLA_HDRLEN + NLA_ALIGN(len);
	struct nlattr *nla;

	/* 检查缓冲区是否还有足够空间 */
	if ((int)nlh->nlmsg_len + attr_total > maxlen)
		return -1;

	/* 定位到消息当前"尾巴" */
	nla = (struct nlattr *)((char *)nlh + NLMSG_ALIGN(nlh->nlmsg_len));

	/* 写入属性头 */
	nla->nla_type = type;
	nla->nla_len  = NLA_HDRLEN + len;

	/* 把数据拷贝到属性头后面 */
	memcpy((char *)nla + NLA_HDRLEN, data, len);

	/* 更新消息总长度（尾巴往后移） */
	nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + attr_total;
	return 0;
}

/*
 * addattr_u32 —— 追加一个 u32 类型的属性
 *
 * 用 addattr 包装，自动取 sizeof(v) 作为长度。
 */
static int addattr_u32(struct nlmsghdr *nlh, int maxlen, int type, uint32_t v)
{
	return addattr(nlh, maxlen, type, &v, sizeof(v));
}

/*
 * addattr_u64 —— 追加一个 u64 类型的属性
 */
static int addattr_u64(struct nlmsghdr *nlh, int maxlen, int type, uint64_t v)
{
	return addattr(nlh, maxlen, type, &v, sizeof(v));
}

/*
 * addattr_string —— 追加一个字符串类型的属性
 * @s: C 字符串（含结尾 '\0'，所以用 strlen(s)+1）
 *
 * Netlink 字符串属性通常包含结尾的 '\0'。
 */
static int addattr_string(struct nlmsghdr *nlh, int maxlen, int type,
                          const char *s)
{
	return addattr(nlh, maxlen, type, s, strlen(s) + 1);
}

/* ================================================================
 * 第 3 部分：工具函数 —— 事件类型的字符串互转
 * ================================================================ */

/*
 * kdiag_kind_name —— 事件类型枚举 → 可读字符串
 * @kind: KDIAG_KIND_SYSCALL(1) 或 KDIAG_KIND_SCHED(2)
 * 返回值: "syscall" / "sched" / "unknown"
 */
const char *kdiag_kind_name(uint32_t kind)
{
	switch (kind) {
	case KDIAG_KIND_SYSCALL:
		return "syscall";
	case KDIAG_KIND_SCHED:
		return "sched";
	default:
		return "unknown";
	}
}

/*
 * kdiag_parse_kind —— 字符串或数字 → 事件类型枚举
 * @text: 输入，"syscall"、"sched"、"1"、"2"
 * @kind: 输出参数
 * 返回值: 0=成功, <0=解析失败(-EINVAL)
 *
 * 解析策略：先尝试字符串匹配（"syscall"/"sched"），
 * 匹配不上再用 strtoul 解析数字，验证是否为合法枚举值。
 */
int kdiag_parse_kind(const char *text, uint32_t *kind)
{
	char *end = NULL;
	unsigned long value;

	if (!text || !kind)
		return -EINVAL;

	/* 先尝试字符串匹配 */
	if (!strcmp(text, "syscall")) {
		*kind = KDIAG_KIND_SYSCALL;
		return 0;
	}
	if (!strcmp(text, "sched")) {
		*kind = KDIAG_KIND_SCHED;
		return 0;
	}

	/* 字符串匹配不上，尝试数字解析 */
	errno = 0;
	value = strtoul(text, &end, 0);
	if (errno || end == text || *end != '\0')
		return -EINVAL;
	if (value != KDIAG_KIND_SYSCALL && value != KDIAG_KIND_SCHED)
		return -EINVAL;

	*kind = (uint32_t)value;
	return 0;
}

/* ================================================================
 * 第 4 部分：消息发送 —— 构造并发送一条 Netlink 请求
 * ================================================================ */

/*
 * send_genl_cmd —— 构造一条 Netlink 消息并通过 socket 发送
 * @c:     客户端句柄（提供 fd 和 family_id）
 * @cmd:   命令号（KDIAG_CMD_XXX）
 * @flags: 额外的 nlmsg_flags（如 NLM_F_ACK）
 * @fill:  回调函数，负责填充消息内容（属性列表）。可为 NULL 表示无属性
 * @arg:   传给 fill 回调的参数（通常是事件指针或规则参数）
 * 返回值: 0=发送成功, <0=错误码
 *
 * 【三层信封构造过程】
 * 1. 清零 buf[]，在外层信封填 nlmsghdr（长度、类型、标志、序列号）
 * 2. 在外层信封后面填 genlmsghdr（命令号、版本号）
 * 3. 调用 fill 回调，由调用方往尾巴上拼接属性（addattr 拼积木）
 * 4. sendto() 整块发出
 *
 * 这是所有"往外发"操作的统一入口。stat/emit-test/report 都走这里。
 */
static int send_genl_cmd(struct kdiag_client *c, int cmd, int flags,
                         void (*fill)(struct nlmsghdr *, int, void *),
                         void *arg)
{
	char buf[NL_BUFSZ];
	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	struct genlmsghdr *ghdr;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	int ret;

	/* ① 清零整块缓冲区 */
	memset(buf, 0, sizeof(buf));

	/* ② 写入外层信封 (nlmsghdr) */
	nlh->nlmsg_len   = NLMSG_LENGTH(GENL_HDRLEN);  /* 初始长度：只含头部 */
	nlh->nlmsg_type  = c->family_id;                /* 目标协议族：kdiag */
	nlh->nlmsg_flags = NLM_F_REQUEST | flags;       /* 请求标志 + 额外标志 */
	nlh->nlmsg_seq   = ++c->seq;                    /* 递增序列号（用于匹配回复） */

	/* ③ 写入内层信封 (genlmsghdr)，紧跟在 nlmsghdr 后面 */
	ghdr = (struct genlmsghdr *)NLMSG_DATA(nlh);
	ghdr->cmd     = cmd;                    /* 命令号 */
	ghdr->version = KDIAG_GENL_VERSION;     /* 协议版本 */

	/* ④ 调用方通过 fill 回调填入具体属性 */
	if (fill)
		fill(nlh, sizeof(buf), arg);

	/* ⑤ 发送消息（nl_pid=0 表示发给内核） */
	ret = sendto(c->fd, nlh, nlh->nlmsg_len, 0,
	             (struct sockaddr *)&sa, sizeof(sa));
	return ret < 0 ? -errno : 0;
}

/* ================================================================
 * 第 5 部分：消息接收 —— 解析回复
 * ================================================================ */

/*
 * recv_ack —— 接收内核的 ACK（确认）或错误回复
 * @fd: socket 文件描述符
 * 返回值: 0=ACK 成功, <0=错误码（负的 errno）
 *
 * NLMSG_ERROR 消息有两种含义：
 *   err->error == 0：ACK，操作成功
 *   err->error < 0： 真正的错误（比如 -EINVAL）
 *
 * 类比：发挂号信后收到的"回执"——回执上可能写"已签收"（ACK）或"查无此人"（错误）。
 */
static int recv_ack(int fd)
{
	char buf[NL_BUFSZ];
	int len = recv(fd, buf, sizeof(buf), 0);

	if (len < 0)
		return -errno;

	/* 遍历回复中可能包含的多条 Netlink 消息 */
	for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	     NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		if (nlh->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
			return err->error;  /* 0=ACK, 负数=真正的错误 */
		}
	}

	return 0;
}

/* ================================================================
 * 第 6 部分：多播组解析
 * ================================================================ */

/*
 * parse_mcast_groups —— 从 CTRL_ATTR_MCAST_GROUPS 属性中提取 "events" 多播组 ID
 * @groups:    指向多播组列表属性
 * @events_id: 输出参数，接收 "events" 组的数字 ID
 *
 * 【嵌套结构说明】
 * CTRL_ATTR_MCAST_GROUPS 是一个嵌套属性（NLA_F_NESTED），
 * 里面包含多个子属性，每个子属性代表一个多播组，
 * 每个子属性内部又包含 CTRL_ATTR_MCAST_GRP_NAME 和 CTRL_ATTR_MCAST_GRP_ID。
 *
 * 本函数遍历找到 name="events" 的组，取出它的数字 ID。
 */
static void parse_mcast_groups(const struct nlattr *groups, int *events_id)
{
	int rem = attr_len(groups);
	struct nlattr *grp;

	/* 外层遍历：每个 grp 是一个多播组 */
	for (grp = (struct nlattr *)attr_data(groups);
	     NLA_OK(grp, rem);
	     grp = NLA_NEXT(grp, rem)) {
		int grem = attr_len(grp);
		struct nlattr *ga;
		char name[64] = {};
		uint32_t id = 0;

		/* 内层遍历：每个 ga 是组内的一个字段（名称或 ID） */
		for (ga = (struct nlattr *)attr_data(grp);
		     NLA_OK(ga, grem);
		     ga = NLA_NEXT(ga, grem)) {
			switch (attr_type(ga)) {
			case CTRL_ATTR_MCAST_GRP_NAME:
				attr_copy_string(name, sizeof(name), ga);
				break;
			case CTRL_ATTR_MCAST_GRP_ID:
				if (attr_len(ga) >= (int)sizeof(id))
					memcpy(&id, attr_data(ga), sizeof(id));
				break;
			}
		}

		/* 找到名为 "events" 的组，记录它的 ID */
		if (!strcmp(name, KDIAG_MCGRP_EVENTS) && id)
			*events_id = (int)id;
	}
}

/* ================================================================
 * 第 7 部分：Family 解析 —— 查 "kdiag" 的数字 ID
 * ================================================================ */

/*
 * resolve_family_info —— 通过 Generic Netlink 控制通道查询 "kdiag" 的信息
 * @c:      客户端句柄（输出参数: family_id, events_mcast_id）
 * @family: 协议族名称（"kdiag"）
 * 返回值: 0=找到, <0=未找到或通信失败
 *
 * 【工作原理】
 * 1. 向 GENL_ID_CTRL（Netlink 控制通道）发送 CTRL_CMD_GETFAMILY 请求
 * 2. 请求属性中包含 CTRL_ATTR_FAMILY_NAME = "kdiag"
 * 3. 内核回复中包含：
 *    - CTRL_ATTR_FAMILY_ID:        "kdiag" 的数字 ID
 *    - CTRL_ATTR_MCAST_GROUPS:     多播组列表（嵌套属性）
 * 4. 解析回复，把 family_id 和 events_mcast_id 填入 c 结构体
 *
 * 【类比】
 * 你打电话到总机说"帮我查一下 kdiag 的分机号"，
 * 总机回复"kdiag 的分机号是 22，它有一个叫 events 的广播频道，频道号是 1"。
 */
static int resolve_family_info(struct kdiag_client *c, const char *family)
{
	char buf[NL_BUFSZ];
	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	struct genlmsghdr *ghdr;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	int ret, len;

	memset(buf, 0, sizeof(buf));

	/* 构造查询请求 */
	nlh->nlmsg_len   = NLMSG_LENGTH(GENL_HDRLEN);
	nlh->nlmsg_type  = GENL_ID_CTRL;          /* 发给控制通道，不是 kdiag */
	nlh->nlmsg_flags = NLM_F_REQUEST;
	nlh->nlmsg_seq   = ++c->seq;

	ghdr = (struct genlmsghdr *)NLMSG_DATA(nlh);
	ghdr->cmd     = CTRL_CMD_GETFAMILY;        /* "查询 family 信息" */
	ghdr->version = 1;

	/* 告诉内核我们要查 "kdiag" 这个 family */
	addattr_string(nlh, sizeof(buf), CTRL_ATTR_FAMILY_NAME, family);

	/* 发送查询 */
	ret = sendto(c->fd, nlh, nlh->nlmsg_len, 0,
	             (struct sockaddr *)&sa, sizeof(sa));
	if (ret < 0)
		return -errno;

	/* 接收回复 */
	len = recv(c->fd, buf, sizeof(buf), 0);
	if (len < 0)
		return -errno;

	/* 解析回复 */
	for (nlh = (struct nlmsghdr *)buf;
	     NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		int attrlen;
		struct nlattr *attr;

		if (nlh->nlmsg_type == NLMSG_ERROR)
			return -ENOENT;  /* family 不存在 */

		ghdr   = (struct genlmsghdr *)NLMSG_DATA(nlh);
		attr   = (struct nlattr *)((char *)ghdr + GENL_HDRLEN);
		attrlen = nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);

		for (; NLA_OK(attr, attrlen); attr = NLA_NEXT(attr, attrlen)) {
			switch (attr_type(attr)) {
			case CTRL_ATTR_FAMILY_ID:
				/* 拿到 kdiag 的数字 ID */
				if (attr_len(attr) >= (int)sizeof(uint16_t)) {
					uint16_t id;
					memcpy(&id, attr_data(attr), sizeof(id));
					c->family_id = id;
				}
				break;
			case CTRL_ATTR_MCAST_GROUPS:
				/* 解析多播组列表，找到 "events" 的 ID */
				parse_mcast_groups(attr, &c->events_mcast_id);
				break;
			}
		}
	}

	return c->family_id > 0 ? 0 : -ENOENT;
}

/* ================================================================
 * 第 8 部分：客户端生命周期管理
 * ================================================================ */

/*
 * kdiag_client_open —— 打开与 kdiag.ko 的 Netlink 连接
 * @c: 客户端句柄（输出参数）
 * 返回值: 0=成功, <0=错误码
 *
 * 【三步初始化】
 * 1. socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC): 创建通向内核的"门"
 * 2. bind(): 给门贴上门牌号（让内核知道从哪个地址回复）
 * 3. resolve_family_info("kdiag"): 查 kdiag 的数字 ID 和多播组 ID
 *
 * 失败时会自动关闭已打开的资源。
 */
int kdiag_client_open(struct kdiag_client *c)
{
	struct sockaddr_nl local = { .nl_family = AF_NETLINK };
	int ret;

	memset(c, 0, sizeof(*c));
	c->fd = -1;

	/* ① 创建 Netlink socket —— 通向内核的"门" */
	c->fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	if (c->fd < 0)
		return -errno;

	/* ② 绑定地址 —— 让内核知道"回复送到哪" */
	if (bind(c->fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		ret = -errno;
		close(c->fd);
		c->fd = -1;
		return ret;
	}

	/* ③ 查询 "kdiag" 的数字 ID 和多播组 ID */
	ret = resolve_family_info(c, KDIAG_GENL_NAME);
	if (ret) {
		close(c->fd);
		c->fd = -1;
		return ret;
	}

	return 0;
}

/*
 * kdiag_client_close —— 关闭 Netlink 连接
 * @c: 客户端句柄
 *
 * 安全关闭 socket，将 fd 置为 -1。可对已关闭的连接重复调用。
 */
void kdiag_client_close(struct kdiag_client *c)
{
	if (c && c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
}

/* ================================================================
 * 第 9 部分：多播组订阅
 * ================================================================ */

/*
 * kdiag_client_join_events —— 加入 "events" 多播组
 * @c: 客户端句柄
 * 返回值: 0=成功, <0=错误码
 *
 * 调用 setsockopt(NETLINK_ADD_MEMBERSHIP) 后，
 * 进程的 recv() 就能收到 kdiag.ko 多播出来的事件消息。
 *
 * 只有 kdiagd（守护进程）需要这个——它要持续监听事件流。
 * kdiagctl 不需要（它只发 stat 查询，走的是单播回复）。
 */
int kdiag_client_join_events(struct kdiag_client *c)
{
	int group = c->events_mcast_id;

	if (group <= 0)
		return -ENOENT;

	if (setsockopt(c->fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
	               &group, sizeof(group)) < 0)
		return -errno;

	return 0;
}

/* ================================================================
 * 第 10 部分：事件上报
 * ================================================================ */

/*
 * fill_event_report —— send_genl_cmd 的 fill 回调：填充事件属性
 * @nlh:    消息头
 * @maxlen: 缓冲区大小
 * @arg:    指向 kdiag_user_event 结构体的指针
 *
 * 将 kdiag_user_event 的各个字段逐一 addattr 到消息中。
 * 注意：所有字段都传，内核侧 kdiag_cmd_event_report() 会按需提取。
 */
static void fill_event_report(struct nlmsghdr *nlh, int maxlen, void *arg)
{
	const struct kdiag_user_event *e = arg;

	addattr_u32(nlh, maxlen, KDIAG_ATTR_PID,      e->pid);
	addattr_u32(nlh, maxlen, KDIAG_ATTR_KIND,     e->kind);
	addattr_u64(nlh, maxlen, KDIAG_ATTR_VALUE_NS, e->value_ns);
	addattr_string(nlh, maxlen, KDIAG_ATTR_COMM,  e->comm);
	addattr_string(nlh, maxlen, KDIAG_ATTR_MESSAGE, e->message);
	addattr_u64(nlh, maxlen, KDIAG_ATTR_LOST,     e->lost);
}

/*
 * kdiag_event_report —— 向内核上报一条事件
 * @c:        客户端句柄
 * @event:    要上报的事件
 * @wait_ack: 是否等待 ACK（1=等, 0=不等）
 * 返回值: 0=成功, <0=错误码
 *
 * 【性能设计】
 * wait_ack=0：sendto() 后立即返回，不阻塞等回复。
 * 这是 bpf_loader 的高性能模式——每秒可能有成千上万的事件，
 * 逐个等 ACK 会严重拖慢采集。
 *
 * wait_ack=1：阻塞等待内核 ACK 后再返回。
 * kdiagctl emit-test 用这个模式——测试命令不需要高吞吐。
 */
int kdiag_event_report(struct kdiag_client *c,
                       const struct kdiag_user_event *event,
                       int wait_ack)
{
	int ret;

	if (!c || !event)
		return -EINVAL;

	/* 发送 KDIAG_CMD_EVENT_REPORT 消息 */
	ret = send_genl_cmd(c, KDIAG_CMD_EVENT_REPORT,
	                    wait_ack ? NLM_F_ACK : 0,
	                    fill_event_report, (void *)event);
	if (ret || !wait_ack)
		return ret;

	/* 如果需要 ACK，阻塞等待 */
	return recv_ack(c->fd);
}

/*
 * kdiag_emit_test_cli —— 发送一条测试事件（始终等待 ACK）
 * @c:     客户端句柄
 * @event: 测试事件
 * 返回值: 0=成功, <0=错误码
 *
 * 对 kdiag_event_report(c, event, 1) 的简单包装。
 */
int kdiag_emit_test_cli(struct kdiag_client *c,
                        const struct kdiag_user_event *event)
{
	return kdiag_event_report(c, event, 1);
}

/* ================================================================
 * 第 11 部分：事件接收与解析
 * ================================================================ */

/*
 * parse_event_attrs —— 从 Netlink 消息中解析出事件属性
 * @nlh:   收到的消息
 * @event: 输出参数，解析结果写入此处
 * 返回值: 1=成功解析（含必填字段）, 0=缺少必填字段
 *
 * 跳过两层信封，遍历属性列表，按 nla_type 匹配提取各字段。
 * 这是发送时 fill_event_report() 的逆操作（拆积木）。
 */
static int parse_event_attrs(struct nlmsghdr *nlh,
                             struct kdiag_user_event *event)
{
	struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
	struct nlattr *attr = (struct nlattr *)((char *)gh + GENL_HDRLEN);
	int attrlen = nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
	int have_kind = 0, have_value = 0;

	memset(event, 0, sizeof(*event));

	/* 遍历所有属性，按类型号匹配提取 */
	for (; NLA_OK(attr, attrlen); attr = NLA_NEXT(attr, attrlen)) {
		switch (attr_type(attr)) {
		case KDIAG_ATTR_PID:
			if (attr_len(attr) >= (int)sizeof(event->pid))
				memcpy(&event->pid, attr_data(attr), sizeof(event->pid));
			break;
		case KDIAG_ATTR_KIND:
			if (attr_len(attr) >= (int)sizeof(event->kind)) {
				memcpy(&event->kind, attr_data(attr), sizeof(event->kind));
				have_kind = 1;
			}
			break;
		case KDIAG_ATTR_VALUE_NS:
			if (attr_len(attr) >= (int)sizeof(event->value_ns)) {
				memcpy(&event->value_ns, attr_data(attr),
				       sizeof(event->value_ns));
				have_value = 1;
			}
			break;
		case KDIAG_ATTR_LOST:
			if (attr_len(attr) >= (int)sizeof(event->lost))
				memcpy(&event->lost, attr_data(attr), sizeof(event->lost));
			break;
		case KDIAG_ATTR_COMM:
			attr_copy_string(event->comm, sizeof(event->comm), attr);
			break;
		case KDIAG_ATTR_MESSAGE:
			attr_copy_string(event->message, sizeof(event->message), attr);
			break;
		}
	}

	/* 必须有 kind 和 value_ns 才算一条有效事件 */
	return have_kind && have_value ? 1 : 0;
}

/*
 * kdiag_recv_event —— 接收一条多播事件
 * @c:     客户端句柄（必须已加入多播组）
 * @event: 输出参数
 * 返回值: >0=成功解析事件, 0=无有效事件, <0=错误码
 *
 * 【处理流程】
 * 1. recv() 阻塞等待消息
 * 2. 遍历消息链表（可能一次收到多条）
 * 3. 跳过 NLMSG_ERROR
 * 4. 匹配 cmd == KDIAG_CMD_EVENT_EMIT 的消息
 * 5. 调用 parse_event_attrs 解析属性
 *
 * kdiagd 的主循环就是反复调用这个函数。
 */
int kdiag_recv_event(struct kdiag_client *c, struct kdiag_user_event *event)
{
	char buf[NL_BUFSZ];
	int len;

	len = recv(c->fd, buf, sizeof(buf), 0);
	if (len < 0)
		return -errno;

	for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	     NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		struct genlmsghdr *gh;

		if (nlh->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
			return err->error;
		}

		gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
		/* 只处理多播事件推送消息 */
		if (gh->cmd != KDIAG_CMD_EVENT_EMIT)
			continue;

		return parse_event_attrs(nlh, event);
	}

	return 0;
}

/* ================================================================
 * 第 12 部分：stat 命令实现
 * ================================================================ */

/*
 * kdiag_stat_get_cli —— 查询桥接计数器并打印
 * @c: 客户端句柄
 * 返回值: 0=成功, <0=错误码
 *
 * 【处理流程】
 * 1. send_genl_cmd(KDIAG_CMD_STAT_GET) —— 发送查询，无 fill 回调
 * 2. recv() —— 接收回复
 * 3. 解析回复中的 EVENT_COUNT / DROP_COUNT / MESSAGE 属性
 * 4. printf 打印结果
 *
 * 对应命令行：kdiagctl stat
 */
int kdiag_stat_get_cli(struct kdiag_client *c)
{
	char buf[NL_BUFSZ];
	uint64_t events = 0, drops = 0;
	char message[KDIAG_MSG_LEN] = {};
	int ret, len;

	/* ① 发送查询命令（不需要任何属性） */
	ret = send_genl_cmd(c, KDIAG_CMD_STAT_GET, 0, NULL, NULL);
	if (ret)
		return ret;

	/* ② 接收回复 */
	len = recv(c->fd, buf, sizeof(buf), 0);
	if (len < 0)
		return -errno;

	/* ③ 解析回复中的属性 */
	for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	     NLMSG_OK(nlh, len);
	     nlh = NLMSG_NEXT(nlh, len)) {
		struct genlmsghdr *gh;
		struct nlattr *attr;
		int attrlen;

		if (nlh->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
			return err->error;
		}

		gh      = (struct genlmsghdr *)NLMSG_DATA(nlh);
		attr    = (struct nlattr *)((char *)gh + GENL_HDRLEN);
		attrlen = nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);

		for (; NLA_OK(attr, attrlen); attr = NLA_NEXT(attr, attrlen)) {
			switch (attr_type(attr)) {
			case KDIAG_ATTR_EVENT_COUNT:
				if (attr_len(attr) >= (int)sizeof(events))
					memcpy(&events, attr_data(attr), sizeof(events));
				break;
			case KDIAG_ATTR_DROP_COUNT:
				if (attr_len(attr) >= (int)sizeof(drops))
					memcpy(&drops, attr_data(attr), sizeof(drops));
				break;
			case KDIAG_ATTR_MESSAGE:
				attr_copy_string(message, sizeof(message), attr);
				break;
			}
		}
	}

	/* ④ 打印结果 */
	printf("message=%s events=%llu drops=%llu\n", message,
	       (unsigned long long)events, (unsigned long long)drops);
	return 0;
}
