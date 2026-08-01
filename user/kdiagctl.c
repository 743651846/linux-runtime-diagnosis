// SPDX-License-Identifier: MIT
/*
 * kdiagctl.c —— kdiag 命令行管理工具
 * ===================================
 *
 * 【用途】
 * 用户通过命令行与 kdiag.ko 内核模块交互：
 *  - kdiagctl stat          查询桥接计数器（event_count/drop_count）
 *  - kdiagctl emit-test ... 发送一条测试事件（验证链路通畅）
 *
 * 【与各组件的关系】
 *   kdiagctl ── sendto() ──► kdiag.ko (内核)
 *       ▲                        │
 *       └── recv() ◄─────────────┘ (单播回复)
 *
 * 【使用示例】
 *   sudo kdiagctl stat
 *   sudo kdiagctl emit-test syscall 0 10000000 kdiag-test
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "netlink_client.h"

/*
 * usage —— 打印使用帮助
 * @prog: 程序名称（argv[0]）
 *
 * 当参数不正确时显示支持的子命令格式。
 */
static void usage(const char *prog)
{
	fprintf(stderr,
	        "Usage:\n"
	        "  %s stat\n"                                          /* 查询计数器 */
	        "  %s emit-test <sched|syscall> <pid|0> <value_ns> [comm]\n",  /* 发送测试事件 */
	        prog, prog);
}

/*
 * main —— 程序入口
 * =================
 *
 * 【执行流程】
 * 1. 检查命令行参数数量
 * 2. kdiag_client_open() —— 建立与 kdiag.ko 的连接
 * 3. 根据子命令 (argv[1]) 分发：
 *    - "stat":      kdiag_stat_get_cli()
 *    - "emit-test": 解析参数 → 构造事件 → kdiag_emit_test_cli()
 * 4. kdiag_client_close() —— 关闭连接
 *
 * 返回值: 0=成功, 1=失败
 */
int main(int argc, char **argv)
{
	struct kdiag_client c;
	int ret;

	/* ① 参数检查 */
	if (argc < 2) {
		usage(argv[0]);
		return 1;
	}

	/* ② 打开 Netlink 连接 */
	ret = kdiag_client_open(&c);
	if (ret) {
		fprintf(stderr, "open kdiag failed: %d (is kdiag.ko loaded?)\n", ret);
		return 1;
	}

	/* ③ 子命令分发 */
	if (!strcmp(argv[1], "stat")) {
		/* stat 命令：查询计数器 */
		ret = kdiag_stat_get_cli(&c);
	} else if (!strcmp(argv[1], "emit-test")) {
		/* emit-test 命令：发送测试事件 */
		struct kdiag_user_event event = {};

		/* 参数校验：emit-test <kind> <pid> <value_ns> [comm] */
		if (argc != 5 && argc != 6) {
			usage(argv[0]);
			ret = -1;
			goto out;
		}

		/* 解析事件类型（"syscall"/"sched" 或数字） */
		ret = kdiag_parse_kind(argv[2], &event.kind);
		if (ret) {
			fprintf(stderr, "invalid kind: %s\n", argv[2]);
			goto out;
		}

		/* 解析数值参数 */
		event.pid      = (uint32_t)strtoul(argv[3], NULL, 0);
		event.value_ns = (uint64_t)strtoull(argv[4], NULL, 0);

		/* 进程名：用户指定或默认 "kdiag-test" */
		snprintf(event.comm, sizeof(event.comm), "%s",
		         argc == 6 ? argv[5] : "kdiag-test");

		/* 生成一条描述信息 */
		snprintf(event.message, sizeof(event.message), "synthetic %s event",
		         kdiag_kind_name(event.kind));

		/* 发送事件并等待 ACK */
		ret = kdiag_emit_test_cli(&c, &event);
		if (!ret)
			printf("sent test event kind=%s pid=%u value_ns=%llu\n",
			       kdiag_kind_name(event.kind), event.pid,
			       (unsigned long long)event.value_ns);
	} else {
		/* 未知子命令 */
		usage(argv[0]);
		ret = -1;
	}

out:
	/* ④ 清理并返回 */
	kdiag_client_close(&c);
	if (ret)
		fprintf(stderr, "command failed: %d\n", ret);
	return ret ? 1 : 0;
}
