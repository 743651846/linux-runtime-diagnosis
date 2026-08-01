// SPDX-License-Identifier: MIT
/*
 * bpf_loader.c —— BPF 事件采集器
 * ==============================
 *
 * 【本文件职责】
 * 加载并运行 BPF 程序（调度延迟 + 系统调用延迟采集），
 * 从 BPF ring buffer 读取采集到的事件，通过 Netlink 上报给 kdiag.ko 内核模块。
 *
 * 【在整个系统中的位置】
 *   BPF 探针 (内核态)
 *     │ tracepoint 触发
 *     ▼
 *   ring buffer  ←── bpf_loader 轮询读取
 *     │
 *     ▼
 *   report_sched / report_syscall  ←── 格式转换
 *     │
 *     ▼
 *   kdiag_event_report()  ←── Netlink 上报
 *     │
 *     ▼
 *   kdiag.ko → kdiagd (多播) → 规则匹配 → 告警
 *
 * 【BPF 程序文件】
 *   - bpf/sched_latency.bpf.o：挂载在 sched_wakeup / sched_switch tracepoint
 *   - bpf/syscall_latency.bpf.o：挂载在 sys_enter / sys_exit tracepoint
 *
 * 【运行方式】
 *   sudo ./bpf_loader [bpf_dir]
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "bpf_loader.h"
#include "kdiag_uapi.h"
#include "netlink_client.h"

#define PROG_DIR  "../bpf"   /* BPF .o 文件默认搜索目录 */
#define MAX_LINKS 4          /* 每个 BPF 程序最多挂载的 tracepoint 数 */

/* 全局退出标志，由 SIGINT/SIGTERM 设置，主循环检测 */
static volatile sig_atomic_t quit;

/* ring buffer 回调函数类型，libbpf 的 ring_buffer__new 需要 */
typedef int (*ringbuf_cb)(void *, void *, size_t);

/*
 * event_ctx —— 每个 BPF 程序的运行时上下文
 * ==========================================
 * 跟踪一个 BPF 程序的发送统计，关联到 kdiag netlink 客户端。
 */
struct event_ctx {
	struct kdiag_client *client;   /* 指向 Netlink 客户端（共享） */
	int   stats_fd;                /* BPF stats map 的文件描述符（查询丢失计数） */
	const char *name;              /* 事件类型名（"sched"/"syscall"），用于日志 */
	uint32_t kind;                 /* 事件类型枚举值 */
	uint64_t sent;                 /* 已成功发送的事件计数 */
	uint64_t failed;               /* 发送失败的事件计数 */
	uint64_t last_lost;            /* 上次查询到的 BPF 丢失计数（用于去重） */
};

/*
 * bpf_entry —— 一个已加载的 BPF 程序的完整状态
 * ==============================================
 * 包含 BPF 对象、ring buffer、tracepoint 链接、统计上下文。
 */
struct bpf_entry {
	const char       *file;              /* BPF .o 文件路径 */
	struct bpf_object *obj;              /* libbpf 对象句柄 */
	struct ring_buffer *rb;              /* ring buffer 消费者 */
	struct bpf_link   *links[MAX_LINKS]; /* BPF 程序 attach 后的链接（每个 tracepoint 一个） */
	int   link_count;                    /* 实际链接数 */
	struct event_ctx ctx;                /* 统计与上报上下文 */
};

/* ================================================================
 * 信号处理
 * ================================================================ */

/*
 * on_signal —— 信号处理器，设置 quit 标志让主循环优雅退出
 * @sig: 信号编号（SIGINT 或 SIGTERM）
 */
static void on_signal(int sig)
{
	(void)sig;
	quit = 1;
}

/* ================================================================
 * BPF 丢失计数查询
 * ================================================================ */

/*
 * read_lost —— 读取 BPF stats map 中的丢失事件累计值
 * @ctx: 事件上下文（包含 stats_fd 和 last_lost 缓存）
 * 返回值: 当前丢失总数
 *
 * stats map 是一个 BPF_MAP_TYPE_ARRAY，key=0 处存储 bump_lost() 的累加值。
 * last_lost 用于缓存上次读取值，但实际看起来直接返回了读到的值。
 */
static uint64_t read_lost(struct event_ctx *ctx)
{
	uint32_t key = 0;
	uint64_t value = ctx->last_lost;

	if (ctx->stats_fd >= 0 &&
	    bpf_map_lookup_elem(ctx->stats_fd, &key, &value) == 0)
		ctx->last_lost = value;

	return ctx->last_lost;
}

/* ================================================================
 * Ring Buffer 回调 —— 格式转换 + 上报
 * ================================================================ */

/*
 * report_sched —— 处理一条调度延迟事件的 ring buffer 回调
 * @ctx:  event_ctx 指针（由 ring_buffer__new 注册时传入）
 * @data: ring buffer 中的原始数据（struct sched_event）
 * @size: 数据大小
 * 返回值: 0（ring buffer 回调的约定）
 *
 * 【处理流程】
 * 1. 校验数据大小
 * 2. 将 struct sched_event 转换为 struct kdiag_user_event
 * 3. 调用 kdiag_event_report() 上报给 kdiag.ko（不等待 ACK）
 * 4. 打印 JSON 格式日志到 stdout
 *
 * 不等待 ACK 的原因：BPF 可能每秒产生大量事件，逐个等 ACK 会拖慢采集。
 */
static int report_sched(void *ctx, void *data, size_t size)
{
	struct event_ctx *ectx = ctx;
	const struct sched_event *e = data;
	struct kdiag_user_event event = {};

	if (size < sizeof(*e))
		return 0;

	/* 格式转换：sched_event → kdiag_user_event */
	event.pid      = e->pid;
	event.kind     = ectx->kind;
	event.value_ns = e->delta_ns;
	event.lost     = read_lost(ectx);
	snprintf(event.comm, sizeof(event.comm), "%s", e->comm);
	snprintf(event.message, sizeof(event.message),
	         "prev_pid=%u prev_comm=%s delta_ns=%llu",
	         e->prev_pid, e->prev_comm, (unsigned long long)e->delta_ns);

	/* 上报给 kdiag.ko（fire-and-forget 模式） */
	if (kdiag_event_report(ectx->client, &event, 0) == 0) {
		ectx->sent++;
		printf("{\"source\":\"bpf_loader\",\"kind\":\"%s\",\"pid\":%u,"
		       "\"value_ns\":%llu,\"lost\":%llu}\n",
		       ectx->name, event.pid, (unsigned long long)event.value_ns,
		       (unsigned long long)event.lost);
	} else {
		ectx->failed++;
	}

	return 0;
}

/*
 * report_syscall —— 处理一条系统调用延迟事件的 ring buffer 回调
 * @ctx:  event_ctx 指针
 * @data: 原始数据（struct syscall_event）
 * @size: 数据大小
 * 返回值: 0
 *
 * 流程与 report_sched 相同，区别在于数据来源是 syscall_event。
 */
static int report_syscall(void *ctx, void *data, size_t size)
{
	struct event_ctx *ectx = ctx;
	const struct syscall_event *e = data;
	struct kdiag_user_event event = {};

	if (size < sizeof(*e))
		return 0;

	/* 格式转换：syscall_event → kdiag_user_event */
	event.pid      = e->tgid;     /* 使用 tgid 作为进程标识（PID） */
	event.kind     = ectx->kind;
	event.value_ns = e->delta_ns;
	event.lost     = read_lost(ectx);
	snprintf(event.comm, sizeof(event.comm), "%s", e->comm);
	snprintf(event.message, sizeof(event.message),
	         "tgid=%u syscall=%llu delta_ns=%llu",
	         e->tgid, (unsigned long long)e->id,
	         (unsigned long long)e->delta_ns);

	/* 上报给 kdiag.ko */
	if (kdiag_event_report(ectx->client, &event, 0) == 0) {
		ectx->sent++;
		printf("{\"source\":\"bpf_loader\",\"kind\":\"%s\",\"pid\":%u,"
		       "\"value_ns\":%llu,\"lost\":%llu}\n",
		       ectx->name, event.pid, (unsigned long long)event.value_ns,
		       (unsigned long long)event.lost);
	} else {
		ectx->failed++;
	}

	return 0;
}

/* ================================================================
 * BPF 程序加载与管理
 * ================================================================ */

/*
 * setup_ring_buffer —— 创建 ring buffer 消费者
 * @obj:     已加载的 BPF 对象
 * @ctx:     传递给回调的上下文指针
 * @cb:      回调函数（report_sched 或 report_syscall）
 * @out_rb:  输出参数，创建的 ring_buffer 句柄
 * 返回值: 0=成功, <0=错误码
 *
 * 在 BPF 对象中查找名为 "events" 的 map（ring buffer 类型），
 * 然后用 libbpf 的 ring_buffer__new() 创建消费者。
 */
static int setup_ring_buffer(struct bpf_object *obj, void *ctx,
                             ringbuf_cb cb, struct ring_buffer **out_rb)
{
	struct bpf_map *map = bpf_object__find_map_by_name(obj, "events");
	int fd;

	if (!map)
		return -ENOENT;

	fd = bpf_map__fd(map);
	if (fd < 0)
		return -EINVAL;

	*out_rb = ring_buffer__new(fd, cb, ctx, NULL);
	return *out_rb ? 0 : -errno;
}

/*
 * load_and_attach —— 加载并挂载一个 BPF 程序
 * @path:   BPF .o 文件路径
 * @name:   程序名称（"sched"/"syscall"）
 * @kind:   事件类型
 * @cb:     ring buffer 回调函数
 * @client: kdiag Netlink 客户端
 * @entry:  输出参数，填充加载后的 BPF 程序状态
 * 返回值: 0=成功, <0=错误码
 *
 * 【执行流程】
 * 1. 初始化 entry 结构体
 * 2. bpf_object__open_file(): 打开 .o 文件，解析 BPF 程序和 map
 * 3. bpf_object__load(): 加载到内核（通过 bpf() 系统调用）
 * 4. 遍历所有 BPF 程序，bpf_program__attach() 挂载到 tracepoint
 * 5. 查找 stats map（丢失计数）
 * 6. setup_ring_buffer() 创建 ring buffer 消费者
 *
 * 失败时会自动清理已分配的资源（goto fail 模式）。
 */
static int load_and_attach(const char *path, const char *name,
                           uint32_t kind, ringbuf_cb cb,
                           struct kdiag_client *client,
                           struct bpf_entry *entry)
{
	struct bpf_program *prog;
	int ret;

	/* ① 初始化 entry */
	memset(entry, 0, sizeof(*entry));
	entry->file          = path;
	entry->ctx.client    = client;
	entry->ctx.kind      = kind;
	entry->ctx.name      = name;
	entry->ctx.stats_fd  = -1;

	/* ② 打开 BPF 对象文件（解析但不加载到内核） */
	entry->obj = bpf_object__open_file(path, NULL);
	if (!entry->obj)
		return -errno;

	/* ③ 加载 BPF 程序到内核（验证并 JIT 编译） */
	ret = bpf_object__load(entry->obj);
	if (ret)
		goto fail;

	/* ④ 遍历所有 program，挂载到 tracepoint */
	bpf_object__for_each_program(prog, entry->obj) {
		struct bpf_link *link = bpf_program__attach(prog);

		if (!link) {
			ret = -errno;
			goto fail;
		}
		if (entry->link_count >= MAX_LINKS) {
			bpf_link__destroy(link);
			ret = -ENOSPC;
			goto fail;
		}
		entry->links[entry->link_count++] = link;
	}

	/* ⑤ 查找 stats map（可选，用于读取丢失计数） */
	{
		struct bpf_map *stats = bpf_object__find_map_by_name(entry->obj, "stats");

		if (stats)
			entry->ctx.stats_fd = bpf_map__fd(stats);
	}

	/* ⑥ 创建 ring buffer 消费者 */
	ret = setup_ring_buffer(entry->obj, &entry->ctx, cb, &entry->rb);
	if (ret)
		goto fail;

	return 0;

fail:
	/* 清理：顺序与分配相反 */
	if (entry->rb) {
		ring_buffer__free(entry->rb);
		entry->rb = NULL;
	}
	for (int i = 0; i < entry->link_count; i++) {
		bpf_link__destroy(entry->links[i]);
		entry->links[i] = NULL;
	}
	entry->link_count = 0;
	if (entry->obj) {
		bpf_object__close(entry->obj);
		entry->obj = NULL;
	}
	return ret;
}

/*
 * cleanup_entry —— 清理一个 BPF 程序的所有资源
 * @entry: 要清理的 BPF 程序状态
 *
 * 释放 ring buffer、断开 tracepoint 链接、关闭 BPF 对象。
 */
static void cleanup_entry(struct bpf_entry *entry)
{
	if (entry->rb) {
		ring_buffer__free(entry->rb);
		entry->rb = NULL;
	}
	for (int i = 0; i < entry->link_count; i++) {
		bpf_link__destroy(entry->links[i]);
		entry->links[i] = NULL;
	}
	entry->link_count = 0;
	if (entry->obj) {
		bpf_object__close(entry->obj);
		entry->obj = NULL;
	}
}

/* ================================================================
 * 主函数
 * ================================================================ */

/*
 * main —— BPF 采集器入口
 * =======================
 *
 * 【执行流程】
 * 1. 注册信号处理器（SIGINT/SIGTERM 优雅退出）
 * 2. kdiag_client_open() —— 打开与 kdiag.ko 的 Netlink 连接
 * 3. 遍历预定义的 BPF 程序列表，逐个 load_and_attach()
 * 4. 主循环：轮询 ring buffer，有新数据时触发回调上报
 * 5. 收到退出信号后，打印汇总统计，清理资源
 *
 * 返回值: 0=正常退出, 1=初始化失败
 */
int main(int argc, char *argv[])
{
	const char *dir = argc > 1 ? argv[1] : PROG_DIR;
	struct kdiag_client client;
	struct bpf_entry entries[2] = {};
	int loaded = 0;
	int ret;

	/* 预定义的 BPF 程序列表（可扩展） */
	struct {
		const char *file;   /* .o 文件名（相对于 dir） */
		const char *name;   /* 显示名称 */
		uint32_t    kind;   /* 事件类型 */
		ringbuf_cb  cb;     /* ring buffer 回调 */
	} progs[] = {
		{ "sched_latency.bpf.o",   "sched",   KDIAG_KIND_SCHED,   report_sched },
		{ "syscall_latency.bpf.o", "syscall", KDIAG_KIND_SYSCALL, report_syscall },
	};

	/* ① 注册信号处理：Ctrl-C 或 kill 时优雅退出 */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	/* ② 打开 kdiag 连接 */
	ret = kdiag_client_open(&client);
	if (ret) {
		fprintf(stderr, "open kdiag netlink failed: %d\n", ret);
		return 1;
	}

	/* ③ 加载 BPF 程序 */
	for (int i = 0; i < (int)(sizeof(progs) / sizeof(progs[0])); i++) {
		char path[512];

		snprintf(path, sizeof(path), "%s/%s", dir, progs[i].file);
		/* 先检查文件是否存在 */
		if (access(path, R_OK) != 0) {
			fprintf(stderr, "skip %s: %s\n", path, strerror(errno));
			continue;
		}

		if (load_and_attach(path, progs[i].name, progs[i].kind,
		                    progs[i].cb, &client, &entries[loaded]) == 0) {
			loaded++;
		} else {
			fprintf(stderr, "load failed: %s\n", path);
		}
	}

	if (!loaded) {
		fprintf(stderr, "no BPF programs loaded\n");
		kdiag_client_close(&client);
		return 1;
	}

	printf("%d BPF program(s) active, forwarding events into kdiag.ko\n",
	       loaded);

	/* ④ 主循环：轮询 ring buffer */
	while (!quit) {
		int did_work = 0;

		for (int i = 0; i < loaded; i++) {
			if (!entries[i].rb)
				continue;
			ret = ring_buffer__consume(entries[i].rb);
			if (ret < 0) {
				fprintf(stderr, "ring_buffer__consume(%s): %d\n",
				        entries[i].ctx.name, ret);
			} else if (ret > 0) {
				did_work = 1;  /* 至少处理了一条事件 */
			}
		}

		/* 如果没有新事件，睡 10ms 避免空转烧 CPU */
		if (!did_work)
			usleep(10000);
	}

	/* ⑤ 退出：打印汇总统计，清理资源 */
	for (int i = 0; i < loaded; i++) {
		printf("summary %s sent=%llu failed=%llu lost=%llu\n",
		       entries[i].ctx.name,
		       (unsigned long long)entries[i].ctx.sent,
		       (unsigned long long)entries[i].ctx.failed,
		       (unsigned long long)entries[i].ctx.last_lost);
		cleanup_entry(&entries[i]);
	}

	kdiag_client_close(&client);
	return 0;
}
