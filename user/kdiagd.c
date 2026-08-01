// SPDX-License-Identifier: MIT
/*
 * kdiagd.c —— kdiag 用户态守护进程
 * ================================
 *
 * 【本文件职责】
 * 这是整个 kdiag 系统的"大脑"：
 * 1. 从 JSON 配置文件加载告警规则
 * 2. 通过 Netlink 多播接收来自 kdiag.ko 的实时事件
 * 3. 用滑动窗口算法对事件进行规则匹配
 * 4. 当事件满足规则条件时生成 JSON 告警，写入日志文件
 *
 * 【在整个系统中的位置】
 *   bpf_loader → kdiag.ko (多播) → kdiagd (规则匹配) → 告警日志
 *
 * 简化架构的关键设计：规则匹配不在内核做，而在用户态 kdiagd 做。
 * 好处：规则错了改配置文件即可，不需要重编译/重加载内核模块。
 *
 * 【运行方式】
 *   ./kdiagd [config.json]
 *
 * 【配置文件格式】
 *   {
 *     "log_path": "events.jsonl",
 *     "rules": [
 *       {
 *         "name": "high-syscall-latency",
 *         "kind": "syscall",
 *         "pid": 0,
 *         "threshold_ns": 100000,
 *         "threshold_count": 5,
 *         "window_ms": 1000
 *       }
 *     ]
 *   }
 */

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "netlink_client.h"

#define DEFAULT_CONFIG    "config/kdiagd.json"  /* 默认配置文件路径 */
#define MAX_RULES         32                     /* 最大规则数 */
#define MAX_THRESHOLD_COUNT 1024                 /* 滑动窗口最大容量 */

/* ---- 规则结构体 ---- */
/*
 * rule —— 一条告警规则
 * ====================
 * 每条规则定义一个"在时间窗口内，超过阈值的延迟事件数达到一定数量时触发告警"的条件。
 *
 * 滑动窗口用环形缓冲区实现：
 *   hits_ms[]: 存储最近 threshold_count 次命中的时间戳（毫秒）
 *   hit_pos:   下一次写入的位置（环形队列的写指针）
 *   hit_seen:  已记录的命中次数（初始增长到 threshold_count 后稳定）
 */
struct rule {
	char     name[64];                 /* 规则名称（用于告警日志） */
	uint32_t kind;                     /* 匹配的事件类型（syscall/sched） */
	uint32_t pid;                      /* 匹配的进程 PID（0=任意进程） */
	uint64_t threshold_ns;             /* 延迟阈值（纳秒），低于此值不触发 */
	uint32_t threshold_count;          /* 窗口内命中多少次才触发告警 */
	uint32_t window_ms;                /* 滑动窗口大小（毫秒） */
	uint64_t *hits_ms;                 /* 命中时间戳环形缓冲区 */
	uint32_t hit_pos;                  /* 环形缓冲区写指针 */
	uint32_t hit_seen;                 /* 已记录的命中次数 */
	uint64_t alerts;                   /* 本条规则累计触发告警数 */
};

/* ---- 守护进程配置 ---- */
/*
 * daemon_config —— 从 JSON 配置文件解析出的完整配置
 * ===================================================
 */
struct daemon_config {
	char      log_path[256];           /* 告警日志文件路径 */
	struct    rule rules[MAX_RULES];   /* 规则数组 */
	int       rule_count;              /* 实际加载的规则数 */
};

/* ---- 守护进程运行统计 ---- */
/*
 * daemon_stats —— 整个守护进程生命周期的汇总统计
 * ================================================
 * by_kind[] 按事件类型分别统计，索引是 kdiag_kind 枚举值。
 * lost_by_kind[] 跟踪各类型事件的 BPF 丢失数（取最大值，去重）。
 */
struct daemon_stats {
	uint64_t events_seen;              /* 接收到的事件总数 */
	uint64_t alerts;                   /* 触发的告警总数 */
	uint64_t by_kind[3];               /* 按类型统计：by_kind[1]=syscall, by_kind[2]=sched */
	uint64_t lost_by_kind[3];          /* 按类型统计的 BPF 丢失数 */
};

/* 全局退出标志 */
static volatile sig_atomic_t quit;

/* ================================================================
 * 基础工具函数
 * ================================================================ */

/*
 * on_signal —— 信号处理器
 */
static void on_signal(int sig)
{
	(void)sig;
	quit = 1;
}

/*
 * now_mono_ms —— 获取单调时钟的当前毫秒数
 * 返回值: 单调递增的毫秒计数（不受系统时间调整影响）
 *
 * 用于滑动窗口定时。CLOCK_MONOTONIC 保证不会因为 NTP 校时而"倒流"。
 */
static uint64_t now_mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
}

/*
 * now_epoch_ms —— 获取 Unix 纪元毫秒时间戳
 * 返回值: 自 1970-01-01 以来的毫秒数
 *
 * 用于告警日志中的可读时间。CLOCK_REALTIME 受系统时间调整影响。
 */
static uint64_t now_epoch_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
}

/* ================================================================
 * JSON 配置文件解析
 * ================================================================
 *
 * 使用简易的字符串解析，不依赖第三方 JSON 库。
 * 支持的格式有限但足够用于 kdiagd 配置文件。
 */

/*
 * read_text_file —— 读取文件全部内容到内存
 * @path: 文件路径
 * 返回值: 动态分配的 null 结尾字符串（调用方负责 free），失败返回 NULL
 */
static char *read_text_file(const char *path)
{
	FILE *fp = fopen(path, "rb");
	long len;
	char *data;

	if (!fp)
		return NULL;

	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return NULL;
	}
	len = ftell(fp);
	if (len < 0) {
		fclose(fp);
		return NULL;
	}
	rewind(fp);

	data = calloc(1, (size_t)len + 1);
	if (!data) {
		fclose(fp);
		return NULL;
	}

	if (fread(data, 1, (size_t)len, fp) != (size_t)len) {
		free(data);
		fclose(fp);
		return NULL;
	}

	fclose(fp);
	return data;
}

/*
 * json_value_pos —— 在 JSON 字符串中定位某个 key 的值起始位置
 * @json: JSON 字符串
 * @key:  要查找的键名
 * 返回值: 值字符串的起始指针，失败返回 NULL
 *
 * 简易实现：查找 "\"key\"" 然后跳过冒号和空白。
 * 不支持嵌套对象和数组中的深度搜索。
 */
static const char *json_value_pos(const char *json, const char *key)
{
	char needle[96];
	const char *p;

	snprintf(needle, sizeof(needle), "\"%s\"", key);
	p = strstr(json, needle);
	if (!p)
		return NULL;

	p = strchr(p + strlen(needle), ':');
	if (!p)
		return NULL;

	p++;
	while (*p && isspace((unsigned char)*p))
		p++;
	return p;
}

/*
 * json_get_string —— 解析 JSON 字符串值
 * @json:    JSON 字符串
 * @key:     键名
 * @out:     输出缓冲区
 * @out_len: 输出缓冲区大小
 * 返回值: 0=成功, -1=失败
 *
 * 只支持双引号包裹的简单字符串，会处理 \\ 转义。
 */
static int json_get_string(const char *json, const char *key,
                           char *out, size_t out_len)
{
	const char *p = json_value_pos(json, key);
	size_t n = 0;

	if (!p || *p != '"' || !out || !out_len)
		return -1;

	p++;
	while (*p && *p != '"' && n + 1 < out_len) {
		if (*p == '\\' && p[1])
			p++;
		out[n++] = *p++;
	}
	out[n] = '\0';
	return *p == '"' ? 0 : -1;
}

/*
 * json_get_u64 —— 解析 JSON 无符号整数值
 * @json: JSON 字符串
 * @key:  键名
 * @out:  输出参数
 * 返回值: 0=成功, -1=失败
 */
static int json_get_u64(const char *json, const char *key, uint64_t *out)
{
	const char *p = json_value_pos(json, key);
	char *end = NULL;
	unsigned long long value;

	if (!p || !out)
		return -1;

	errno = 0;
	value = strtoull(p, &end, 0);
	if (errno || end == p)
		return -1;

	*out = (uint64_t)value;
	return 0;
}

/*
 * parse_kind_field —— 解析规则中的 "kind" 字段
 * @obj:  规则 JSON 对象
 * @kind: 输出参数
 * 返回值: 0=成功, <0=失败
 *
 * kind 字段可能是字符串（"syscall"/"sched"）或数字（1/2）。
 */
static int parse_kind_field(const char *obj, uint32_t *kind)
{
	char text[32];
	uint64_t value;

	if (json_get_string(obj, "kind", text, sizeof(text)) == 0)
		return kdiag_parse_kind(text, kind);

	if (json_get_u64(obj, "kind", &value) == 0) {
		if (value == KDIAG_KIND_SYSCALL || value == KDIAG_KIND_SCHED) {
			*kind = (uint32_t)value;
			return 0;
		}
	}

	return -EINVAL;
}

/* ================================================================
 * 配置生命周期管理
 * ================================================================ */

/*
 * free_config —— 释放配置中动态分配的内存
 * @cfg: 配置结构体
 */
static void free_config(struct daemon_config *cfg)
{
	for (int i = 0; i < cfg->rule_count; i++) {
		free(cfg->rules[i].hits_ms);
		cfg->rules[i].hits_ms = NULL;
	}
}

/*
 * load_config —— 从 JSON 文件加载配置
 * @path: 配置文件路径
 * @cfg:  输出参数
 * 返回值: 0=成功, <0=错误码
 *
 * 【解析流程】
 * 1. 读取整个 JSON 文件
 * 2. 提取 log_path
 * 3. 找到 "rules" 数组
 * 4. 逐个解析规则对象（{ name, kind, pid, threshold_ns, threshold_count, window_ms }）
 * 5. 为每条规则分配滑动窗口环形缓冲区
 * 6. 验证至少有一条规则
 */
static int load_config(const char *path, struct daemon_config *cfg)
{
	char *json = read_text_file(path);
	const char *rules, *arr, *end, *p;

	/* ① 设置默认值 */
	memset(cfg, 0, sizeof(*cfg));
	snprintf(cfg->log_path, sizeof(cfg->log_path), "kdiag-events.jsonl");

	if (!json) {
		fprintf(stderr, "cannot read config: %s\n", path);
		return -ENOENT;
	}

	/* ② 提取 log_path */
	json_get_string(json, "log_path", cfg->log_path, sizeof(cfg->log_path));

	/* ③ 定位 rules 数组 */
	rules = strstr(json, "\"rules\"");
	arr   = rules ? strchr(rules, '[') : NULL;
	end   = arr ? strchr(arr, ']') : NULL;
	if (!rules || !arr || !end) {
		fprintf(stderr, "config must contain a rules array\n");
		free(json);
		return -EINVAL;
	}

	/* ④ 逐个解析规则对象 */
	p = arr;
	while ((p = strchr(p, '{')) && p < end) {
		const char *q = strchr(p, '}');
		size_t len;
		char *obj;
		struct rule *r;
		uint64_t tmp;

		if (!q || q > end)
			break;
		if (cfg->rule_count >= MAX_RULES) {
			fprintf(stderr, "too many rules, max=%d\n", MAX_RULES);
			free(json);
			return -ENOSPC;
		}

		/* 提取单个规则对象的 JSON 子串 */
		len = (size_t)(q - p + 1);
		obj = calloc(1, len + 1);
		if (!obj) {
			free(json);
			return -ENOMEM;
		}
		memcpy(obj, p, len);

		r = &cfg->rules[cfg->rule_count];

		/* 解析规则名称（可选，默认 "rule-N"） */
		snprintf(r->name, sizeof(r->name), "rule-%d", cfg->rule_count + 1);
		json_get_string(obj, "name", r->name, sizeof(r->name));

		/* 解析必填字段：kind + threshold_ns */
		if (parse_kind_field(obj, &r->kind) != 0 ||
		    json_get_u64(obj, "threshold_ns", &r->threshold_ns) != 0) {
			fprintf(stderr, "invalid rule near: %s\n", obj);
			free(obj);
			free(json);
			return -EINVAL;
		}

		/* 解析可选字段：pid（默认 0 = 匹配所有进程） */
		r->pid = 0;
		if (json_get_u64(obj, "pid", &tmp) == 0)
			r->pid = (uint32_t)tmp;

		/* 解析可选字段：threshold_count（默认 1 = 单次命中即告警） */
		r->threshold_count = 1;
		if (json_get_u64(obj, "threshold_count", &tmp) == 0)
			r->threshold_count = (uint32_t)tmp;
		if (r->threshold_count == 0)
			r->threshold_count = 1;
		if (r->threshold_count > MAX_THRESHOLD_COUNT) {
			fprintf(stderr, "threshold_count too large in rule %s\n", r->name);
			free(obj);
			free(json);
			return -EINVAL;
		}

		/* 解析可选字段：window_ms（默认 1000ms） */
		r->window_ms = 1000;
		if (json_get_u64(obj, "window_ms", &tmp) == 0)
			r->window_ms = (uint32_t)tmp;
		if (r->window_ms == 0)
			r->window_ms = 1000;

		/* ⑤ 分配滑动窗口环形缓冲区 */
		r->hits_ms = calloc(r->threshold_count, sizeof(*r->hits_ms));
		if (!r->hits_ms) {
			free(obj);
			free(json);
			return -ENOMEM;
		}

		cfg->rule_count++;
		free(obj);
		p = q + 1;
	}

	free(json);

	/* ⑥ 验证至少有一条规则 */
	if (!cfg->rule_count) {
		fprintf(stderr, "config has no rules\n");
		return -EINVAL;
	}

	return 0;
}

/* ================================================================
 * JSON 输出工具
 * ================================================================ */

/*
 * json_string —— 安全地输出一个 JSON 转义后的字符串
 * @out: 输出流
 * @s:   原始字符串
 *
 * 处理双引号、反斜杠、换行等特殊字符的转义。
 */
static void json_string(FILE *out, const char *s)
{
	fputc('"', out);
	for (; s && *s; s++) {
		unsigned char c = (unsigned char)*s;

		if (c == '"' || c == '\\')
			fprintf(out, "\\%c", c);
		else if (c == '\n')
			fputs("\\n", out);
		else if (c == '\r')
			fputs("\\r", out);
		else if (c == '\t')
			fputs("\\t", out);
		else if (c < 0x20)
			fprintf(out, "\\u%04x", c);
		else
			fputc(c, out);
	}
	fputc('"', out);
}

/* ================================================================
 * 滑动窗口规则匹配引擎
 * ================================================================ */

/*
 * rule_window_hits —— 统计滑动窗口内有多少次命中
 * @r:      规则
 * @now_ms: 当前时间（毫秒）
 * 返回值: 窗口内命中次数
 *
 * 遍历环形缓冲区中所有已记录的时间戳，
 * 如果 now_ms - timestamp <= window_ms，说明这次命中在时间窗口内。
 */
static uint32_t rule_window_hits(struct rule *r, uint64_t now_ms)
{
	uint32_t count = 0;

	for (uint32_t i = 0; i < r->hit_seen; i++) {
		uint64_t ts = r->hits_ms[i];

		if (ts && now_ms >= ts && now_ms - ts <= r->window_ms)
			count++;
	}

	return count;
}

/*
 * rule_observe —— 将一条事件输入规则匹配引擎
 * @r:           规则
 * @event:       接收到的事件
 * @now_ms:      当前单调时间（毫秒）
 * @window_hits: 输出参数，返回窗口内命中次数
 * 返回值: 1=触发告警, 0=未触发
 *
 * 【匹配流程】
 * 1. 检查 kind 是否匹配（不同的事件类型直接跳过）
 * 2. 检查 pid 是否匹配（pid=0 表示匹配任意进程）
 * 3. 检查 value_ns 是否达到阈值（不够大直接跳过）
 * 4. 记录本次命中时间戳到环形缓冲区
 * 5. 统计窗口内命中次数
 * 6. 如果达到 threshold_count，触发告警
 */
static int rule_observe(struct rule *r, const struct kdiag_user_event *event,
                        uint64_t now_ms, uint32_t *window_hits)
{
	/* ① 事件类型过滤 */
	if (r->kind != event->kind)
		return 0;

	/* ② 进程 PID 过滤（0 = 任意进程） */
	if (r->pid && r->pid != event->pid)
		return 0;

	/* ③ 延迟阈值过滤 */
	if (event->value_ns < r->threshold_ns)
		return 0;

	/* ④ 记录本次命中（环形缓冲区写入） */
	r->hits_ms[r->hit_pos] = now_ms;
	r->hit_pos = (r->hit_pos + 1) % r->threshold_count;
	if (r->hit_seen < r->threshold_count)
		r->hit_seen++;

	/* ⑤ 统计窗口内命中数 */
	*window_hits = rule_window_hits(r, now_ms);

	/* ⑥ 判断是否触发告警 */
	return *window_hits >= r->threshold_count;
}

/* ================================================================
 * 日志输出
 * ================================================================ */

/*
 * write_alert —— 将告警以 JSON 格式写入日志文件
 * @log:         日志文件句柄
 * @r:           触发的规则
 * @event:       触发的事件
 * @window_hits: 窗口内命中次数
 *
 * 每次写入后 fflush 确保日志不丢失（即使进程被 kill）。
 */
static void write_alert(FILE *log, const struct rule *r,
                        const struct kdiag_user_event *event,
                        uint32_t window_hits)
{
	fprintf(log, "{\"type\":\"alert\",\"ts_ms\":%llu,\"rule\":",
	        (unsigned long long)now_epoch_ms());
	json_string(log, r->name);
	fprintf(log, ",\"kind\":\"%s\",\"pid\":%u,\"comm\":",
	        kdiag_kind_name(event->kind), event->pid);
	json_string(log, event->comm);
	fprintf(log,
	        ",\"value_ns\":%llu,\"threshold_ns\":%llu,"
	        "\"threshold_count\":%u,\"window_ms\":%u,"
	        "\"window_hits\":%u,\"bpf_lost\":%llu}\n",
	        (unsigned long long)event->value_ns,
	        (unsigned long long)r->threshold_ns,
	        r->threshold_count, r->window_ms, window_hits,
	        (unsigned long long)event->lost);
	fflush(log);
}

/*
 * write_summary —— 退出时写入汇总统计
 * @log:   日志文件句柄
 * @stats: 统计信息
 */
static void write_summary(FILE *log, const struct daemon_stats *stats)
{
	uint64_t lost = stats->lost_by_kind[KDIAG_KIND_SYSCALL] +
	                stats->lost_by_kind[KDIAG_KIND_SCHED];

	fprintf(log,
	        "{\"type\":\"summary\",\"ts_ms\":%llu,"
	        "\"events_seen\":%llu,\"alerts\":%llu,"
	        "\"syscall_events\":%llu,\"sched_events\":%llu,"
	        "\"bpf_lost\":%llu}\n",
	        (unsigned long long)now_epoch_ms(),
	        (unsigned long long)stats->events_seen,
	        (unsigned long long)stats->alerts,
	        (unsigned long long)stats->by_kind[KDIAG_KIND_SYSCALL],
	        (unsigned long long)stats->by_kind[KDIAG_KIND_SCHED],
	        (unsigned long long)lost);
	fflush(log);
}

/*
 * print_rules —— 启动时打印所有已加载的规则
 * @cfg: 配置
 */
static void print_rules(const struct daemon_config *cfg)
{
	printf("loaded %d rule(s), log=%s\n", cfg->rule_count, cfg->log_path);
	for (int i = 0; i < cfg->rule_count; i++) {
		const struct rule *r = &cfg->rules[i];

		printf("  %s: kind=%s pid=%u threshold_ns=%llu count=%u window_ms=%u\n",
		       r->name, kdiag_kind_name(r->kind), r->pid,
		       (unsigned long long)r->threshold_ns,
		       r->threshold_count, r->window_ms);
	}
}

/* ================================================================
 * 主函数
 * ================================================================ */

/*
 * main —— 守护进程入口
 * =====================
 *
 * 【执行流程】
 * 1. 注册信号处理（SIGINT/SIGTERM 优雅退出）
 * 2. load_config() —— 从 JSON 文件加载告警规则
 * 3. 打开告警日志文件
 * 4. kdiag_client_open() —— 建立与 kdiag.ko 的连接
 * 5. kdiag_client_join_events() —— 加入多播组，开始接收事件
 * 6. 设置 recv 超时（1 秒），使主循环能定期检查 quit 标志
 * 7. 主循环：
 *    a) kdiag_recv_event() 接收事件
 *    b) 更新统计计数器
 *    c) 遍历所有规则，用 rule_observe() 匹配
 *    d) 匹配成功 → write_alert()
 * 8. 退出时写汇总日志，清理资源
 */
int main(int argc, char **argv)
{
	const char *config_path = argc > 1 ? argv[1] : DEFAULT_CONFIG;
	struct daemon_config cfg;
	struct daemon_stats stats = {};
	struct kdiag_client client;
	struct timeval timeout = { .tv_sec = 1, .tv_usec = 0 };
	FILE *log;
	int ret;

	/* ① 注册信号处理 */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	/* ② 加载配置 */
	ret = load_config(config_path, &cfg);
	if (ret) {
		free_config(&cfg);
		return 1;
	}

	/* ③ 打开告警日志 */
	log = fopen(cfg.log_path, "a");
	if (!log) {
		fprintf(stderr, "cannot open log: %s\n", cfg.log_path);
		free_config(&cfg);
		return 1;
	}

	/* ④ 打开 Netlink 连接 */
	ret = kdiag_client_open(&client);
	if (ret) {
		fprintf(stderr, "open kdiag failed: %d (is kdiag.ko loaded?)\n", ret);
		fclose(log);
		free_config(&cfg);
		return 1;
	}

	/* ⑤ 加入多播组，订阅实时事件流 */
	ret = kdiag_client_join_events(&client);
	if (ret) {
		fprintf(stderr, "join multicast group failed: %d\n", ret);
		kdiag_client_close(&client);
		fclose(log);
		free_config(&cfg);
		return 1;
	}

	/* ⑥ 设置 recv 超时为 1 秒（主循环需要定期检查 quit 标志） */
	setsockopt(client.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

	print_rules(&cfg);
	printf("listening for kdiag events; press Ctrl-C to stop\n");

	/* ⑦ 主循环：接收事件 → 规则匹配 → 告警 */
	while (!quit) {
		struct kdiag_user_event event;

		ret = kdiag_recv_event(&client, &event);

		/* 超时或中断：不是错误，继续下一轮（趁机检查 quit 标志） */
		if (ret == -EAGAIN || ret == -EWOULDBLOCK || ret == -EINTR)
			continue;
		if (ret < 0) {
			fprintf(stderr, "receive event failed: %d\n", ret);
			break;
		}
		if (ret == 0)  /* 无有效事件 */
			continue;

		/* 全局统计 */
		stats.events_seen++;
		if (event.kind <= KDIAG_KIND_SCHED)
			stats.by_kind[event.kind]++;

		/* 跟踪 BPF 端丢失计数（取最大值） */
		if (event.kind <= KDIAG_KIND_SCHED &&
		    event.lost > stats.lost_by_kind[event.kind])
			stats.lost_by_kind[event.kind] = event.lost;

		/* 遍历所有规则，逐个匹配 */
		for (int i = 0; i < cfg.rule_count; i++) {
			uint32_t window_hits = 0;

			/* 规则匹配不通过直接跳过 */
			if (!rule_observe(&cfg.rules[i], &event, now_mono_ms(),
			                  &window_hits))
				continue;

			/* 触发告警！ */
			cfg.rules[i].alerts++;
			stats.alerts++;
			write_alert(log, &cfg.rules[i], &event, window_hits);
			printf("alert rule=%s kind=%s pid=%u value_ns=%llu\n",
			       cfg.rules[i].name, kdiag_kind_name(event.kind), event.pid,
			       (unsigned long long)event.value_ns);
		}
	}

	/* ⑧ 退出：写汇总，清理 */
	write_summary(log, &stats);
	printf("stopped: events=%llu alerts=%llu\n",
	       (unsigned long long)stats.events_seen,
	       (unsigned long long)stats.alerts);

	kdiag_client_close(&client);
	fclose(log);
	free_config(&cfg);
	return 0;
}
