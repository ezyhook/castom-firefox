#include <linux/bpf.h>
#include <linux/in.h>
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
struct endpoint { __u32 addr; __u16 port; __u16 reserved; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct endpoint);
} endpoint_cfg SEC(".maps");
static void *(*const lookup)(void *, const void *) = (void *) BPF_FUNC_map_lookup_elem;
SEC("cgroup/connect4")
int cf_connect4(struct bpf_sock_addr *ctx) {
    __u32 key = 0;
    struct endpoint *e = lookup(&endpoint_cfg, &key);
    if (!e || !e->addr || !e->port || e->reserved) return 0;
    return ctx->protocol == IPPROTO_TCP && ctx->user_ip4 == e->addr && ctx->user_port == (__u32)e->port;
}
SEC("cgroup/connect6") int cf_connect6(struct bpf_sock_addr *ctx) {(void)ctx; return 0;}
SEC("cgroup/sendmsg4") int cf_sendmsg4(struct bpf_sock_addr *ctx) {(void)ctx; return 0;}
SEC("cgroup/sendmsg6") int cf_sendmsg6(struct bpf_sock_addr *ctx) {(void)ctx; return 0;}
char LICENSE[] SEC("license") = "GPL";
