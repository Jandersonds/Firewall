// FW v8.0 — Fase 3: eBPF / XDP Fast-Path & Anti-DDoS Edge Filter
// SPDX-License-Identifier: GPL-2.0
//
// Compilado com:
//   clang -O2 -g -target bpf -Wall -Wextra -c fw_xdp.c -o fw_xdp.o
//
// Carregado e fixado pelo fw-engine em /sys/fs/bpf/fw_xdp/ com:
//   bpftool prog load fw_xdp.o /sys/fs/bpf/fw_xdp/prog type xdp pinmaps /sys/fs/bpf/fw_xdp
//   bpftool net attach xdpdrv pinned /sys/fs/bpf/fw_xdp/prog dev <iface> overwrite
//   (fallback automatico para xdpgeneric em NICs virtuais virtio/veth)

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif
#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif
#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif

#define XDP_STAT_PASS            0
#define XDP_STAT_DROP_HASH       1
#define XDP_STAT_DROP_LPM        2
#define XDP_STAT_DROP_SYN        3
#define XDP_STAT_DROP_MALFORMED  4
#define XDP_STAT_WHITELIST       5
#define XDP_STAT_TOTAL_RX        6
#define XDP_STAT_MAX             8

#define XDP_CFG_ENFORCE_DROP     0
#define XDP_CFG_SYN_GUARD        1
#define XDP_CFG_SYN_PPS_LIMIT    2
#define XDP_CFG_DROP_MALFORMED   3

struct vlan_hdr_min {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct lpm_v4_key {
    __u32 prefixlen;
    __u8  data[4];
};

struct xdp_stat_val {
    __u64 packets;
    __u64 bytes;
};

struct xdp_syn_window {
    __u64 sec_epoch;
    __u64 count;
};

// Whitelist CIDR (sempre XDP_PASS antes de checar blocklists)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v4_key);
    __type(value, __u8);
} fw_xdp_wl_v4 SEC(".maps");

// Blocklist exata /32 (O(1) hash — CrowdSec, Auto-Ban Suricata, ban manual)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u8);
} fw_xdp_bl_exact_v4 SEC(".maps");

// Blocklist CIDR (LPM Trie — Threat Intel Feeds, GeoIP, sub-redes)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v4_key);
    __type(value, __u8);
} fw_xdp_bl_v4 SEC(".maps");

// Contadores lock-free per-CPU (pacotes + bytes)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, XDP_STAT_MAX);
    __type(key, __u32);
    __type(value, struct xdp_stat_val);
} fw_xdp_stats SEC(".maps");

// Flags dinamicas atualizadas em runtime sem recompilar nem desacoplar XDP
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} fw_xdp_config SEC(".maps");

// Janela de 1s para protecao volumetrica de SYN-flood na borda
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_syn_window);
} fw_xdp_syn_state SEC(".maps");

static __always_inline void bump_stat(__u32 idx, __u64 bytes)
{
    struct xdp_stat_val *s = bpf_map_lookup_elem(&fw_xdp_stats, &idx);
    if (s) {
        s->packets += 1;
        s->bytes += bytes;
    }
}

static __always_inline __u64 read_cfg(__u32 idx, __u64 fallback)
{
    __u64 *v = bpf_map_lookup_elem(&fw_xdp_config, &idx);
    return v ? *v : fallback;
}

static __always_inline int decide_drop(__u32 stat_idx, __u64 pkt_len, __u64 enforce)
{
    bump_stat(stat_idx, pkt_len);
    if (enforce)
        return XDP_DROP;
    bump_stat(XDP_STAT_PASS, pkt_len);
    return XDP_PASS;
}

SEC("xdp")
int fw_xdp_edge_filter(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 pkt_len  = (__u64)(data_end - data);

    bump_stat(XDP_STAT_TOTAL_RX, pkt_len);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        bump_stat(XDP_STAT_PASS, pkt_len);
        return XDP_PASS;
    }

    __u16 h_proto = bpf_ntohs(eth->h_proto);
    void *nh = (void *)(eth + 1);

    // Suporte a VLAN 802.1Q / QinQ (max 2 tags)
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (h_proto == ETH_P_8021Q || h_proto == ETH_P_8021AD) {
            struct vlan_hdr_min *vh = nh;
            if ((void *)(vh + 1) > data_end) {
                bump_stat(XDP_STAT_PASS, pkt_len);
                return XDP_PASS;
            }
            h_proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
            nh = (void *)(vh + 1);
        }
    }

    // Nao interfere em ARP, IPv6, LLDP ou trafego nao-IPv4
    if (h_proto != ETH_P_IP) {
        bump_stat(XDP_STAT_PASS, pkt_len);
        return XDP_PASS;
    }

    __u64 enforce = read_cfg(XDP_CFG_ENFORCE_DROP, 1);
    __u64 drop_bad = read_cfg(XDP_CFG_DROP_MALFORMED, 1);

    struct iphdr *iph = nh;
    if ((void *)(iph + 1) > data_end)
        return decide_drop(XDP_STAT_DROP_MALFORMED, pkt_len, enforce && drop_bad);

    if (iph->version != 4 || iph->ihl < 5)
        return decide_drop(XDP_STAT_DROP_MALFORMED, pkt_len, enforce && drop_bad);

    __u32 ihl_bytes = (__u32)iph->ihl * 4;
    if ((void *)iph + ihl_bytes > data_end)
        return decide_drop(XDP_STAT_DROP_MALFORMED, pkt_len, enforce && drop_bad);

    __u32 src_ip = iph->saddr;

    struct lpm_v4_key lpm_key = {
        .prefixlen = 32,
    };
    __builtin_memcpy(lpm_key.data, &src_ip, 4);

    // 1. Whitelist prioritaria (protege admins e sub-redes confiaveis)
    if (bpf_map_lookup_elem(&fw_xdp_wl_v4, &lpm_key)) {
        bump_stat(XDP_STAT_WHITELIST, pkt_len);
        bump_stat(XDP_STAT_PASS, pkt_len);
        return XDP_PASS;
    }

    // 2. Blocklist exata O(1) (CrowdSec, Auto-Ban Suricata, ban manual)
    if (bpf_map_lookup_elem(&fw_xdp_bl_exact_v4, &src_ip))
        return decide_drop(XDP_STAT_DROP_HASH, pkt_len, enforce);

    // 3. Blocklist CIDR LPM Trie (Threat Intel Feeds, GeoIP)
    if (bpf_map_lookup_elem(&fw_xdp_bl_v4, &lpm_key))
        return decide_drop(XDP_STAT_DROP_LPM, pkt_len, enforce);

    // 4. Protecao volumetrica SYN-Flood na borda (opcional via runtime config)
    if (iph->protocol == IPPROTO_TCP && read_cfg(XDP_CFG_SYN_GUARD, 0)) {
        struct tcphdr *tcph = (void *)iph + ihl_bytes;
        if ((void *)(tcph + 1) <= data_end && tcph->syn && !tcph->ack) {
            __u64 limit = read_cfg(XDP_CFG_SYN_PPS_LIMIT, 5000);
            __u32 zero = 0;
            struct xdp_syn_window *win = bpf_map_lookup_elem(&fw_xdp_syn_state, &zero);
            if (win && limit > 0) {
                __u64 now_sec = bpf_ktime_get_ns() / 1000000000ULL;
                if (win->sec_epoch != now_sec) {
                    win->sec_epoch = now_sec;
                    win->count = 1;
                } else {
                    __u64 cur = __sync_fetch_and_add(&win->count, 1) + 1;
                    if (cur > limit)
                        return decide_drop(XDP_STAT_DROP_SYN, pkt_len, enforce);
                }
            }
        }
    }

    bump_stat(XDP_STAT_PASS, pkt_len);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
