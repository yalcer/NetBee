// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)
//
// NetBee OS — Zero-Copy TC eBPF Classifier & Per-Device Flow Telemetry
// Attached to LAN interface (eth0) clsact ingress (LAN -> WAN upload) and
// egress (WAN -> LAN download). Never drops packets (always returns TC_ACT_OK).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__has_include) && __has_include(<bpf/bpf_helpers.h>)
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#else
#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static long (*bpf_skb_store_bytes)(struct __sk_buff *skb, __u32 offset, const void *from, __u32 len, __u64 flags) = (void *)9;
static long (*bpf_l3_csum_replace)(struct __sk_buff *skb, __u32 offset, __u64 from, __u64 to, __u64 flags) = (void *)10;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_htons(x) __builtin_bswap16(x)
#else
#define bpf_ntohs(x) (x)
#define bpf_htons(x) (x)
#endif
#endif

// DSCP 6-bit values (CAKE diffserv4 tins: Voice=EF/CS5, Video=AF41, BestEffort=CS0, Bulk=CS1)
#define DSCP_CS0   0   // Best Effort
#define DSCP_CS1   8   // Bulk (heavy downloads / backups / bulk profile)
#define DSCP_AF41  34  // Video (streaming / WebRTC / interactive remote)
#define DSCP_CS5   40  // Voice (DNS / DoT / DoQ)
#define DSCP_EF    46  // Voice (Gaming / VoIP / NTP)

// Classification reason codes shared with userspace
#define REASON_DEFAULT   0
#define REASON_DNS       1
#define REASON_NTP       2
#define REASON_INTERACT  3
#define REASON_GAMING    4
#define REASON_VIDEO     5
#define REASON_BULK      6
#define REASON_POLICY    7

// Per-device policy profiles configured from Hive UI
#define POLICY_AUTO      0
#define POLICY_GAMING    1
#define POLICY_STREAMING 2
#define POLICY_NORMAL    3
#define POLICY_BULK      4

// Mark layout shared with nftables (ct mark) and tc act_ctinfo (0x3f = 6-bit DSCP, 0x40 = valid bit)
#define DSCP_MARK_MASK   0x3fU
#define DSCP_MARK_VALID  0x40U

struct vlan_hdr {
	__u16 h_vlan_TCI;
	__u16 h_vlan_encapsulated_proto;
};

struct device_key {
	__u8 mac[6];
	__u8 pad[2];
};

struct device_counters {
	__u64 rx_bytes;
	__u64 tx_bytes;
	__u64 rx_packets;
	__u64 tx_packets;
	__u64 tin_voice_bytes;
	__u64 tin_video_bytes;
	__u64 tin_be_bytes;
	__u64 tin_bulk_bytes;
	__u64 last_seen_ns;
	__u32 ipv4;
	__u8 active_dscp;
	__u8 pad[3];
};

struct flow_key {
	__u8 lan_ip[16];
	__u8 rem_ip[16];
	__u16 lan_port;
	__u16 rem_port;
	__u8 proto;
	__u8 family;
	__u8 pad[2];
};

struct flow_meta {
	__u64 tx_bytes;
	__u64 rx_bytes;
	__u64 tx_packets;
	__u64 rx_packets;
	__u64 last_seen_ns;
	__u64 win_start_ns;
	__u16 win_packets;
	__u16 pps_est;
	__u16 avg_pkt_len;
	__u8 dscp;
	__u8 reason;
	__u8 lan_mac[6];
	__u8 pad[2];
};
_Static_assert(sizeof(struct flow_meta) == 64, "flow_meta must fit in a single 64-byte cache line");

struct device_policy {
	__u8 profile;
	__u8 dscp_override;
	__u8 pad[6];
};

struct engine_config {
	__u64 bulk_threshold_bytes;
	__u32 dscp_enabled;
	__u32 game_max_avg_pkt;
	__u32 game_min_pps;
	__u32 game_max_pps;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 512);
	__type(key, struct device_key);
	__type(value, struct device_counters);
} device_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct flow_key);
	__type(value, struct flow_meta);
} flow_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct device_key);
	__type(value, struct device_policy);
} device_policy_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct engine_config);
} engine_config_map SEC(".maps");

struct parsed_pkt {
	struct flow_key fk;
	__u32 l3_off;
	__u32 ipv4_lan;
	__u8 cur_dscp;
	__u8 is_frag;
	__u8 ok;
};

static __always_inline void add_tin_bytes(struct device_counters *dc, __u8 dscp, __u64 bytes)
{
	if (dscp == DSCP_EF || dscp == DSCP_CS5 || dscp >= 44) {
		dc->tin_voice_bytes += bytes;
	} else if (dscp == DSCP_AF41 || (dscp >= 24 && dscp < 44)) {
		dc->tin_video_bytes += bytes;
	} else if (dscp == DSCP_CS1) {
		dc->tin_bulk_bytes += bytes;
	} else {
		dc->tin_be_bytes += bytes;
	}
}

static __always_inline void parse_packet(struct __sk_buff *skb, int is_ingress, struct parsed_pkt *out)
{
	__builtin_memset(out, 0, sizeof(*out));

	// Pull L2+VLAN+L3+L4 headers (up to 96 B) into linear SKB memory when GRO or
	// PPPoE/tunnel decapsulation leaves headers in paged fragments.
	__u32 pull_len = skb->len < 96 ? skb->len : 96;
	if ((long)skb->data_end - (long)skb->data < (long)pull_len && pull_len > 0) {
		if (bpf_skb_pull_data(skb, pull_len) < 0)
			return;
	}

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end)
		return;

	__u16 h_proto = eth->h_proto;
	__u32 off = sizeof(*eth);

	if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
		struct vlan_hdr *vh = data + off;
		if ((void *)(vh + 1) > data_end)
			return;
		h_proto = vh->h_vlan_encapsulated_proto;
		off += sizeof(*vh);
	}

	out->l3_off = off;

	if (h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = data + off;
		if ((void *)(iph + 1) > data_end)
			return;
		__u32 ihl = (__u32)iph->ihl * 4;
		if (ihl < sizeof(*iph) || ihl > 60)
			return;
		if (data + off + ihl > data_end)
			return;

		out->fk.family = 4;
		out->fk.proto = iph->protocol;
		out->cur_dscp = (iph->tos >> 2) & 0x3f;
		// Non-first IPv4 fragments carry payload bytes at L4 offset, not TCP/UDP headers.
		if ((iph->frag_off & bpf_htons(0x1FFF)) != 0)
			out->is_frag = 1;
		if (is_ingress) {
			__builtin_memcpy(out->fk.lan_ip, &iph->saddr, 4);
			__builtin_memcpy(out->fk.rem_ip, &iph->daddr, 4);
			out->ipv4_lan = iph->saddr;
		} else {
			__builtin_memcpy(out->fk.lan_ip, &iph->daddr, 4);
			__builtin_memcpy(out->fk.rem_ip, &iph->saddr, 4);
			out->ipv4_lan = iph->daddr;
		}
		off += ihl;
	} else if (h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = data + off;
		if ((void *)(ip6 + 1) > data_end)
			return;

		out->fk.family = 6;
		out->fk.proto = ip6->nexthdr;
		out->cur_dscp = ((__u8)(ip6->priority << 2) | ((ip6->flow_lbl[0] >> 6) & 0x03)) & 0x3f;
		if (is_ingress) {
			__builtin_memcpy(out->fk.lan_ip, &ip6->saddr, 16);
			__builtin_memcpy(out->fk.rem_ip, &ip6->daddr, 16);
		} else {
			__builtin_memcpy(out->fk.lan_ip, &ip6->daddr, 16);
			__builtin_memcpy(out->fk.rem_ip, &ip6->saddr, 16);
		}
		off += sizeof(*ip6);
	} else {
		return;
	}

	if (!out->is_frag) {
		if (out->fk.proto == IPPROTO_TCP) {
			struct tcphdr *tcph = data + off;
			if ((void *)(tcph + 1) <= data_end) {
				if (is_ingress) {
					out->fk.lan_port = bpf_ntohs(tcph->source);
					out->fk.rem_port = bpf_ntohs(tcph->dest);
				} else {
					out->fk.lan_port = bpf_ntohs(tcph->dest);
					out->fk.rem_port = bpf_ntohs(tcph->source);
				}
			}
		} else if (out->fk.proto == IPPROTO_UDP) {
			struct udphdr *udph = data + off;
			if ((void *)(udph + 1) <= data_end) {
				if (is_ingress) {
					out->fk.lan_port = bpf_ntohs(udph->source);
					out->fk.rem_port = bpf_ntohs(udph->dest);
				} else {
					out->fk.lan_port = bpf_ntohs(udph->dest);
					out->fk.rem_port = bpf_ntohs(udph->source);
				}
			}
		}
	}

	out->ok = 1;
}

static __always_inline void classify_flow(
	const struct flow_key *fk,
	const struct flow_meta *fm,
	const struct device_policy *pol,
	const struct engine_config *cfg,
	__u8 *out_dscp,
	__u8 *out_reason)
{
	__u64 total_bytes = fm->tx_bytes + fm->rx_bytes;
	__u64 total_pkts = fm->tx_packets + fm->rx_packets;
	__u64 bulk_thresh = cfg && cfg->bulk_threshold_bytes > 0 ? cfg->bulk_threshold_bytes : 262144000ULL;
	__u32 max_game_pkt = cfg && cfg->game_max_avg_pkt > 0 ? cfg->game_max_avg_pkt : 560U;
	__u32 min_game_pps = cfg && cfg->game_min_pps > 0 ? cfg->game_min_pps : 12U;
	__u32 max_game_pps = cfg && cfg->game_max_pps > 0 ? cfg->game_max_pps : 300U;

	// Bidirectional packet-size & protocol guards used across policies and heuristics (RFC 4594 / CAKE diffserv4):
	// - is_quic_web: HTTP/3 QUIC (UDP:443/80) carries buffered web/video with tiny upload ACKs; keep in Best Effort
	//   (or Bulk past bulk_thresh) unless the device is explicitly assigned the Streaming profile.
	// - is_heavy_dl: average download frames >950 B indicate HD video or file download, not game/VoIP ticks.
	// - is_video_dl: bidirectional WebRTC/RTP video viewing (camera-off incoming HD video stream 700..1350 B).
	// - is_bulk_pkt: either upload OR download carries MTU-sized frames (>=1050 B), so large TCP/QUIC downloads
	//   (whose upload direction is 66 B ACKs) still demote cleanly to Bulk (CS1) past bulk_thresh.
	__u8 is_quic_web = (fk->proto == IPPROTO_UDP && (fk->rem_port == 443 || fk->rem_port == 80));
	__u8 is_heavy_dl = (fm->rx_packets >= 16 && fm->rx_bytes > fm->rx_packets * 950ULL);
	__u8 is_video_dl = (fm->rx_packets >= 20 &&
			    fm->rx_bytes > fm->rx_packets * 700ULL &&
			    fm->rx_bytes <= fm->rx_packets * 1350ULL);
	__u8 is_bulk_pkt = (fm->avg_pkt_len >= 1050 ||
			    (fm->rx_packets >= 64 && fm->rx_bytes >= fm->rx_packets * 1050ULL));

	// 1. Immutable core protocol priorities (DNS/DoT/DoQ, NTP, VoIP/WebRTC STUN/SIP, interactive shells, BitTorrent)
	if (fk->rem_port == 53 || fk->rem_port == 853) {
		*out_dscp = DSCP_CS5;
		*out_reason = REASON_DNS;
		return;
	}
	if (fk->proto == IPPROTO_UDP && fk->rem_port == 123) {
		*out_dscp = DSCP_EF;
		*out_reason = REASON_NTP;
		return;
	}
	if (fk->proto == IPPROTO_UDP &&
	    (fk->rem_port == 3478 || fk->rem_port == 3479 || fk->rem_port == 5060 || fk->rem_port == 5061)) {
		*out_dscp = DSCP_CS5;
		*out_reason = REASON_GAMING;
		return;
	}
	if ((fk->proto == IPPROTO_TCP && (fk->rem_port == 22 || fk->rem_port == 3389 || fk->rem_port == 5900)) ||
	    (fk->proto == IPPROTO_UDP && fk->rem_port == 3389)) {
		// Demote bulk SCP/SFTP transfers on TCP:22 instead of pinning multi-GB copies in AF41
		if (fk->rem_port == 22 && is_bulk_pkt && total_bytes > bulk_thresh) {
			*out_dscp = DSCP_CS1;
			*out_reason = REASON_BULK;
		} else {
			*out_dscp = DSCP_AF41;
			*out_reason = REASON_INTERACT;
		}
		return;
	}
	if (fk->rem_port >= 6881 && fk->rem_port <= 6889) {
		*out_dscp = DSCP_CS1;
		*out_reason = REASON_BULK;
		return;
	}

	// 2. Explicit per-device policy configured in Hive UI
	if (pol) {
		if (pol->dscp_override <= 63) {
			*out_dscp = pol->dscp_override;
			*out_reason = REASON_POLICY;
			return;
		}
		if (pol->profile == POLICY_BULK) {
			*out_dscp = DSCP_CS1;
			*out_reason = REASON_POLICY;
			return;
		}
		if (pol->profile == POLICY_GAMING) {
			if (total_bytes > bulk_thresh && is_bulk_pkt) {
				*out_dscp = DSCP_CS1;
				*out_reason = REASON_BULK;
			} else if (is_heavy_dl || (is_quic_web && is_heavy_dl)) {
				*out_dscp = DSCP_CS0;
				*out_reason = REASON_DEFAULT;
			} else if ((fk->proto == IPPROTO_UDP && !is_quic_web) || fm->avg_pkt_len <= 512) {
				*out_dscp = DSCP_EF;
				*out_reason = REASON_POLICY;
			} else {
				*out_dscp = DSCP_AF41;
				*out_reason = REASON_POLICY;
			}
			return;
		}
		if (pol->profile == POLICY_STREAMING) {
			if (total_bytes > bulk_thresh && is_bulk_pkt) {
				*out_dscp = DSCP_CS0;
				*out_reason = REASON_DEFAULT;
			} else {
				*out_dscp = DSCP_AF41;
				*out_reason = REASON_POLICY;
			}
			return;
		}
		if (pol->profile == POLICY_NORMAL) {
			*out_dscp = DSCP_CS0;
			*out_reason = REASON_POLICY;
			return;
		}
	}

	// 3. Automatic port-agnostic heuristic classifier (POLICY_AUTO)
	if (fk->proto == IPPROTO_UDP &&
	    !is_quic_web &&
	    !is_heavy_dl &&
	    total_pkts >= 12 &&
	    fm->avg_pkt_len >= 50 && fm->avg_pkt_len <= max_game_pkt &&
	    fm->pps_est >= min_game_pps && fm->pps_est <= max_game_pps &&
	    total_bytes < bulk_thresh) {
		*out_dscp = DSCP_EF;
		*out_reason = REASON_GAMING;
		return;
	}

	// Real-time video conferencing & screen sharing (Zoom, Meet, Teams, Discord, FaceTime):
	// matches outgoing camera frames (560..1250 B) and camera-off incoming HD video streams
	// (is_video_dl), while excluding MTU-sized bulk UDP transfers (e.g. uTP BitTorrent).
	if (fk->proto == IPPROTO_UDP &&
	    !is_quic_web &&
	    !is_bulk_pkt &&
	    total_pkts >= 20 &&
	    fm->pps_est >= 15 && fm->pps_est <= 250 &&
	    total_bytes < bulk_thresh &&
	    ((fm->avg_pkt_len > max_game_pkt && fm->avg_pkt_len <= 1250) || (is_video_dl && fm->avg_pkt_len >= 40))) {
		*out_dscp = DSCP_AF41;
		*out_reason = REASON_VIDEO;
		return;
	}

	if (is_bulk_pkt && total_bytes > bulk_thresh) {
		*out_dscp = DSCP_CS1;
		*out_reason = REASON_BULK;
		return;
	}

	*out_dscp = DSCP_CS0;
	*out_reason = REASON_DEFAULT;
}

static __always_inline void apply_dscp_and_mark(struct __sk_buff *skb, __u32 l3_off, __u8 family, __u8 dscp)
{
	if (l3_off < sizeof(struct ethhdr) || l3_off > sizeof(struct ethhdr) + 8)
		return;
	// Clamp explicitly so the kernel eBPF verifier retains a bounded packet offset after stack reloads
	l3_off &= 0x1f;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (family == 4) {
		struct iphdr *iph = data + l3_off;
		if ((void *)(iph + 1) > data_end)
			return;
		__u8 old_tos = iph->tos;
		__u8 new_tos = ((dscp & 0x3f) << 2) | (old_tos & 0x03);
		if (old_tos != new_tos) {
			// In network byte order, TOS is the second byte of the first 16-bit IPv4 header word
			bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check),
					    (__u64)bpf_htons((__u16)old_tos),
					    (__u64)bpf_htons((__u16)new_tos), 2);
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tos),
					    &new_tos, sizeof(new_tos), 0);
		}
	} else if (family == 6) {
		struct ipv6hdr *ip6 = data + l3_off;
		if ((void *)(ip6 + 1) > data_end)
			return;
		__u8 b0 = *((__u8 *)ip6);
		__u8 b1 = *((__u8 *)ip6 + 1);
		__u8 old_tc = ((b0 & 0x0f) << 4) | ((b1 & 0xf0) >> 4);
		__u8 new_tc = ((dscp & 0x3f) << 2) | (old_tc & 0x03);
		if (old_tc != new_tc) {
			__u8 nb[2];
			nb[0] = (b0 & 0xf0) | ((new_tc >> 4) & 0x0f);
			nb[1] = ((new_tc & 0x0f) << 4) | (b1 & 0x0f);
			bpf_skb_store_bytes(skb, l3_off, nb, sizeof(nb), 0);
		}
	}

	// Encode 6-bit DSCP + valid bit (0x40) in skb->mark for nftables ct-mark & ifb0 act_ctinfo
	skb->mark = (skb->mark & ~(DSCP_MARK_MASK | DSCP_MARK_VALID)) | (dscp & DSCP_MARK_MASK) | DSCP_MARK_VALID;
}

SEC("tc")
int netbee_lan_ingress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;

	// Skip multicast/broadcast source MACs
	if (eth->h_source[0] & 0x01)
		return TC_ACT_OK;

	struct device_key dk = {};
	__builtin_memcpy(dk.mac, eth->h_source, 6);

	struct parsed_pkt pkt;
	parse_packet(skb, 1, &pkt);
	if (!pkt.ok)
		return TC_ACT_OK;

	__u64 now = bpf_ktime_get_ns();
	__u64 pkt_len = (__u64)skb->len;
	__u16 len16 = pkt_len > 65535 ? 65535 : (__u16)pkt_len;

	// Skip flow-table insertion and port-based DSCP promotion for non-first IPv4
	// fragments so payload bytes can neither pollute flow_state nor spoof priority ports.
	if (pkt.is_frag) {
		struct device_counters *dc = bpf_map_lookup_elem(&device_stats, &dk);
		if (dc) {
			dc->tx_bytes += pkt_len;
			dc->tx_packets += 1;
			dc->last_seen_ns = now;
			add_tin_bytes(dc, DSCP_CS0, pkt_len);
		}
		return TC_ACT_OK;
	}

	// Update per-flow EWMA packet length, PPS window, and byte/packet totals
	struct flow_meta *fm = pkt.is_frag ? NULL : bpf_map_lookup_elem(&flow_state, &pkt.fk);
	if (!fm) {
		struct flow_meta init_fm = {};
		init_fm.tx_bytes = pkt_len;
		init_fm.tx_packets = 1;
		init_fm.last_seen_ns = now;
		init_fm.win_start_ns = now;
		init_fm.win_packets = 1;
		init_fm.pps_est = 1;
		init_fm.avg_pkt_len = len16;
		__builtin_memcpy(init_fm.lan_mac, dk.mac, 6);
		bpf_map_update_elem(&flow_state, &pkt.fk, &init_fm, BPF_ANY);
		fm = bpf_map_lookup_elem(&flow_state, &pkt.fk);
	} else {
		__sync_fetch_and_add(&fm->tx_bytes, pkt_len);
		__sync_fetch_and_add(&fm->tx_packets, 1);
		fm->last_seen_ns = now;
		// 1/8 EWMA smoothing for average packet size
		fm->avg_pkt_len = (__u16)(((__u32)fm->avg_pkt_len * 7 + (__u32)len16) >> 3);
		if (now >= fm->win_start_ns && now - fm->win_start_ns >= 1000000000ULL) {
			fm->pps_est = fm->win_packets;
			fm->win_start_ns = now;
			fm->win_packets = 1;
		} else if (fm->win_packets < 0xFFFFU) {
			// Saturate at u16::MAX so >65.5 kpps floods cannot wrap into low-PPS gaming thresholds
			fm->win_packets += 1;
		}
	}

	__u32 cfg_key = 0;
	struct engine_config *cfg = bpf_map_lookup_elem(&engine_config_map, &cfg_key);
	struct device_policy *pol = bpf_map_lookup_elem(&device_policy_map, &dk);

	__u8 dscp = pkt.cur_dscp;
	__u8 reason = REASON_DEFAULT;
	if (fm) {
		classify_flow(&pkt.fk, fm, pol, cfg, &dscp, &reason);
		fm->dscp = dscp;
		fm->reason = reason;
	}

	if (cfg && cfg->dscp_enabled) {
		apply_dscp_and_mark(skb, pkt.l3_off, pkt.fk.family, dscp);
	}

	// Update per-CPU LAN device upload counters
	struct device_counters *dc = bpf_map_lookup_elem(&device_stats, &dk);
	if (!dc) {
		struct device_counters init_dc = {};
		init_dc.tx_bytes = pkt_len;
		init_dc.tx_packets = 1;
		init_dc.last_seen_ns = now;
		init_dc.ipv4 = pkt.ipv4_lan;
		init_dc.active_dscp = dscp;
		add_tin_bytes(&init_dc, dscp, pkt_len);
		bpf_map_update_elem(&device_stats, &dk, &init_dc, BPF_ANY);
	} else {
		dc->tx_bytes += pkt_len;
		dc->tx_packets += 1;
		dc->last_seen_ns = now;
		if (pkt.ipv4_lan != 0)
			dc->ipv4 = pkt.ipv4_lan;
		dc->active_dscp = dscp;
		add_tin_bytes(dc, dscp, pkt_len);
	}

	return TC_ACT_OK;
}

SEC("tc")
int netbee_lan_egress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;

	// Skip multicast/broadcast destination MACs (ARP, mDNS, SSDP)
	if (eth->h_dest[0] & 0x01)
		return TC_ACT_OK;

	struct device_key dk = {};
	__builtin_memcpy(dk.mac, eth->h_dest, 6);

	struct parsed_pkt pkt;
	parse_packet(skb, 0, &pkt);
	if (!pkt.ok)
		return TC_ACT_OK;

	__u64 now = bpf_ktime_get_ns();
	__u64 pkt_len = (__u64)skb->len;
	__u8 eff_dscp = pkt.cur_dscp;

	struct flow_meta *fm = pkt.is_frag ? NULL : bpf_map_lookup_elem(&flow_state, &pkt.fk);
	if (fm) {
		__sync_fetch_and_add(&fm->rx_bytes, pkt_len);
		__sync_fetch_and_add(&fm->rx_packets, 1);
		// Only refresh flow last_seen_ns on WAN->LAN egress for pure one-way flows.
		// For bidirectional TCP/QUIC/UDP flows (tx_packets > 0), require real LAN-originated
		// ingress packets so unanswered internet retransmits toward a disconnected Wi-Fi
		// client cannot keep stale flows alive past FLOW_STALE_NS.
		if (fm->tx_packets == 0)
			fm->last_seen_ns = now;
		if (fm->reason != REASON_DEFAULT)
			eff_dscp = fm->dscp;
	}

	struct device_counters *dc = bpf_map_lookup_elem(&device_stats, &dk);
	if (!dc) {
		struct device_counters init_dc = {};
		init_dc.rx_bytes = pkt_len;
		init_dc.rx_packets = 1;
		init_dc.last_seen_ns = 0;
		init_dc.ipv4 = pkt.ipv4_lan;
		init_dc.active_dscp = eff_dscp;
		add_tin_bytes(&init_dc, eff_dscp, pkt_len);
		bpf_map_update_elem(&device_stats, &dk, &init_dc, BPF_ANY);
	} else {
		dc->rx_bytes += pkt_len;
		dc->rx_packets += 1;
		// Do not bump dc->last_seen_ns on egress; preserve it as last LAN-ingress proof of life.
		if (pkt.ipv4_lan != 0)
			dc->ipv4 = pkt.ipv4_lan;
		dc->active_dscp = eff_dscp;
		add_tin_bytes(dc, eff_dscp, pkt_len);
	}

	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
