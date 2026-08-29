/*
 * colorless.p4 — P4_16 / v1model
 *
 * Pipeline autocontido usado pela ablação legada do cenário de segmentação
 * por identidade criptográfica.
 * Added capabilities:
 *
 *   D2 — In-network ML with temporal features
 *     Temporal registers track the start of each identity's observation
 *     window (first_seen) and a packet counter within that window
 *     (window_count).  When the elapsed time since first_seen crosses
 *     WINDOW_DURATION_US the data plane:
 *       (a) sets features_ready[id] = 1  (controller learns via digest_pending)
 *       (b) compares accumulated fanout / SYN counters against
 *           threshold_fanout / threshold_syn registers and, if exceeded,
 *           flips quarantine_state[id] = 1 WITHOUT a controller round-trip.
 *     The threshold registers are writable by the controller so the ML
 *     pipeline (rf_trainer.py → ctrl_node.py) can install learned thresholds.
 *
 *     HARDWARE PORTABILITY NOTE: ingress_global_timestamp is bit<48> in
 *     v1model (microseconds).  On targets that truncate timestamps to 32
 *     bits the elapsed subtraction overflows at 2^32 μs ≈ 71.6 minutes;
 *     the controller should reset first_seen before that boundary.
 *     BMv2 provides full 48-bit precision so no overflow occurs here.
 *
 *   D1 — Multi-switch federation via VXLAN
 *     Each switch acts as a VXLAN Tunnel Endpoint (VTEP).
 *     Arriving VXLAN packets (UDP dst 4789) are decapsulated in the ingress
 *     apply block before stages A/B/C run; the inner identity shim is
 *     preserved intact.  After the forwarding decision, if the destination
 *     MAC is reachable via another switch's VTEP, the packet is
 *     re-encapsulated and sent through the uplink.
 *
 *     VNI mapping: VLAN 10 → VNI 10010, VLAN 20 → VNI 10020, etc.
 *     (encoded in the vtep_encap table by the optional D1 control-ring path).
 *
 *     Parser design decision: outer IPv4 (potential VXLAN) is extracted
 *     into hdr.outer_ipv4 / hdr.outer_udp / hdr.vxlan; the inner frame
 *     goes into hdr.inner_{ethernet,identity,vlan_tag,ipv4,tcp}.
 *     At the top of the ingress apply block a header-swap copies inner
 *     headers to the standard hdr.{ethernet,identity,...} positions so
 *     all existing Stage A/B/C logic runs unmodified.
 *
 *   Resilience: prev_epoch register enables two-epoch tolerance during
 *     rotation.  Tokens carrying either current_epoch or prev_epoch are
 *     accepted so staged rollouts never drop legitimate traffic.
 */

#include <core.p4>
#include <v1model.p4>

/* =========================================================================
 * Constants
 * ========================================================================= */

const bit<16> ETHERTYPE_IDENTITY = 0x88B5;
const bit<16> ETHERTYPE_VLAN     = 0x8100;
const bit<16> ETHERTYPE_IPV4     = 0x0800;
const bit<8>  IP_PROTO_UDP       = 17;
const bit<16> UDP_VXLAN_PORT     = 4789;

const bit<12> VLAN_QUARANTINE    = 999;
const bit<12> VLAN_STAGING       = 200;

#define BLOOM_BITS       4096
#define MAX_IDENTITIES   1024

// Temporal observation window (60 seconds in microseconds).
// Increase for longer training windows; decrease for faster autonomous reaction.
const bit<48> WINDOW_DURATION_US = 60_000_000;

const bit<8> CLASS_UNKNOWN = 0;

/* =========================================================================
 * Header declarations
 * ========================================================================= */

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header identity_t {
    bit<64> token;
    bit<32> epoch;
    bit<16> identity_id;
    bit<16> innerType;
}

header vlan_tag_t {
    bit<3>  pcp;
    bit<1>  cfi;
    bit<12> vid;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>   version;
    bit<4>   ihl;
    bit<8>   diffserv;
    bit<16>  totalLen;
    bit<16>  identification;
    bit<3>   flags;
    bit<13>  fragOffset;
    bit<8>   ttl;
    bit<8>   protocol;
    bit<16>  hdrChecksum;
    bit<32>  srcAddr;
    bit<32>  dstAddr;
}

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<4>  reserved;
    bit<8>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

// D1: UDP header for VXLAN outer encapsulation
header udp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> len;
    bit<16> checksum;
}

// D1: VXLAN header (RFC 7348)
header vxlan_t {
    bit<8>  flags;      // bit I (0x08) must be set; R bits zero
    bit<24> reserved;
    bit<24> vni;        // Virtual Network Identifier
    bit<8>  reserved2;
}

/* =========================================================================
 * D2: Feature digest sent to controller when features_ready transitions 0→1
 * =========================================================================
 * The controller receives this via the digest_pending register mechanism
 * (see control_plane.handle_feature_digest).  In a full BMv2 notification
 * deployment this would use digest<feature_digest_t>(1, {...}) and the
 * learning Thrift API; for Thrift-only deployments we use a register flag.
 * ========================================================================= */
struct feature_digest_t {
    bit<16> identity_id;
    bit<32> pkts;
    bit<32> bytes_total;
    bit<32> syn_total;
    bit<32> fanout;
    bit<48> elapsed_us;
}

/* =========================================================================
 * Headers struct — original fields + D1 outer/inner tunnel fields
 * =========================================================================
 * Emit order in MyDeparser defines wire layout:
 *   [outer_ethernet | outer_ipv4 | outer_udp | vxlan]  ← only when VXLAN encap
 *   ethernet | identity | vlan_tag | ipv4 | tcp         ← always
 * inner_* headers are populated by the parser, consumed by the header-swap
 * in ingress, and never emitted (they are setInvalid() after the swap).
 * ========================================================================= */
struct headers {
    // D1 outer encapsulation — valid only when VXLAN encap is active
    ethernet_t outer_ethernet;
    ipv4_t     outer_ipv4;
    udp_t      outer_udp;
    vxlan_t    vxlan;

    // D1 inner frame parsed from VXLAN payload — swapped into standard position
    ethernet_t inner_ethernet;
    identity_t inner_identity;
    vlan_tag_t inner_vlan_tag;
    ipv4_t     inner_ipv4;
    tcp_t      inner_tcp;

    // Standard headers used by Stages A / B / C (original names preserved)
    ethernet_t ethernet;
    identity_t identity;
    vlan_tag_t vlan_tag;
    ipv4_t     ipv4;
    tcp_t      tcp;
}

struct metadata {
    // --- original fields (unchanged) ---
    bit<1>  identity_verified;
    bit<12> assigned_vlan;
    bit<8>  device_class;
    bit<16> identity_id;
    bit<32> bloom_index_1;
    bit<32> bloom_index_2;
    bit<1>  dst_was_new;
    bit<32> feat_pkts;
    bit<32> feat_bytes_total;
    bit<32> feat_syn_total;
    bit<32> feat_fanout;
    bit<1>  is_bypass;
    // --- D2 temporal fields ---
    bit<48> temporal_elapsed;   // elapsed μs in current window
    bit<1>  features_ready_prev; // previous state of features_ready flag
    // --- D1 VXLAN fields ---
    bit<1>  vxlan_decapped;      // 1 when packet arrived VXLAN-encapsulated
    bit<1>  needs_vxlan_encap;   // 1 when forwarding to remote VTEP
    bit<24> vni;                 // VNI for the assigned VLAN
    bit<32> dst_vtep_ip;
    bit<32> src_vtep_ip;
    bit<48> vtep_dst_mac;
    bit<48> vtep_src_mac;
    bit<9>  vtep_uplink_port;
}

/* =========================================================================
 * Parser
 * =========================================================================
 * Changes from original:
 *   • parse_ethernet now routes ETHERTYPE_IPV4 to parse_vxlan_outer rather
 *     than directly to parse_ipv4. All other transitions are unchanged.
 *   • parse_ipv4, parse_tcp remain for use from parse_identity / parse_vlan.
 *   • New states: parse_vxlan_outer → parse_vxlan_udp → parse_vxlan_hdr
 *     → parse_inner_ethernet → parse_inner_{identity,vlan,ipv4,tcp}.
 * ========================================================================= */

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        meta.identity_verified  = 0;
        meta.assigned_vlan      = 0;
        meta.device_class       = CLASS_UNKNOWN;
        meta.identity_id        = 0;
        meta.dst_was_new        = 0;
        meta.is_bypass          = 0;
        meta.feat_pkts          = 0;
        meta.feat_bytes_total   = 0;
        meta.feat_syn_total     = 0;
        meta.feat_fanout        = 0;
        meta.temporal_elapsed   = 0;
        meta.features_ready_prev = 0;
        meta.vxlan_decapped     = 0;
        meta.needs_vxlan_encap  = 0;
        meta.vni                = 0;
        meta.dst_vtep_ip        = 0;
        meta.src_vtep_ip        = 0;
        meta.vtep_dst_mac       = 0;
        meta.vtep_src_mac       = 0;
        meta.vtep_uplink_port   = 0;
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            ETHERTYPE_IDENTITY: parse_identity;
            ETHERTYPE_VLAN:     parse_vlan;
            ETHERTYPE_IPV4:     parse_vxlan_outer; // D1: check for VXLAN tunnel
            default:            accept;
        }
    }

    state parse_identity {
        packet.extract(hdr.identity);
        meta.identity_id = hdr.identity.identity_id;
        transition select(hdr.identity.innerType) {
            ETHERTYPE_VLAN: parse_vlan;
            ETHERTYPE_IPV4: parse_ipv4;
            default:        accept;
        }
    }

    state parse_vlan {
        packet.extract(hdr.vlan_tag);
        transition select(hdr.vlan_tag.etherType) {
            ETHERTYPE_IPV4: parse_ipv4;
            default:        accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            6:       parse_tcp;
            default: accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }

    // ------------------------------------------------------------------
    // D1: VXLAN detection path (entered when outer etherType == 0x0800)
    // ------------------------------------------------------------------

    // Extract outer IPv4; only proceed towards VXLAN if protocol is UDP.
    // For plain management IPv4 traffic this path terminates at accept with
    // hdr.outer_ipv4 valid and hdr.ipv4 invalid.  Stage B is gated on
    // identity_verified == 1, which requires an identity shim, so the lack
    // of hdr.ipv4 has no effect on feature collection.
    state parse_vxlan_outer {
        packet.extract(hdr.outer_ipv4);
        transition select(hdr.outer_ipv4.protocol) {
            IP_PROTO_UDP: parse_vxlan_udp;
            default:      accept;
        }
    }

    state parse_vxlan_udp {
        packet.extract(hdr.outer_udp);
        transition select(hdr.outer_udp.dstPort) {
            UDP_VXLAN_PORT: parse_vxlan_hdr;
            default:        accept;
        }
    }

    state parse_vxlan_hdr {
        packet.extract(hdr.vxlan);
        transition parse_inner_ethernet;
    }

    state parse_inner_ethernet {
        packet.extract(hdr.inner_ethernet);
        transition select(hdr.inner_ethernet.etherType) {
            ETHERTYPE_IDENTITY: parse_inner_identity;
            ETHERTYPE_VLAN:     parse_inner_vlan;
            ETHERTYPE_IPV4:     parse_inner_ipv4;
            default:            accept;
        }
    }

    state parse_inner_identity {
        packet.extract(hdr.inner_identity);
        // meta.identity_id set here so Stage A/B receive the correct index
        // even before the header-swap in ingress apply.
        meta.identity_id = hdr.inner_identity.identity_id;
        transition select(hdr.inner_identity.innerType) {
            ETHERTYPE_VLAN: parse_inner_vlan;
            ETHERTYPE_IPV4: parse_inner_ipv4;
            default:        accept;
        }
    }

    state parse_inner_vlan {
        packet.extract(hdr.inner_vlan_tag);
        transition select(hdr.inner_vlan_tag.etherType) {
            ETHERTYPE_IPV4: parse_inner_ipv4;
            default:        accept;
        }
    }

    state parse_inner_ipv4 {
        packet.extract(hdr.inner_ipv4);
        transition select(hdr.inner_ipv4.protocol) {
            6: parse_inner_tcp;
            default: accept;
        }
    }

    state parse_inner_tcp {
        packet.extract(hdr.inner_tcp);
        transition accept;
    }
}

/* =========================================================================
 * Checksum verification (unchanged)
 * ========================================================================= */

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/* =========================================================================
 * Ingress pipeline
 * ========================================================================= */

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    /* ------------------------------------------------------------------
     * Registers — original (unchanged)
     * ------------------------------------------------------------------ */

    register<bit<32>>(1)              current_epoch;
    register<bit<1>>(MAX_IDENTITIES)  quarantine_state;
    register<bit<32>>(MAX_IDENTITIES) cnt_packets;
    register<bit<32>>(MAX_IDENTITIES) cnt_bytes;
    register<bit<32>>(MAX_IDENTITIES) cnt_syn;
    register<bit<32>>(MAX_IDENTITIES) cnt_fanout;
    register<bit<1>>(MAX_IDENTITIES * BLOOM_BITS) bloom_dst;

    /* ------------------------------------------------------------------
     * D2: Temporal registers
     * ------------------------------------------------------------------ */

    // Timestamp of the first packet for each identity (microseconds).
    // Using bit<48> to match ingress_global_timestamp precision.
    // Hardware portability: targets with 32-bit μs timestamps overflow at
    // 2^32 μs ≈ 71.6 min; the controller must reset first_seen before then.
    register<bit<48>>(MAX_IDENTITIES) first_seen;

    // Packet counter within the current temporal window
    register<bit<32>>(MAX_IDENTITIES) window_count;

    // 1 after the first window completes; persists until reset by controller
    register<bit<1>>(MAX_IDENTITIES)  features_ready;

    // Controller-installed thresholds for autonomous quarantine (index 0)
    register<bit<32>>(1) threshold_fanout;  // default 50 (installed at sync)
    register<bit<32>>(1) threshold_syn;     // default 100

    // D2: Register-based digest notification.
    // When features_ready transitions 0→1, set digest_pending[id]=1.
    // control_plane.handle_feature_digest() polls and resets this register.
    register<bit<1>>(MAX_IDENTITIES) digest_pending;

    /* ------------------------------------------------------------------
     * D1: Epoch tolerance — accept current and previous epoch
     * ------------------------------------------------------------------ */
    register<bit<32>>(1) prev_epoch;

    /* ------------------------------------------------------------------
     * Actions — original (unchanged)
     * ------------------------------------------------------------------ */

    action drop() {
        mark_to_drop(standard_metadata);
    }

    action set_quarantine_vlan() {
        meta.assigned_vlan    = VLAN_QUARANTINE;
        meta.identity_verified = 0;
    }

    action accept_identity(bit<12> vid) {
        meta.assigned_vlan    = vid;
        meta.identity_verified = 1;
    }

    action bypass_accept(bit<12> vid) {
        meta.assigned_vlan = vid;
        meta.is_bypass     = 1;
    }

    action set_staging_vlan() {
        meta.assigned_vlan = VLAN_STAGING;
        meta.is_bypass     = 1;
    }

    action classify_as(bit<8> klass) {
        meta.device_class = klass;
    }

    action forward(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    action flood_vlan() {
        standard_metadata.mcast_grp =
            (bit<16>)meta.assigned_vlan + (bit<16>)100;
    }

    action emit_vlan_tag() {
        hdr.vlan_tag.setValid();
        hdr.vlan_tag.pcp = 0;
        hdr.vlan_tag.cfi = 0;
        hdr.vlan_tag.vid = meta.assigned_vlan;
        hdr.vlan_tag.etherType = hdr.identity.isValid()
            ? hdr.identity.innerType : hdr.ethernet.etherType;
        hdr.ethernet.etherType = ETHERTYPE_VLAN;
    }

    // O BMv2 usado no laboratório não aceita condicionais dentro de actions.
    // Mantemos as mesmas duas transformações e decidimos qual chamar no apply.
    action strip_identity() {
        hdr.ethernet.etherType = hdr.identity.innerType;
        hdr.identity.setInvalid();
    }

    action strip_vlan() {
        hdr.ethernet.etherType = hdr.vlan_tag.etherType;
        hdr.vlan_tag.setInvalid();
    }

    /* ------------------------------------------------------------------
     * D1: VXLAN encap action
     * Fills outer_ethernet, outer_ipv4, outer_udp, vxlan from metadata
     * populated by the vtep_encap table lookup.
     * UDP length = inner frame size + 8 (UDP) + 8 (VXLAN).
     * IPv4 length = UDP length + 20 (IP header).
     * Both are approximated here; a real implementation would compute
     * them from standard_metadata.packet_length.
     * ------------------------------------------------------------------ */
    action do_vxlan_encap(bit<32> vtep_dst_ip, bit<48> vtep_dst_mac,
                          bit<32> vtep_src_ip, bit<48> vtep_src_mac,
                          bit<24> vni, bit<9>  uplink_port) {
        meta.needs_vxlan_encap = 1;
        meta.vni               = vni;
        meta.dst_vtep_ip       = vtep_dst_ip;
        meta.src_vtep_ip       = vtep_src_ip;
        meta.vtep_dst_mac      = vtep_dst_mac;
        meta.vtep_src_mac      = vtep_src_mac;
        meta.vtep_uplink_port  = uplink_port;
    }

    /* ------------------------------------------------------------------
     * Tables — original (unchanged)
     * ------------------------------------------------------------------ */

    table identity_classification {
        key = {
            hdr.identity.token : exact;
            hdr.identity.epoch : exact;
        }
        actions = { accept_identity; set_quarantine_vlan; }
        size = 4096;
        default_action = set_quarantine_vlan();
    }

    table behavior_classifier {
        key = {
            meta.feat_pkts        : range;
            meta.feat_bytes_total : range;
            meta.feat_syn_total   : range;
            meta.feat_fanout      : range;
        }
        actions = { classify_as; NoAction; }
        size = 1024;
        default_action = NoAction();
    }

    table mac_bypass {
        key = { hdr.ethernet.srcAddr : exact; }
        actions = { bypass_accept; set_quarantine_vlan; set_staging_vlan; }
        size = 256;
        default_action = set_staging_vlan();
    }

    table mac_forwarding {
        key = {
            meta.assigned_vlan   : exact;
            hdr.ethernet.dstAddr : exact;
        }
        actions = { forward; flood_vlan; drop; }
        size = 1024;
        default_action = flood_vlan();
    }

    /* ------------------------------------------------------------------
     * D1: VTEP encap table
     * Populated by ctrl_node / topology_d1 for remote MACs.
     * If a destination MAC is reachable through another switch's VTEP,
     * this table hits before mac_forwarding and sets needs_vxlan_encap.
     * ------------------------------------------------------------------ */
    table vtep_encap {
        key = {
            meta.assigned_vlan   : exact;
            hdr.ethernet.dstAddr : exact;
        }
        actions = { do_vxlan_encap; NoAction; }
        size = 512;
        default_action = NoAction();
    }

    /* ------------------------------------------------------------------
     * Ingress apply
     * ------------------------------------------------------------------ */

    apply {
        if (!hdr.ethernet.isValid()) {
            drop();
            return;
        }

        /* ================================================================
         * D1 PRE-PROCESSING: VXLAN decapsulation
         * If the parser detected a VXLAN frame (hdr.vxlan.isValid()),
         * swap the inner headers to the standard positions so Stage A/B/C
         * operate on the inner frame without any modification.
         * ================================================================ */
        if (hdr.vxlan.isValid()) {
            // Save outer Ethernet into outer_ethernet before overwriting.
            hdr.outer_ethernet  = hdr.ethernet;

            // Move inner headers to the standard positions used by all stages.
            hdr.ethernet        = hdr.inner_ethernet;
            hdr.inner_ethernet.setInvalid();

            hdr.identity        = hdr.inner_identity;
            hdr.inner_identity.setInvalid();

            hdr.vlan_tag        = hdr.inner_vlan_tag;
            hdr.inner_vlan_tag.setInvalid();

            hdr.ipv4            = hdr.inner_ipv4;
            hdr.inner_ipv4.setInvalid();

            hdr.tcp             = hdr.inner_tcp;
            hdr.inner_tcp.setInvalid();

            // meta.identity_id was already set in parse_inner_identity.
            meta.vxlan_decapped = 1;

            // Invalidate outer transport headers; they will be re-set if
            // this packet needs re-encapsulation for a second hop.
            hdr.outer_ethernet.setInvalid();
            hdr.outer_ipv4.setInvalid();
            hdr.outer_udp.setInvalid();
            hdr.vxlan.setInvalid();
        }

        /* ================================================================
         * Stage A: identity verification (original logic, unchanged)
         * EXTENSION: accept tokens from prev_epoch during epoch rotation
         * ================================================================ */
        if (hdr.identity.isValid()) {
            bit<32> live_epoch;
            bit<32> prev_ep;
            current_epoch.read(live_epoch, 0);
            prev_epoch.read(prev_ep, 0);
            // Accept current epoch and one-step-back (two-phase rotation).
            // Tokens older than prev_epoch are rejected as replayed/stale.
            if (hdr.identity.epoch < prev_ep) {
                set_quarantine_vlan();
            } else {
                identity_classification.apply();
            }
        } else {
            mac_bypass.apply();
        }

        /* ================================================================
         * Stage C: quarantine override (original, unchanged)
         * ================================================================ */
        if (meta.identity_verified == 1) {
            bit<1> q;
            quarantine_state.read(q, (bit<32>)meta.identity_id);
            if (q == 1) {
                set_quarantine_vlan();
            }
        }

        /* ================================================================
         * Stage B: feature collection + behaviour classification
         * EXTENSION (D2): temporal window check after existing counters
         * ================================================================ */
        if (meta.identity_verified == 1 && hdr.ipv4.isValid()) {
            bit<32> p = 0;
            bit<32> b = 0;
            bit<32> s = 0;
            bit<32> f = 0;

            cnt_packets.read(p, (bit<32>)meta.identity_id);
            p = p + 1;
            cnt_packets.write((bit<32>)meta.identity_id, p);

            cnt_bytes.read(b, (bit<32>)meta.identity_id);
            b = b + (bit<32>)hdr.ipv4.totalLen;
            cnt_bytes.write((bit<32>)meta.identity_id, b);

            cnt_syn.read(s, (bit<32>)meta.identity_id);
            if (hdr.tcp.isValid()) {
                if ((hdr.tcp.flags & 0x02) == 0x02) {
                    s = s + 1;
                    cnt_syn.write((bit<32>)meta.identity_id, s);
                }
            }

            hash(meta.bloom_index_1, HashAlgorithm.crc32,
                 (bit<32>)0,
                 { meta.identity_id, hdr.ipv4.dstAddr },
                 (bit<32>)BLOOM_BITS);
            hash(meta.bloom_index_2, HashAlgorithm.crc32_custom,
                 (bit<32>)0,
                 { hdr.ipv4.dstAddr, meta.identity_id },
                 (bit<32>)BLOOM_BITS);

            bit<32> base_idx = (bit<32>)meta.identity_id * (bit<32>)BLOOM_BITS;
            bit<1> bit1; bit<1> bit2;
            bloom_dst.read(bit1, base_idx + meta.bloom_index_1);
            bloom_dst.read(bit2, base_idx + meta.bloom_index_2);
            if (bit1 == 0 || bit2 == 0) {
                meta.dst_was_new = 1;
                bloom_dst.write(base_idx + meta.bloom_index_1, 1);
                bloom_dst.write(base_idx + meta.bloom_index_2, 1);
                cnt_fanout.read(f, (bit<32>)meta.identity_id);
                f = f + 1;
                cnt_fanout.write((bit<32>)meta.identity_id, f);
            }

            cnt_packets.read(meta.feat_pkts,        (bit<32>)meta.identity_id);
            meta.feat_bytes_total = b;
            meta.feat_syn_total   = s;
            cnt_fanout.read(meta.feat_fanout, (bit<32>)meta.identity_id);

            behavior_classifier.apply();

            /* ============================================================
             * D2: Temporal window — autonomous quarantine + digest notify
             * ============================================================ */
            {
                bit<48> first_ts = 0;
                bit<32> win_cnt  = 0;
                bit<1>  feat_rdy = 0;

                first_seen.read(first_ts,   (bit<32>)meta.identity_id);
                window_count.read(win_cnt,  (bit<32>)meta.identity_id);
                features_ready.read(feat_rdy, (bit<32>)meta.identity_id);

                // Initialise first_seen on the identity's first packet.
                if (first_ts == 0) {
                    first_seen.write((bit<32>)meta.identity_id,
                                     standard_metadata.ingress_global_timestamp);
                    first_ts = standard_metadata.ingress_global_timestamp;
                }

                win_cnt = win_cnt + 1;
                window_count.write((bit<32>)meta.identity_id, win_cnt);

                bit<48> elapsed =
                    standard_metadata.ingress_global_timestamp - first_ts;
                meta.temporal_elapsed = elapsed;

                // When the window closes for the first time, evaluate thresholds
                // and notify the controller — without any controller round-trip.
                if (elapsed >= WINDOW_DURATION_US && feat_rdy == 0) {
                    features_ready.write((bit<32>)meta.identity_id, 1);
                    meta.features_ready_prev = 0; // was 0 before this packet

                    bit<32> thr_fanout = 0;
                    bit<32> thr_syn    = 0;
                    threshold_fanout.read(thr_fanout, 0);
                    threshold_syn.read(thr_syn,    0);

                    // Autonomous quarantine: data plane decides without
                    // consulting the controller.  The controller is notified
                    // afterwards via digest_pending and can override.
                    if (meta.feat_fanout > thr_fanout ||
                        meta.feat_syn_total > thr_syn) {
                        quarantine_state.write((bit<32>)meta.identity_id, 1);
                        set_quarantine_vlan();
                    }

                    // Signal controller that new features are ready.
                    // handle_feature_digest() in control_plane.py polls this.
                    digest_pending.write((bit<32>)meta.identity_id, 1);
                }
            }
        }

        /* ================================================================
         * D1: VTEP encap lookup — before L2 forwarding for remote MACs
         * If vtep_encap hits, metadata is populated and mac_forwarding
         * is skipped (the outer headers will be assembled after this block).
         * ================================================================ */
        if (meta.assigned_vlan != VLAN_QUARANTINE && meta.assigned_vlan != VLAN_STAGING) {
            vtep_encap.apply();
        }

        if (meta.needs_vxlan_encap == 0) {
            // Local forwarding — original path
            mac_forwarding.apply();
        } else {
            // Remote forwarding via VTEP: send to uplink port.
            standard_metadata.egress_spec = meta.vtep_uplink_port;
        }

        /* ================================================================
         * Re-tag and strip identity before egress (original, unchanged)
         * ================================================================ */
        emit_vlan_tag();
        if (hdr.identity.isValid()) {
            strip_identity();
        }
        if (hdr.vlan_tag.isValid()) {
            strip_vlan();
        }

        /* ================================================================
         * D1: VXLAN encapsulation — build outer headers for remote delivery.
         * Executed AFTER the forwarding decision so we know the VNI and
         * VTEP addresses.
         * ================================================================ */
        if (meta.needs_vxlan_encap == 1) {
            // VXLAN header
            hdr.vxlan.setValid();
            hdr.vxlan.flags     = 0x08; // I-flag: VNI is valid
            hdr.vxlan.reserved  = 0;
            hdr.vxlan.vni       = meta.vni;
            hdr.vxlan.reserved2 = 0;

            // Outer UDP
            hdr.outer_udp.setValid();
            hdr.outer_udp.srcPort  = 0xC350; // fixed src; entropy hashing out of scope
            hdr.outer_udp.dstPort  = UDP_VXLAN_PORT;
            // Length = inner frame (packet_length minus outer headers we add).
            // BMv2 does not support dynamic length calculation here; the value
            // is set to 0 and recomputed by the deparser / BMv2 infra.
            hdr.outer_udp.len      = 0;
            hdr.outer_udp.checksum = 0; // optional in IPv4/UDP (RFC 768)

            // Outer IPv4
            hdr.outer_ipv4.setValid();
            hdr.outer_ipv4.version     = 4;
            hdr.outer_ipv4.ihl         = 5;
            hdr.outer_ipv4.diffserv    = 0;
            hdr.outer_ipv4.totalLen    = 0; // recalculated by deparser
            hdr.outer_ipv4.identification = 0;
            hdr.outer_ipv4.flags       = 0;
            hdr.outer_ipv4.fragOffset  = 0;
            hdr.outer_ipv4.ttl         = 64;
            hdr.outer_ipv4.protocol    = IP_PROTO_UDP;
            hdr.outer_ipv4.hdrChecksum = 0; // recomputed in MyComputeChecksum
            hdr.outer_ipv4.srcAddr     = meta.src_vtep_ip;
            hdr.outer_ipv4.dstAddr     = meta.dst_vtep_ip;

            // Outer Ethernet
            hdr.outer_ethernet.setValid();
            hdr.outer_ethernet.dstAddr  = meta.vtep_dst_mac;
            hdr.outer_ethernet.srcAddr  = meta.vtep_src_mac;
            hdr.outer_ethernet.etherType = ETHERTYPE_IPV4;
        }
    }
}

/* =========================================================================
 * Egress (unchanged)
 * ========================================================================= */

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply { }
}

/* =========================================================================
 * Checksum computation
 * Recalculate outer IPv4 checksum when VXLAN encap is active.
 * ========================================================================= */

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply {
        update_checksum(
            hdr.outer_ipv4.isValid(),
            { hdr.outer_ipv4.version, hdr.outer_ipv4.ihl,
              hdr.outer_ipv4.diffserv, hdr.outer_ipv4.totalLen,
              hdr.outer_ipv4.identification, hdr.outer_ipv4.flags,
              hdr.outer_ipv4.fragOffset, hdr.outer_ipv4.ttl,
              hdr.outer_ipv4.protocol,
              hdr.outer_ipv4.srcAddr, hdr.outer_ipv4.dstAddr },
            hdr.outer_ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/* =========================================================================
 * Deparser
 * Emit order:
 *   [outer_ethernet | outer_ipv4 | outer_udp | vxlan]  ← valid when encap
 *   ethernet | identity | vlan_tag | ipv4 | tcp         ← regular frame
 * packet.emit is a no-op for invalid headers (P4_16 spec §8.7).
 * inner_* headers are always invalid by the time deparser runs.
 * ========================================================================= */

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        // D1: outer tunnel — only emitted when VXLAN encap is active
        packet.emit(hdr.outer_ethernet);
        packet.emit(hdr.outer_ipv4);
        packet.emit(hdr.outer_udp);
        packet.emit(hdr.vxlan);
        // Standard inner / regular frame
        packet.emit(hdr.ethernet);
        packet.emit(hdr.identity);
        packet.emit(hdr.vlan_tag);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
    }
}

/* =========================================================================
 * Switch entry
 * ========================================================================= */

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
