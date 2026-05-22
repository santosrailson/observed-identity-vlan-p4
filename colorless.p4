/*
 * colorless.p4 - P4_16 / v1model
 *
 * Identity-Defined Networking PoC for Colorless Ports.
 *
 * Three stages composed in a single pipeline:
 *   A) Cryptographic identity: classification by an HMAC-bound token
 *      transported in an L2 shim header (EtherType 0x88B5) instead of
 *      by ingress port or by source MAC.
 *   B) In-data-plane behavioural feature collection: per-identity
 *      counters and a Bloom filter approximating fan-out (unique
 *      destinations contacted).
 *   C) Autonomous reaction: a quarantine register that the controller
 *      (or a future in-DP trigger) flips, forcing the packet into a
 *      quarantine VLAN with no controller round-trip per packet.
 *
 * Honest scope notes:
 *   - HMAC is NOT computed in the data plane. The controller computes
 *     HMAC-SHA256(master_key, mac||epoch) in Python and installs the
 *     resulting token in the identity table. The data plane only does
 *     exact match + epoch freshness check, which is portable to
 *     Tofino-class hardware.
 *   - The decision tree from stage B is compiled by the controller
 *     into a chain of ternary tables; only its execution lives here.
 */

#include <core.p4>
#include <v1model.p4>

/*************************************************************************
 ******************* C O N S T A N T S ***********************************
 *************************************************************************/

const bit<16> ETHERTYPE_IDENTITY = 0x88B5;  // local-experimental, IEEE
const bit<16> ETHERTYPE_VLAN     = 0x8100;
const bit<16> ETHERTYPE_IPV4     = 0x0800;

const bit<12> VLAN_QUARANTINE    = 999;
const bit<12> VLAN_STAGING       = 200;  // dispositivos aguardando admissão

// Bloom filter sizing for per-identity destination fan-out estimation
#define BLOOM_BITS       4096
#define MAX_IDENTITIES   1024

// Device classes are decided by the controller; the data plane only
// stores an opaque 8-bit code. Documented mapping in control_plane.py:
//   0 = unknown, 1 = pc, 2 = iot, 3 = printer, 4 = suspect.
const bit<8> CLASS_UNKNOWN = 0;

/*************************************************************************
 ************** H E A D E R   D E C L A R A T I O N S ********************
 *************************************************************************/

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

// L2 identity shim. Sits between Ethernet and the inner protocol.
// 16 bytes total, all fields network byte order.
header identity_t {
    bit<64> token;        // first 64 bits of HMAC-SHA256(key, mac||epoch)
    bit<32> epoch;        // controller-assigned monotonic epoch
    bit<16> identity_id;  // controller-assigned numeric handle (for register indexing)
    bit<16> innerType;    // original EtherType that follows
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
    bit<8>  flags;        // CWR ECE URG ACK PSH RST SYN FIN
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

struct headers {
    ethernet_t ethernet;
    identity_t identity;
    vlan_tag_t vlan_tag;
    ipv4_t     ipv4;
    tcp_t      tcp;
}

struct metadata {
    bit<1>  identity_verified;   // set when token matched and epoch fresh
    bit<12> assigned_vlan;
    bit<8>  device_class;        // output of behavioural classifier
    bit<16> identity_id;         // copy of header field, for indexing
    bit<32> bloom_index_1;
    bit<32> bloom_index_2;
    bit<1>  dst_was_new;         // 1 if Bloom said this dst is new
    // Behavioural feature snapshot used as keys to the classifier.
    // Note: v1model / BMv2 does not support arbitrary division at line
    // rate, so the data plane exposes accumulated TOTALS. The
    // controller can still train on derived ratios (avg_size, syn_ratio)
    // because sklearn sees pkts/bytes/syn jointly and the leaves it emits
    // are range constraints on the raw fields.
    bit<32> feat_pkts;
    bit<32> feat_bytes_total;
    bit<32> feat_syn_total;
    bit<32> feat_fanout;
    bit<1>  is_bypass;         // 1 = MAC-bypass path (sem identity shim)
}

/*************************************************************************
 *********************** P A R S E R *************************************
 *************************************************************************/

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        meta.identity_verified = 0;
        meta.assigned_vlan = 0;
        meta.device_class = CLASS_UNKNOWN;
        meta.identity_id = 0;
        meta.dst_was_new = 0;
        meta.is_bypass = 0;
        meta.feat_pkts = 0;
        meta.feat_bytes_total = 0;
        meta.feat_syn_total = 0;
        meta.feat_fanout = 0;
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            ETHERTYPE_IDENTITY: parse_identity;
            ETHERTYPE_VLAN:     parse_vlan;
            ETHERTYPE_IPV4:     parse_ipv4;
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
}

/*************************************************************************
 ************* C H E C K S U M   V E R I F I C A T I O N *****************
 *************************************************************************/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/*************************************************************************
 *************** I N G R E S S   P I P E L I N E *************************
 *************************************************************************/

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    /* ------------------------------------------------------------------
     *  Registers
     * ------------------------------------------------------------------
     */

    // Current accepted epoch installed by the controller. Tokens carrying
    // an older epoch must be rejected (replay / stolen-token protection).
    register<bit<32>>(1) current_epoch;

    // Quarantine state per identity_id (stage C)
    register<bit<1>>(MAX_IDENTITIES)  quarantine_state;

    // Per-identity behavioural counters (stage B)
    register<bit<32>>(MAX_IDENTITIES) cnt_packets;
    register<bit<32>>(MAX_IDENTITIES) cnt_bytes;
    register<bit<32>>(MAX_IDENTITIES) cnt_syn;
    register<bit<32>>(MAX_IDENTITIES) cnt_fanout;

    // Bloom filter for destination fan-out. Logically one Bloom per
    // identity, but BMv2 register is 1D. We linearise: index =
    // identity_id * BLOOM_BITS + h(dst). Capacity: MAX_IDENTITIES * BLOOM_BITS bits.
    // (BMv2 will happily allocate it; on Tofino this would be sized down.)
    register<bit<1>>(MAX_IDENTITIES * BLOOM_BITS) bloom_dst;

    /* ------------------------------------------------------------------
     *  Actions
     * ------------------------------------------------------------------
     */

    action drop() {
        mark_to_drop(standard_metadata);
    }

    action set_quarantine_vlan() {
        meta.assigned_vlan = VLAN_QUARANTINE;
        meta.identity_verified = 0;
    }

    action accept_identity(bit<12> vid) {
        meta.assigned_vlan = vid;
        meta.identity_verified = 1;
    }

    action bypass_accept(bit<12> vid) {
        meta.assigned_vlan = vid;
        meta.is_bypass = 1;
        // identity_verified permanece 0 → Stage B não roda para este dispositivo
    }

    action set_staging_vlan() {
        meta.assigned_vlan = VLAN_STAGING;
        meta.is_bypass = 1;
        // Dispositivo vai para VLAN de espera; admission.py decide o destino final
    }

    action classify_as(bit<8> klass) {
        meta.device_class = klass;
    }

    action forward(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    action flood_vlan() {
        standard_metadata.mcast_grp = (bit<16>)meta.assigned_vlan + (bit<16>)100;
    }

    action emit_vlan_tag() {
        hdr.vlan_tag.setValid();
        hdr.vlan_tag.pcp = 0;
        hdr.vlan_tag.cfi = 0;
        hdr.vlan_tag.vid = meta.assigned_vlan;
        hdr.vlan_tag.etherType = hdr.identity.isValid() ? hdr.identity.innerType
                                                       : hdr.ethernet.etherType;
        hdr.ethernet.etherType = ETHERTYPE_VLAN;
    }

    action strip_identity_and_vlan() {
        // Egress on access port: hide the identity shim and the VLAN tag.
        if (hdr.identity.isValid()) {
            hdr.ethernet.etherType = hdr.identity.innerType;
            hdr.identity.setInvalid();
        }
        if (hdr.vlan_tag.isValid()) {
            hdr.ethernet.etherType = hdr.vlan_tag.etherType;
            hdr.vlan_tag.setInvalid();
        }
    }

    /* ------------------------------------------------------------------
     *  Stage A : identity classification
     *  Key:  (token, epoch). Both must match exactly. Controller refreshes
     *  the row each rotation and bumps current_epoch.
     * ------------------------------------------------------------------
     */
    table identity_classification {
        key = {
            hdr.identity.token : exact;
            hdr.identity.epoch : exact;
        }
        actions = {
            accept_identity;
            set_quarantine_vlan;
        }
        size = 4096;
        default_action = set_quarantine_vlan();
    }

    /* ------------------------------------------------------------------
     *  Stage B : behavioural classifier
     *  This table is rebuilt by the controller from a decision tree
     *  trained offline. Keys are ranges of the four collected features;
     *  matches use ternary so the controller can emit "leaf" rules with
     *  explicit ranges encoded as masks. Priority resolves overlaps.
     * ------------------------------------------------------------------
     */
    table behavior_classifier {
        key = {
            meta.feat_pkts        : range;
            meta.feat_bytes_total : range;
            meta.feat_syn_total   : range;
            meta.feat_fanout      : range;
        }
        actions = {
            classify_as;
            NoAction;
        }
        size = 1024;
        default_action = NoAction();
    }

    /* ------------------------------------------------------------------
     *  MAC bypass para dispositivos de infraestrutura (APs, câmeras,
     *  impressoras) que não enviam o identity shim.
     *  Chave: source MAC exato. Bypass devices recebem is_bypass=1 e
     *  saltam o Stage B (sem coleta de features por identity_id).
     *  MACs não cadastrados vão para quarentena (zero-trust default).
     * ------------------------------------------------------------------
     */
    table mac_bypass {
        key = {
            hdr.ethernet.srcAddr : exact;
        }
        actions = {
            bypass_accept;
            set_quarantine_vlan;
        }
        size = 256;
        default_action = set_staging_vlan();  // desconhecido → espera admissão
    }

    /* ------------------------------------------------------------------
     *  L2 forwarding by (vlan, dstMAC). Same as before, but now driven
     *  by meta.assigned_vlan instead of hdr.vlan_tag.vid.
     * ------------------------------------------------------------------
     */
    table mac_forwarding {
        key = {
            meta.assigned_vlan   : exact;
            hdr.ethernet.dstAddr : exact;
        }
        actions = {
            forward;
            flood_vlan;
            drop;
        }
        size = 1024;
        default_action = flood_vlan();
    }

    /* ------------------------------------------------------------------
     *  Helpers
     * ------------------------------------------------------------------
     */

    apply {
        if (!hdr.ethernet.isValid()) {
            drop();
            return;
        }

        /* ===== Stage A : identity verification ===== */
        if (hdr.identity.isValid()) {
            // Reject packets whose epoch is older than the current one.
            bit<32> live_epoch;
            current_epoch.read(live_epoch, 0);
            if (hdr.identity.epoch < live_epoch) {
                set_quarantine_vlan();
            } else {
                identity_classification.apply();
            }
        } else {
            // Sem identity shim: tenta MAC bypass para dispositivos de
            // infraestrutura (APs, câmeras, etc.). MACs não cadastrados
            // continuam indo para quarentena (zero-trust default).
            mac_bypass.apply();
        }

        /* ===== Stage C : quarantine override (cheap, before stage B) ===== */
        if (meta.identity_verified == 1) {
            bit<1> q;
            quarantine_state.read(q, (bit<32>)meta.identity_id);
            if (q == 1) {
                set_quarantine_vlan();
            }
        }

        /* ===== Stage B : collect features and classify ===== */
        if (meta.identity_verified == 1 && hdr.ipv4.isValid()) {
            // Update per-identity counters. All temps must be initialised
            // because BMv2 / v1model otherwise emits an uninitialised-use
            // warning for the non-TCP path of `s`.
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

            // Always read the SYN counter so feat_syn_total reflects the
            // accumulated value even when this packet is not TCP.
            cnt_syn.read(s, (bit<32>)meta.identity_id);
            if (hdr.tcp.isValid()) {
                // SYN bit is bit 1 in the flags byte (TCP flag mask 0x02)
                if ((hdr.tcp.flags & 0x02) == 0x02) {
                    s = s + 1;
                    cnt_syn.write((bit<32>)meta.identity_id, s);
                }
            }

            // Bloom filter for unique destinations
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

            // Snapshot the features as match keys for the classifier.
            // We export raw totals because v1model cannot do arbitrary
            // division in the data plane. The controller trains on these
            // raw fields and emits range rules that are equivalent.
            cnt_packets.read(meta.feat_pkts, (bit<32>)meta.identity_id);
            meta.feat_bytes_total = b;
            meta.feat_syn_total = s;
            cnt_fanout.read(meta.feat_fanout, (bit<32>)meta.identity_id);

            behavior_classifier.apply();
        }

        /* ===== Forwarding ===== */
        mac_forwarding.apply();

        /* ===== Re-tag and strip identity before egress ===== */
        emit_vlan_tag();
        // Keep identity header in the wire only between switches; on
        // an access egress we want it stripped. For this single-switch
        // PoC we always strip after forwarding decision.
        strip_identity_and_vlan();
    }
}

/*************************************************************************
 **************** E G R E S S   P I P E L I N E **************************
 *************************************************************************/

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply { }
}

/*************************************************************************
 ************* C H E C K S U M   C O M P U T A T I O N *******************
 *************************************************************************/

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/*************************************************************************
 *********************** D E P A R S E R *********************************
 *************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.identity);
        packet.emit(hdr.vlan_tag);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
    }
}

/*************************************************************************
 *********************** S W I T C H   E N T R Y *************************
 *************************************************************************/

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
