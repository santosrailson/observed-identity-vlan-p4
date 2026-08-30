/*
 * C3-agentless — segmentação zero-touch por fingerprint observado.
 *
 * Nenhum endpoint envia device_id, session_id ou segredo. A controladora
 * correlaciona MAC, DHCP fingerprint, fabricante e perfil de tráfego em seu
 * inventário e instala uma lease efêmera por:
 *
 *     (standard_metadata.ingress_port, ethernet.src_addr)
 *
 * O P4 não classifica nem autentica o dispositivo: ele apenas aplica a
 * decisão central já tomada. Por isso esta pipeline não é uma alternativa
 * criptográfica para colorless_v1.p4; ela é a variante zero-touch comparável.
 */

#include <core.p4>
#include <v1model.p4>

const bit<16> ETHERTYPE_VLAN = 0x8100;

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header vlan_t {
    bit<3> pcp;
    bit<1> cfi;
    bit<12> vid;
    bit<16> ether_type;
}

struct headers {
    ethernet_t ethernet;
    vlan_t vlan;
}

struct metadata {
    bit<12> assigned_vlan;
}

parser AgentlessParser(
    packet_in packet,
    out headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    state start {
        meta.assigned_vlan = 0;
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            ETHERTYPE_VLAN: parse_vlan;
            default: accept;
        }
    }

    state parse_vlan {
        packet.extract(hdr.vlan);
        transition accept;
    }
}

control AgentlessVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

control C3AgentlessIngress(
    inout headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    action drop() {
        mark_to_drop(standard_metadata);
    }

    action forward(bit<9> egress_port, bit<12> vlan_id) {
        standard_metadata.egress_spec = egress_port;
        meta.assigned_vlan = vlan_id;
        if (hdr.vlan.isValid()) {
            hdr.vlan.vid = vlan_id;
        }
    }

    table observed_identity_policy {
        key = {
            standard_metadata.ingress_port : exact;
            hdr.ethernet.src_addr : exact;
        }
        actions = {
            forward;
            drop;
        }
        size = 1024;
        default_action = drop();
    }

    apply {
        observed_identity_policy.apply();
    }
}

control AgentlessEgress(
    inout headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    apply { }
}

control AgentlessComputeChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

control AgentlessDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.vlan);
    }
}

V1Switch(
    AgentlessParser(),
    AgentlessVerifyChecksum(),
    C3AgentlessIngress(),
    AgentlessEgress(),
    AgentlessComputeChecksum(),
    AgentlessDeparser()
) main;
