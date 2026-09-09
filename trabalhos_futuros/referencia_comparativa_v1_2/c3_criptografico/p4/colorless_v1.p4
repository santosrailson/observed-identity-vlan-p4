/*
 * C3-v1 — enforcement mínima da sessão de segmentação por identidade
 * criptográfica em plano de dados P4.
 *
 * A prova HMAC e a política ficam no controlador. O switch recebe somente
 * uma decisão já autenticada via P4Runtime e aplica match exato em:
 *
 *     (standard_metadata.ingress_port, ethernet.src_addr, device_id, session_id)
 *
 * Não há segredo Kd no data plane. Este arquivo é a referência P4 do
 * ``common.simulators.SecureIdentityEngine``; o JSON BMv2 legado do cenário
 * não é declarado como binário C3-v1 compilado enquanto p4c não estiver
 * disponível no ambiente.
 */

#include <core.p4>
#include <v1model.p4>

const bit<16> ETHERTYPE_IDENTITY = 0x88B5;
const bit<16> ETHERTYPE_VLAN = 0x8100;

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header identity_t {
    bit<32> device_id;
    bit<128> session_id;
    bit<16> inner_type;
}

header vlan_t {
    bit<3> pcp;
    bit<1> cfi;
    bit<12> vid;
    bit<16> ether_type;
}

struct headers {
    ethernet_t ethernet;
    identity_t identity;
    vlan_t vlan;
}

struct metadata {
    bit<12> assigned_vlan;
}

parser MyParser(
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
            ETHERTYPE_IDENTITY: parse_identity;
            default: accept;
        }
    }

    state parse_identity {
        packet.extract(hdr.identity);
        transition select(hdr.identity.inner_type) {
            ETHERTYPE_VLAN: parse_vlan;
            default: accept;
        }
    }

    state parse_vlan {
        packet.extract(hdr.vlan);
        transition accept;
    }
}

control C3VerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

control C3Ingress(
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

    table session_policy {
        key = {
            standard_metadata.ingress_port : exact;
            hdr.ethernet.src_addr : exact;
            hdr.identity.device_id : exact;
            hdr.identity.session_id : exact;
        }
        actions = {
            forward;
            drop;
        }
        size = 1024;
        default_action = drop();
    }

    apply {
        if (!hdr.identity.isValid()) {
            drop();
        } else {
            session_policy.apply();
        }
    }
}

control C3Egress(
    inout headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    apply { }
}

control C3ComputeChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

control C3Deparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.identity);
        // packet.emit ignora automaticamente um header inválido.
        packet.emit(hdr.vlan);
    }
}

V1Switch(
    MyParser(),
    C3VerifyChecksum(),
    C3Ingress(),
    C3Egress(),
    C3ComputeChecksum(),
    C3Deparser()
) main;
