/*
 * Cenário 1 — encaminhamento L2 com VLAN estática por porta.
 *
 * A tabela port_vlan é programada pelo operador.  Não há identidade de
 * dispositivo nesta pipeline: qualquer equipamento ligado a uma porta recebe
 * a VLAN daquela porta.  A tabela l2_forward modela o encaminhamento após a
 * classificação de VLAN e deixa explícita a dependência porta → VLAN.
 */
#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header vlan_t {
    bit<3>  pcp;
    bit<1>  dei;
    bit<12> vid;
    bit<16> etherType;
}

struct headers {
    ethernet_t ethernet;
    vlan_t     vlan;
}

struct metadata {
    bit<12> vlan_id;
    bit<1>  ingress_is_trunk;
    bit<1>  egress_is_trunk;
}

parser ParserImpl(packet_in packet,
                  out headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {
    state start {
        transition parse_ethernet;
    }
    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x8100: parse_vlan;
            default: accept;
        }
    }
    state parse_vlan {
        packet.extract(hdr.vlan);
        transition accept;
    }
}

control VerifyChecksumImpl(inout headers hdr, inout metadata meta) {
    apply { }
}

control IngressImpl(inout headers hdr,
                    inout metadata meta,
                    inout standard_metadata_t standard_metadata) {
    action drop() {
        mark_to_drop(standard_metadata);
    }

    action set_access_vlan(bit<12> vlan_id) {
        meta.vlan_id = vlan_id;
        meta.ingress_is_trunk = 0;
    }

    action trunk_ingress() {
        meta.ingress_is_trunk = 1;
    }

    action forward(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    table ingress_port_config {
        key = {
            standard_metadata.ingress_port: exact;
        }
        actions = {
            set_access_vlan;
            trunk_ingress;
            drop;
        }
        size = 64;
        default_action = drop();
    }

    action permit_vlan() { }
    table vlan_allow {
        key = { meta.vlan_id: exact; }
        actions = { permit_vlan; drop; }
        size = 16;
        default_action = drop();
    }

    action permit() { }
    table source_acl {
        key = {
            meta.vlan_id:          exact;
            hdr.ethernet.srcAddr:  exact;
        }
        actions = { permit; drop; }
        size = 1024;
        default_action = permit();
    }

    table l2_forward {
        key = {
            meta.vlan_id:          exact;
            hdr.ethernet.dstAddr:  exact;
        }
        actions = {
            forward;
            drop;
        }
        size = 1024;
        default_action = drop();
    }

    action emit_access() { meta.egress_is_trunk = 0; }

    action emit_trunk() { meta.egress_is_trunk = 1; }

    table egress_membership {
        key = {
            standard_metadata.egress_spec: exact;
            meta.vlan_id:                   exact;
        }
        actions = { emit_access; emit_trunk; drop; }
        size = 128;
        default_action = drop();
    }

    apply {
        ingress_port_config.apply();
        // A política de tag pertence ao controle, pois o alvo BMv2 não aceita
        // execução condicional dentro de action bodies.
        if (meta.ingress_is_trunk == 0 && hdr.vlan.isValid()) {
            mark_to_drop(standard_metadata);
        } else if (meta.ingress_is_trunk == 1) {
            if (hdr.vlan.isValid()) {
                meta.vlan_id = hdr.vlan.vid;
            } else {
                mark_to_drop(standard_metadata);
            }
        }
        vlan_allow.apply();
        source_acl.apply();
        l2_forward.apply();
        egress_membership.apply();
        if (meta.egress_is_trunk == 1 && !hdr.vlan.isValid()) {
            hdr.vlan.setValid();
            hdr.vlan.pcp = 0;
            hdr.vlan.dei = 0;
            hdr.vlan.vid = meta.vlan_id;
            hdr.vlan.etherType = hdr.ethernet.etherType;
            hdr.ethernet.etherType = 0x8100;
        } else if (meta.egress_is_trunk == 0 && hdr.vlan.isValid()) {
            hdr.ethernet.etherType = hdr.vlan.etherType;
            hdr.vlan.setInvalid();
        }
    }
}

control EgressImpl(inout headers hdr,
                   inout metadata meta,
                   inout standard_metadata_t standard_metadata) {
    apply { }
}

control ComputeChecksumImpl(inout headers hdr, inout metadata meta) {
    apply { }
}

control DeparserImpl(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.vlan);
    }
}

V1Switch(ParserImpl(), VerifyChecksumImpl(), IngressImpl(), EgressImpl(),
         ComputeChecksumImpl(), DeparserImpl()) main;
