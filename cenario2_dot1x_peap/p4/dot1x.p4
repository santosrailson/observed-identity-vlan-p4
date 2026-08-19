/*
 * Cenário 2 — enforcement de porta 802.1X semântico.
 *
 * O authenticator Python representa EAP/PEAP/MSCHAPv2 e RADIUS.  Esta
 * pipeline faz apenas o que pertence ao data plane: negar dados por padrão,
 * encaminhar EAPOL (0x888e) para a porta de controle e liberar uma sessão
 * (porta, MAC) após um Access-Accept com VLAN dinâmica.
 */
#include <core.p4>
#include <v1model.p4>

const bit<9> CONTROL_PORT = 255;

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

struct headers { ethernet_t ethernet; }
struct metadata {
    bit<1>  authorized;
    bit<12> vlan_id;
}

parser ParserImpl(packet_in packet,
                  out headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {
    state start { transition parse_ethernet; }
    state parse_ethernet { packet.extract(hdr.ethernet); transition accept; }
}

control VerifyChecksumImpl(inout headers hdr, inout metadata meta) { apply { } }

control IngressImpl(inout headers hdr,
                    inout metadata meta,
                    inout standard_metadata_t standard_metadata) {
    action deny() { mark_to_drop(standard_metadata); }
    action eapol_to_control() { standard_metadata.egress_spec = CONTROL_PORT; }
    action authorize(bit<12> vlan_id) {
        meta.authorized = 1;
        meta.vlan_id = vlan_id;
    }
    action quarantine() {
        meta.vlan_id = 999;
        mark_to_drop(standard_metadata);
    }
    action forward(bit<9> port) { standard_metadata.egress_spec = port; }

    table session_policy {
        key = {
            standard_metadata.ingress_port: exact;
            hdr.ethernet.srcAddr:          exact;
        }
        actions = { authorize; quarantine; deny; }
        size = 1024;
        default_action = deny();
    }

    table l2_forward {
        key = {
            meta.vlan_id:         exact;
            hdr.ethernet.dstAddr: exact;
        }
        actions = { forward; deny; }
        size = 1024;
        default_action = deny();
    }

    apply {
        if (hdr.ethernet.etherType == 0x888e) {
            // Única exceção antes da autenticação: EAPOL.
            eapol_to_control();
        } else {
            session_policy.apply();
            l2_forward.apply();
        }
    }
}

control EgressImpl(inout headers hdr, inout metadata meta,
                   inout standard_metadata_t standard_metadata) { apply { } }
control ComputeChecksumImpl(inout headers hdr, inout metadata meta) { apply { } }
control DeparserImpl(packet_out packet, in headers hdr) { apply { packet.emit(hdr.ethernet); } }

V1Switch(ParserImpl(), VerifyChecksumImpl(), IngressImpl(), EgressImpl(),
         ComputeChecksumImpl(), DeparserImpl()) main;
