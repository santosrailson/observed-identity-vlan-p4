/*
 * VLAN por identidade observada no plano de dados P4.
 *
 * O dispositivo não precisa de agente, credencial nem marca de VLAN. A controladora correlaciona MAC, DHCP fingerprint, fabricante e
 * perfil de tráfego no seu inventário e instala uma lease efêmera em:
 *
 *     (standard_metadata.ingress_port, ethernet.src_addr) -> VLAN
 *
 * A pipeline trata a porta do endpoint como access e implementa uma VLAN
 * 802.1Q completa: quadros tagueados em access são descartados; uma VLAN é
 * carregada em metadata dentro do switch; a tag é inserida para trunks e
 * removida para access. O encaminhamento L2 é sempre indexado por
 * (VLAN, MAC de destino), impedindo que uma entrada de outra VLAN seja usada.
 *
 * Em uma porta incomum para o dispositivo, a lease é provisória: ele alcança
 * somente os destinos essenciais da VLAN até a controladora liberar o restante.
 *
 * O pseudônimo, o UUID privado, o histórico e a chave do servidor nunca
 * entram no pacote nem na tabela P4. Este P4 aplica a decisão da controladora; não
 * autentica por si só o dispositivo.
 */

#include <core.p4>
#include <v1model.p4>

const bit<16> ETHERTYPE_VLAN = 0x8100;
const bit<48> BROADCAST_MAC = 0xffffffffffff;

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
    bit<1> ingress_role_known;
    bit<1> ingress_is_trunk;
    bit<1> ingress_admitted;
    bit<1> provisional;
}

parser ObservedIdentityParser(
    packet_in packet,
    out headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    state start {
        meta.assigned_vlan = 0;
        meta.ingress_role_known = 0;
        meta.ingress_is_trunk = 0;
        meta.ingress_admitted = 0;
        meta.provisional = 0;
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

control ObservedIdentityVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

control ObservedIdentityIngress(
    inout headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    action drop() {
        mark_to_drop(standard_metadata);
    }

    action access_port() {
        meta.ingress_role_known = 1;
        meta.ingress_is_trunk = 0;
    }

    action trunk_port() {
        meta.ingress_role_known = 1;
        meta.ingress_is_trunk = 1;
    }

    action authorize_access_vlan(bit<12> vlan_id) {
        meta.assigned_vlan = vlan_id;
        meta.ingress_admitted = 1;
    }

    action authorize_provisional_vlan(bit<12> vlan_id) {
        meta.assigned_vlan = vlan_id;
        meta.ingress_admitted = 1;
        meta.provisional = 1;
    }

    action permit_essential() { }

    action permit_vlan() {
        meta.ingress_admitted = 1;
    }

    action forward(bit<9> egress_port) {
        standard_metadata.egress_spec = egress_port;
    }

    action flood_vlan(bit<16> multicast_group) {
        standard_metadata.mcast_grp = multicast_group;
    }

    // A função da porta vem do plano de controle. Uma porta sem perfil nunca
    // recebe tráfego; não há VLAN nativa implícita.
    table ingress_port_role {
        key = {
            standard_metadata.ingress_port : exact;
        }
        actions = {
            access_port;
            trunk_port;
            drop;
        }
        size = 256;
        default_action = drop();
    }

    // Lease criada após o fingerprint ser aceito pela controladora. A chave
    // permanece deliberadamente somente porta + MAC observado.
    table observed_identity_policy {
        key = {
            standard_metadata.ingress_port : exact;
            hdr.ethernet.src_addr : exact;
        }
        actions = {
            authorize_access_vlan;
            authorize_provisional_vlan;
            drop;
        }
        size = 1024;
        default_action = drop();
    }

    // Usada para frames vindos de trunks confiáveis. Só VLANs explicitamente
    // configuradas podem entrar na malha L2.
    table vlan_allow {
        key = {
            standard_metadata.ingress_port : exact;
            meta.assigned_vlan : exact;
        }
        actions = {
            permit_vlan;
            drop;
        }
        size = 256;
        default_action = drop();
    }

    // Destinos que uma lease provisória alcança em cada VLAN.
    table essential_destination {
        key = {
            meta.assigned_vlan : exact;
            hdr.ethernet.dst_addr : exact;
        }
        actions = {
            permit_essential;
            drop;
        }
        size = 256;
        default_action = drop();
    }

    // Comutação conhecida e isolada por VLAN. Unknown unicast falha fechado.
    table l2_forward {
        key = {
            meta.assigned_vlan : exact;
            hdr.ethernet.dst_addr : exact;
        }
        actions = {
            forward;
            drop;
        }
        size = 4096;
        default_action = drop();
    }

    // ARP/broadcast é replicado somente para as portas da mesma VLAN e nunca
    // volta à porta de origem. A lease provisória usa um grupo só com as portas
    // dos destinos essenciais, o suficiente para ARP e DHCP.
    table broadcast_flood {
        key = {
            meta.assigned_vlan : exact;
            standard_metadata.ingress_port : exact;
            meta.provisional : exact;
        }
        actions = {
            flood_vlan;
            drop;
        }
        size = 1024;
        default_action = drop();
    }

    apply {
        ingress_port_role.apply();
        if (meta.ingress_role_known == 1) {
            if (meta.ingress_is_trunk == 0) {
                // Endpoint access nunca escolhe sua própria VLAN.
                if (hdr.vlan.isValid()) {
                    drop();
                } else {
                    observed_identity_policy.apply();
                }
            } else {
                // Trunk exige 802.1Q e ainda passa pela allow-list de VLANs.
                if (hdr.vlan.isValid()) {
                    meta.assigned_vlan = hdr.vlan.vid;
                    vlan_allow.apply();
                } else {
                    drop();
                }
            }

            if (meta.ingress_admitted == 1) {
                if (hdr.ethernet.dst_addr == BROADCAST_MAC) {
                    broadcast_flood.apply();
                } else if (meta.provisional == 0 || essential_destination.apply().hit) {
                    l2_forward.apply();
                }
            }
        }
    }
}

control ObservedIdentityEgress(
    inout headers hdr,
    inout metadata meta,
    inout standard_metadata_t standard_metadata
) {
    action drop() {
        mark_to_drop(standard_metadata);
    }

    // As ações aplicam a apresentação da VLAN diretamente. Além de reduzir
    // metadata transitória, isso garante que cada réplica multicast receba a
    // conversão correta na própria porta de saída.
    action emit_access() {
        if (hdr.vlan.isValid()) {
            hdr.ethernet.ether_type = hdr.vlan.ether_type;
            hdr.vlan.setInvalid();
        }
    }

    action emit_trunk() {
        if (hdr.vlan.isValid()) {
            // Garante que um trunk saia com o VID que foi autorizado.
            hdr.vlan.vid = meta.assigned_vlan;
        } else {
            hdr.vlan.setValid();
            hdr.vlan.pcp = 0;
            hdr.vlan.cfi = 0;
            hdr.vlan.vid = meta.assigned_vlan;
            hdr.vlan.ether_type = hdr.ethernet.ether_type;
            hdr.ethernet.ether_type = ETHERTYPE_VLAN;
        }
    }

    // Executa no egress para que multicast tenha a mesma validação de
    // membership em cada réplica física.
    table egress_vlan_membership {
        key = {
            standard_metadata.egress_port : exact;
            meta.assigned_vlan : exact;
        }
        actions = {
            emit_access;
            emit_trunk;
            drop;
        }
        size = 4096;
        default_action = drop();
    }

    apply {
        egress_vlan_membership.apply();
    }
}

control ObservedIdentityComputeChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

control ObservedIdentityDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.vlan);
    }
}

V1Switch(
    ObservedIdentityParser(),
    ObservedIdentityVerifyChecksum(),
    ObservedIdentityIngress(),
    ObservedIdentityEgress(),
    ObservedIdentityComputeChecksum(),
    ObservedIdentityDeparser()
) main;
