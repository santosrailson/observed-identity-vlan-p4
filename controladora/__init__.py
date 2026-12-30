"""Controladora da segmentação de VLANs por identidade observada.

``motor`` decide, ``inventario`` guarda os perfis aprovados, ``plano_vlan``
traduz a decisão para entradas P4, ``aplicador`` mantém o switch igual ao motor
e ``servico`` liga tudo a eventos de enlace, prazos e pedidos do operador.
"""
