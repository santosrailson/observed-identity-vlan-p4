"""Núcleo comum do testbed de segmentação por identidade.

Os módulos aqui não dependem de Docker, Mininet ou bibliotecas científicas.
Isso mantém a demonstração reproduzível em qualquer host e deixa os adapters
P4/Containerlab como uma camada de integração opcional.
"""

from .schema import SCHEMA_VERSION

__all__ = ["SCHEMA_VERSION"]
