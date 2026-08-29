"""Adapters opcionais para uma execução P4Runtime/BMv2 real.

O pacote não é importado pelo runner de referência. Assim, a ausência de
Docker, p4c ou das bindings P4Runtime não reduz a cobertura do modelo
determinístico; apenas impede a execução do backend físico opcional.
"""

from .toolchain import P4Program, compile_program, detect_toolchain

__all__ = ["P4Program", "compile_program", "detect_toolchain"]
