"""Cruza el escaneo con la base de firmas y redacta el informe."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .parser import Escaneo, Host, Puerto
from .signatures import RISK_ORDER, Signature, evaluar


ORDEN_SEVERIDAD = ("critico", "alto", "medio", "bajo", "info")

ETIQUETA = {
    "critico": "CRITICO",
    "alto": "ALTO",
    "medio": "MEDIO",
    "bajo": "BAJO",
    "info": "INFO",
}


@dataclass
class Hallazgo:
    host: Host
    puerto: Puerto
    firma: Signature

    @property
    def evidencia(self) -> str:
        linea = f"{self.host.ip}:{self.puerto.numero}/{self.puerto.protocolo} -> {self.puerto.banner}"
        if self.puerto.scripts:
            nombres = ", ".join(sorted(self.puerto.scripts))
            linea += f" (scripts NSE: {nombres})"
        return linea

    @property
    def referencia(self) -> str:
        return ", ".join(self.firma.cve) if self.firma.cve else "sin CVE asignado"


def construir_hallazgos(escaneo: Escaneo) -> list[Hallazgo]:
    """Evalua cada puerto abierto contra la base de firmas."""
    hallazgos: list[Hallazgo] = []
    for host in escaneo.hosts:
        for puerto in host.abiertos:
            for firma in evaluar(puerto.servicio, puerto.producto, puerto.version):
                hallazgos.append(Hallazgo(host=host, puerto=puerto, firma=firma))

    hallazgos.sort(
        key=lambda h: (
            -RISK_ORDER[h.firma.riesgo],
            -h.firma.cvss,
            h.host.ip,
            h.puerto.numero,
        )
    )
    return hallazgos


def resumen_por_riesgo(hallazgos: list[Hallazgo]) -> dict[str, int]:
    conteo = {nivel: 0 for nivel in ORDEN_SEVERIDAD}
    for h in hallazgos:
        conteo[h.firma.riesgo] += 1
    return conteo


def render_markdown(escaneo: Escaneo, hallazgos: list[Hallazgo], autor: str = "") -> str:
    conteo = resumen_por_riesgo(hallazgos)
    fecha = datetime.now().strftime("%Y-%m-%d %H:%M")

    lineas: list[str] = []
    lineas.append("# Informe de reconocimiento y riesgo")
    lineas.append("")
    lineas.append(f"- Generado: {fecha}")
    if autor:
        lineas.append(f"- Autor: {autor}")
    lineas.append(f"- Comando nmap: `{escaneo.comando}`")
    lineas.append(f"- Inicio del escaneo: {escaneo.iniciado}")
    lineas.append(f"- Hosts activos: {len(escaneo.hosts)}")
    lineas.append(f"- Puertos abiertos: {escaneo.total_abiertos}")
    lineas.append("")

    lineas.append("## Resumen ejecutivo")
    lineas.append("")
    lineas.append("| Severidad | Hallazgos |")
    lineas.append("|---|---|")
    for nivel in ORDEN_SEVERIDAD:
        if conteo[nivel]:
            lineas.append(f"| {ETIQUETA[nivel]} | {conteo[nivel]} |")
    if not hallazgos:
        lineas.append("| - | ninguno |")
    lineas.append("")

    if conteo["critico"]:
        lineas.append(
            f"Se identificaron **{conteo['critico']} hallazgos criticos** que permiten "
            "ejecucion remota de codigo sin autenticacion. Requieren correccion inmediata."
        )
        lineas.append("")

    lineas.append("## Superficie expuesta")
    lineas.append("")
    for host in escaneo.hosts:
        titulo = host.ip + (f" ({host.hostname})" if host.hostname else "")
        lineas.append(f"### {titulo}")
        if host.so:
            lineas.append(f"Sistema operativo estimado: {host.so}")
        lineas.append("")
        lineas.append("| Puerto | Servicio | Version detectada |")
        lineas.append("|---|---|---|")
        for p in host.abiertos:
            lineas.append(f"| {p.numero}/{p.protocolo} | {p.servicio or '-'} | {p.banner} |")
        lineas.append("")

    lineas.append("## Hallazgos")
    lineas.append("")
    if not hallazgos:
        lineas.append("No se encontraron coincidencias en la base de firmas.")
        lineas.append("")
        return "\n".join(lineas)

    for i, h in enumerate(hallazgos, start=1):
        lineas.append(f"### {i}. [{ETIQUETA[h.firma.riesgo]}] {h.firma.titulo}")
        lineas.append("")
        lineas.append(f"- **Identificador:** {h.firma.id}")
        lineas.append(f"- **CVSS:** {h.firma.cvss}")
        lineas.append(f"- **Referencia:** {h.referencia}")
        lineas.append(f"- **Evidencia:** `{h.evidencia}`")
        lineas.append("")
        lineas.append(f"**Descripcion.** {h.firma.descripcion}")
        lineas.append("")
        lineas.append(f"**Correccion.** {h.firma.correccion}")
        lineas.append("")

    return "\n".join(lineas)
