"""Lee la salida XML de nmap y la convierte en objetos de Python."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Puerto:
    numero: int
    protocolo: str
    estado: str
    servicio: str = ""
    producto: str = ""
    version: str = ""
    extra: str = ""
    scripts: dict[str, str] = field(default_factory=dict)

    @property
    def banner(self) -> str:
        partes = [p for p in (self.producto, self.version, self.extra) if p]
        return " ".join(partes) or self.servicio or "desconocido"


@dataclass
class Host:
    ip: str
    hostname: str = ""
    estado: str = "up"
    so: str = ""
    puertos: list[Puerto] = field(default_factory=list)

    @property
    def abiertos(self) -> list[Puerto]:
        return [p for p in self.puertos if p.estado == "open"]


@dataclass
class Escaneo:
    comando: str
    iniciado: str
    version_nmap: str
    hosts: list[Host] = field(default_factory=list)

    @property
    def total_abiertos(self) -> int:
        return sum(len(h.abiertos) for h in self.hosts)


def _texto(elem: ET.Element | None, atributo: str, defecto: str = "") -> str:
    if elem is None:
        return defecto
    return elem.get(atributo, defecto)


def parsear_puerto(nodo: ET.Element) -> Puerto:
    estado = _texto(nodo.find("state"), "state", "unknown")
    servicio_nodo = nodo.find("service")

    scripts = {}
    for script in nodo.findall("script"):
        nombre = script.get("id", "")
        salida = (script.get("output") or "").strip()
        if nombre:
            scripts[nombre] = salida

    return Puerto(
        numero=int(nodo.get("portid", "0")),
        protocolo=nodo.get("protocol", "tcp"),
        estado=estado,
        servicio=_texto(servicio_nodo, "name"),
        producto=_texto(servicio_nodo, "product"),
        version=_texto(servicio_nodo, "version"),
        extra=_texto(servicio_nodo, "extrainfo"),
        scripts=scripts,
    )


def parsear_host(nodo: ET.Element) -> Host:
    ip = ""
    for direccion in nodo.findall("address"):
        if direccion.get("addrtype") in ("ipv4", "ipv6"):
            ip = direccion.get("addr", "")
            break

    hostname = ""
    nombres = nodo.find("hostnames")
    if nombres is not None:
        primero = nombres.find("hostname")
        hostname = _texto(primero, "name")

    so = ""
    os_nodo = nodo.find("os")
    if os_nodo is not None:
        match = os_nodo.find("osmatch")
        so = _texto(match, "name")

    puertos = []
    contenedor = nodo.find("ports")
    if contenedor is not None:
        puertos = [parsear_puerto(p) for p in contenedor.findall("port")]

    return Host(
        ip=ip,
        hostname=hostname,
        estado=_texto(nodo.find("status"), "state", "unknown"),
        so=so,
        puertos=puertos,
    )


def parsear(ruta: str | Path) -> Escaneo:
    """Carga un XML de nmap (-oX) y devuelve el escaneo completo."""
    ruta = Path(ruta)
    if not ruta.exists():
        raise FileNotFoundError(f"No encuentro el XML: {ruta}")

    raiz = ET.parse(ruta).getroot()
    if raiz.tag != "nmaprun":
        raise ValueError(f"{ruta} no parece salida de nmap (raiz <{raiz.tag}>)")

    hosts = [parsear_host(h) for h in raiz.findall("host")]
    return Escaneo(
        comando=raiz.get("args", ""),
        iniciado=raiz.get("startstr", ""),
        version_nmap=raiz.get("version", ""),
        hosts=[h for h in hosts if h.estado == "up"],
    )
