"""Base de firmas: servicio + version -> riesgo, CVE y correccion.

Cada entrada nace de un hallazgo reproducido en laboratorio propio
(Kali Linux + Metasploitable 2 en red host-only), no de una lista copiada.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


# Niveles segun CVSS v3.1
RISK_ORDER = {"critico": 4, "alto": 3, "medio": 2, "bajo": 1, "info": 0}


@dataclass(frozen=True)
class Signature:
    """Una condicion sobre un servicio detectado y lo que implica."""

    id: str
    titulo: str
    riesgo: str
    cvss: float
    cve: tuple[str, ...]
    descripcion: str
    correccion: str
    matches: Callable[[str, str, str], bool] = field(repr=False)

    def aplica(self, servicio: str, producto: str, version: str) -> bool:
        return self.matches(
            (servicio or "").lower(),
            (producto or "").lower(),
            (version or "").lower(),
        )


def _vsftpd_backdoor(servicio: str, producto: str, version: str) -> bool:
    return "vsftpd" in producto and version.startswith("2.3.4")


def _samba_usermap(servicio: str, producto: str, version: str) -> bool:
    if "samba" not in producto:
        return False
    return any(version.startswith(v) for v in ("3.0.2", "3.0.3"))


def _distcc(servicio: str, producto: str, version: str) -> bool:
    return "distcc" in producto or servicio == "distccd"


def _telnet(servicio: str, producto: str, version: str) -> bool:
    return servicio == "telnet"


def _ftp_anonimo(servicio: str, producto: str, version: str) -> bool:
    return servicio == "ftp"


def _rlogin(servicio: str, producto: str, version: str) -> bool:
    return servicio in {"login", "shell", "exec"}


def _unreal_ircd(servicio: str, producto: str, version: str) -> bool:
    return "unrealircd" in producto.replace(" ", "")


def _ssh_viejo(servicio: str, producto: str, version: str) -> bool:
    if servicio != "ssh" or "openssh" not in producto:
        return False
    try:
        mayor = float(version.split("p")[0].split()[0])
    except (ValueError, IndexError):
        return False
    return mayor < 7.0


SIGNATURES: tuple[Signature, ...] = (
    Signature(
        id="VSFTPD-BACKDOOR",
        titulo="vsftpd 2.3.4 con puerta trasera distribuida en el tarball oficial",
        riesgo="critico",
        cvss=10.0,
        cve=("CVE-2011-2523",),
        descripcion=(
            "La version 2.3.4 distribuida en julio de 2011 incluye una puerta "
            "trasera: un usuario terminado en ':)' abre una shell de root en el "
            "puerto 6200. No requiere credenciales validas."
        ),
        correccion=(
            "Actualizar a vsftpd 3.x desde los repositorios de la distribucion. "
            "Verificar la firma GPG del paquete antes de instalar."
        ),
        matches=_vsftpd_backdoor,
    ),
    Signature(
        id="SAMBA-USERMAP",
        titulo="Samba 3.0.x vulnerable a inyeccion por 'username map script'",
        riesgo="critico",
        cvss=10.0,
        cve=("CVE-2007-2447",),
        descripcion=(
            "Cuando smb.conf define 'username map script', Samba pasa el nombre "
            "de usuario a /bin/sh sin sanitizar. Permite ejecucion remota de "
            "comandos como root sin autenticacion."
        ),
        correccion=(
            "Actualizar Samba a 3.0.25 o superior. Si no es posible, eliminar la "
            "directiva 'username map script' de smb.conf y reiniciar el servicio."
        ),
        matches=_samba_usermap,
    ),
    Signature(
        id="DISTCC-RCE",
        titulo="distccd acepta tareas de compilacion sin autenticar",
        riesgo="critico",
        cvss=9.3,
        cve=("CVE-2004-2687",),
        descripcion=(
            "El demonio distcc ejecuta comandos recibidos por red sin verificar "
            "el origen. Cualquiera con acceso al puerto 3632 ejecuta codigo con "
            "los privilegios del demonio."
        ),
        correccion=(
            "Deshabilitar distccd si no se usa. Si se necesita, restringirlo con "
            "--allow a la red de compilacion y protegerlo tras un firewall."
        ),
        matches=_distcc,
    ),
    Signature(
        id="UNREALIRCD-BACKDOOR",
        titulo="UnrealIRCd 3.2.8.1 con puerta trasera en el tarball",
        riesgo="critico",
        cvss=10.0,
        cve=("CVE-2010-2075",),
        descripcion=(
            "El paquete distribuido entre noviembre de 2009 y junio de 2010 "
            "contiene codigo que ejecuta comandos al recibir la cadena 'AB;'."
        ),
        correccion="Reinstalar desde una fuente verificada y validar el hash del tarball.",
        matches=_unreal_ircd,
    ),
    Signature(
        id="TELNET-CLARO",
        titulo="Telnet transporta credenciales en texto claro",
        riesgo="alto",
        cvss=7.5,
        cve=(),
        descripcion=(
            "Telnet no cifra la sesion. Cualquiera en el camino de red captura "
            "usuario y contrasena con un sniffer pasivo."
        ),
        correccion="Deshabilitar telnetd y usar SSH con autenticacion por clave.",
        matches=_telnet,
    ),
    Signature(
        id="RSERVICES",
        titulo="Servicios r-* (rlogin, rsh, rexec) expuestos",
        riesgo="alto",
        cvss=7.5,
        cve=(),
        descripcion=(
            "Los servicios r-* confian en el host de origen y transmiten sin "
            "cifrar. Un archivo .rhosts permisivo concede acceso sin contrasena."
        ),
        correccion="Deshabilitar rlogind, rshd y rexecd. Reemplazar por SSH.",
        matches=_rlogin,
    ),
    Signature(
        id="SSH-OBSOLETO",
        titulo="OpenSSH anterior a 7.0",
        riesgo="medio",
        cvss=5.3,
        cve=(),
        descripcion=(
            "Las versiones previas a 7.0 habilitan algoritmos debiles por "
            "defecto (SSHv1, DSA de 1024 bits, cifrados CBC) y acumulan CVE."
        ),
        correccion="Actualizar OpenSSH y endurecer sshd_config con cifrados modernos.",
        matches=_ssh_viejo,
    ),
    Signature(
        id="FTP-EXPUESTO",
        titulo="Servicio FTP accesible en red",
        riesgo="medio",
        cvss=5.0,
        cve=(),
        descripcion=(
            "FTP sin TLS envia credenciales y datos en claro. Conviene verificar "
            "si acepta sesion anonima y si permite escritura."
        ),
        correccion="Migrar a SFTP o FTPS. Si se mantiene FTP, deshabilitar el acceso anonimo.",
        matches=_ftp_anonimo,
    ),
)


def evaluar(servicio: str, producto: str, version: str) -> list[Signature]:
    """Devuelve las firmas que aplican, de mayor a menor riesgo."""
    encontradas = [s for s in SIGNATURES if s.aplica(servicio, producto, version)]
    return sorted(encontradas, key=lambda s: (-RISK_ORDER[s.riesgo], -s.cvss))
