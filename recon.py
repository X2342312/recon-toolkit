#!/usr/bin/env python3
"""recon-toolkit: escanea con nmap y convierte el resultado en un informe.

Uso:
    python recon.py scan 192.168.56.101 --salida escaneo.xml
    python recon.py report escaneo.xml --salida informe.md --autor "Cesar Frias"

El subcomando 'scan' necesita nmap instalado. 'report' no: trabaja sobre el
XML, asi que el escaneo puede correr en Kali y el informe en cualquier equipo.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

from reconkit import construir_hallazgos, parsear, render_markdown
from reconkit.report import ETIQUETA, resumen_por_riesgo

PERFILES = {
    "rapido": ["-T4", "-F", "-sV"],
    "completo": ["-T4", "-p-", "-sV", "-O"],
    "vuln": ["-T4", "-sV", "--script", "default,vuln"],
}


def comando_scan(args: argparse.Namespace) -> int:
    if shutil.which("nmap") is None:
        print("error: nmap no esta en el PATH.", file=sys.stderr)
        print("Instalalo (apt install nmap) o corre el escaneo en Kali y", file=sys.stderr)
        print("trae el XML aqui con: python recon.py report escaneo.xml", file=sys.stderr)
        return 2

    salida = Path(args.salida)
    cmd = ["nmap", *PERFILES[args.perfil], "-oX", str(salida), args.objetivo]

    print(f"[*] perfil '{args.perfil}'")
    print(f"[*] {' '.join(cmd)}")
    print("[!] Escanea unicamente equipos propios o con autorizacion por escrito.")

    try:
        proceso = subprocess.run(cmd, check=False)
    except OSError as exc:
        print(f"error al ejecutar nmap: {exc}", file=sys.stderr)
        return 2

    if proceso.returncode != 0:
        print(f"nmap termino con codigo {proceso.returncode}", file=sys.stderr)
        return proceso.returncode

    print(f"[+] XML guardado en {salida}")
    if args.informe:
        return _generar(salida, Path(args.informe), args.autor)
    return 0


def _generar(xml: Path, salida: Path, autor: str) -> int:
    try:
        escaneo = parsear(xml)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    hallazgos = construir_hallazgos(escaneo)
    salida.write_text(render_markdown(escaneo, hallazgos, autor), encoding="utf-8")

    conteo = resumen_por_riesgo(hallazgos)
    print(f"[+] {len(escaneo.hosts)} host(s), {escaneo.total_abiertos} puerto(s) abierto(s)")
    for nivel, n in conteo.items():
        if n:
            print(f"    {ETIQUETA[nivel]:<8} {n}")
    print(f"[+] Informe escrito en {salida}")
    return 0


def comando_report(args: argparse.Namespace) -> int:
    return _generar(Path(args.xml), Path(args.salida), args.autor)


def construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recon.py",
        description="Escaneo con nmap e informe de riesgo en Markdown.",
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    p_scan = sub.add_parser("scan", help="corre nmap y guarda el XML")
    p_scan.add_argument("objetivo", help="IP o rango, p. ej. 192.168.56.101")
    p_scan.add_argument("--salida", default="escaneo.xml", help="XML de salida")
    p_scan.add_argument(
        "--perfil", choices=sorted(PERFILES), default="rapido", help="perfil de escaneo"
    )
    p_scan.add_argument("--informe", help="genera tambien el informe en esta ruta")
    p_scan.add_argument("--autor", default="", help="nombre que firma el informe")
    p_scan.set_defaults(func=comando_scan)

    p_rep = sub.add_parser("report", help="convierte un XML de nmap en informe")
    p_rep.add_argument("xml", help="XML producido por nmap -oX")
    p_rep.add_argument("--salida", default="informe.md", help="Markdown de salida")
    p_rep.add_argument("--autor", default="", help="nombre que firma el informe")
    p_rep.set_defaults(func=comando_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = construir_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
