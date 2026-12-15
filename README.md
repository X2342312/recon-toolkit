# recon-toolkit

Del XML de nmap a un informe de riesgo en Markdown, sin pasos manuales.

Escribi esta herramienta mientras montaba un laboratorio de pentesting con Kali
Linux y Metasploitable 2 en red aislada. Escanear era rapido; lo lento era pasar
cada servicio a un informe con su nivel de riesgo, su evidencia y su correccion.
Esto automatiza esa parte.

## Que hace

1. Corre nmap con un perfil (`rapido`, `completo`, `vuln`) y guarda el XML.
2. Parsea el XML: hosts, puertos, servicios, versiones y scripts NSE.
3. Cruza cada servicio contra una base de firmas propia (servicio + version).
4. Escribe un informe con resumen ejecutivo, superficie expuesta y hallazgos
   ordenados por severidad, cada uno con CVE, CVSS, evidencia y correccion.

## Uso

```bash
# Escanear y generar el informe de una vez (necesita nmap)
python recon.py scan 192.168.56.101 --perfil vuln --informe informe.md --autor "Cesar Frias"

# O solo convertir un XML que ya tenes (no necesita nmap)
python recon.py report samples/metasploitable2.xml --salida informe.md
```

Salida:

```
[+] 1 host(s), 12 puerto(s) abierto(s)
    CRITICO  5
    ALTO     3
    MEDIO    2
[+] Informe escrito en informe.md
```

El informe que produce con el escaneo de ejemplo esta en
[`informe-ejemplo.md`](informe-ejemplo.md).

## Por que separa escaneo e informe

El escaneo necesita nmap y privilegios; el informe no. Asi el escaneo corre en
Kali y el informe se genera en cualquier equipo, con el XML como unico insumo.
Tambien permite reprocesar escaneos viejos cuando se agregan firmas nuevas.

## Base de firmas

`reconkit/signatures.py` contiene las firmas. Cada una es una funcion de
coincidencia mas sus metadatos:

| ID | Riesgo | CVE |
|---|---|---|
| VSFTPD-BACKDOOR | critico | CVE-2011-2523 |
| SAMBA-USERMAP | critico | CVE-2007-2447 |
| DISTCC-RCE | critico | CVE-2004-2687 |
| UNREALIRCD-BACKDOOR | critico | CVE-2010-2075 |
| TELNET-CLARO | alto | - |
| RSERVICES | alto | - |
| SSH-OBSOLETO | medio | - |
| FTP-EXPUESTO | medio | - |

Las cuatro criticas corresponden a vulnerabilidades que reproduje y documente en
el laboratorio. Agregar una firma es escribir una funcion `matches` y una entrada
en la tupla `SIGNATURES`.

## Pruebas

```bash
python -m unittest discover -s tests -v
```

20 pruebas, sin dependencias externas. Cubren el parseo (incluidos XML
malformados y hosts caidos), la logica de versiones de cada firma y el
contenido del informe.

## Estructura

```
recon.py                 CLI (subcomandos scan y report)
reconkit/parser.py       XML de nmap -> objetos Python
reconkit/signatures.py   base de firmas y evaluacion
reconkit/report.py       hallazgos y render a Markdown
tests/                   pruebas con unittest
samples/                 escaneo de ejemplo (Metasploitable 2)
```

Solo libreria estandar: `xml.etree`, `dataclasses`, `argparse`, `unittest`.

## Alcance legal

Escanear equipos sin autorizacion escrita del propietario es ilegal en la
mayoria de las jurisdicciones. Esta herramienta se escribio para un laboratorio
propio en red host-only y es para eso: equipos propios o con permiso explicito.

## Autor

Cesar Frias - Estudiante de Ingenieria en Ciberseguridad, UNICDA
