"""Pruebas de reconkit. Corren con la libreria estandar: python -m unittest -v"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconkit import construir_hallazgos, parsear, render_markdown
from reconkit.report import resumen_por_riesgo
from reconkit.signatures import evaluar

MUESTRA = Path(__file__).resolve().parents[1] / "samples" / "metasploitable2.xml"


class TestParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.escaneo = parsear(MUESTRA)

    def test_lee_metadatos_del_escaneo(self):
        self.assertIn("nmap", self.escaneo.comando)
        self.assertEqual(self.escaneo.version_nmap, "7.94")

    def test_descarta_hosts_caidos(self):
        self.assertEqual(len(self.escaneo.hosts), 1)
        self.assertEqual(self.escaneo.hosts[0].ip, "192.168.56.101")

    def test_resuelve_hostname_y_so(self):
        host = self.escaneo.hosts[0]
        self.assertEqual(host.hostname, "metasploitable.localdomain")
        self.assertIn("Linux", host.so)

    def test_separa_abiertos_de_cerrados(self):
        host = self.escaneo.hosts[0]
        self.assertEqual(len(host.puertos), 13)
        self.assertEqual(len(host.abiertos), 12)
        self.assertNotIn(8180, [p.numero for p in host.abiertos])

    def test_banner_combina_producto_version_y_extra(self):
        host = self.escaneo.hosts[0]
        ftp = next(p for p in host.abiertos if p.numero == 21)
        self.assertEqual(ftp.banner, "vsftpd 2.3.4")

    def test_captura_scripts_nse(self):
        host = self.escaneo.hosts[0]
        distcc = next(p for p in host.abiertos if p.numero == 3632)
        self.assertIn("distcc-cve2004-2687", distcc.scripts)

    def test_xml_inexistente_lanza_error(self):
        with self.assertRaises(FileNotFoundError):
            parsear("no-existe.xml")

    def test_xml_que_no_es_de_nmap_lanza_error(self):
        otro = Path(__file__).parent / "_tmp_no_nmap.xml"
        otro.write_text("<root><a/></root>", encoding="utf-8")
        try:
            with self.assertRaises(ValueError):
                parsear(otro)
        finally:
            otro.unlink()


class TestFirmas(unittest.TestCase):
    def test_detecta_backdoor_de_vsftpd(self):
        firmas = evaluar("ftp", "vsftpd", "2.3.4")
        ids = [f.id for f in firmas]
        self.assertIn("VSFTPD-BACKDOOR", ids)

    def test_vsftpd_parcheado_no_marca_backdoor(self):
        ids = [f.id for f in evaluar("ftp", "vsftpd", "3.0.3")]
        self.assertNotIn("VSFTPD-BACKDOOR", ids)

    def test_samba_vulnerable_por_rango_de_version(self):
        self.assertIn("SAMBA-USERMAP", [f.id for f in evaluar("netbios-ssn", "Samba smbd", "3.0.20-Debian")])
        self.assertNotIn("SAMBA-USERMAP", [f.id for f in evaluar("netbios-ssn", "Samba smbd", "4.13.17")])

    def test_openssh_moderno_no_se_marca(self):
        self.assertEqual(evaluar("ssh", "OpenSSH", "9.6p1"), [])

    def test_openssh_viejo_se_marca_como_medio(self):
        firmas = evaluar("ssh", "OpenSSH", "4.7p1 Debian 8ubuntu1")
        self.assertEqual([f.riesgo for f in firmas], ["medio"])

    def test_version_ilegible_no_rompe(self):
        self.assertEqual(evaluar("ssh", "OpenSSH", "desconocida"), [])

    def test_ordena_de_mayor_a_menor_riesgo(self):
        firmas = evaluar("ftp", "vsftpd", "2.3.4")
        riesgos = [f.riesgo for f in firmas]
        self.assertEqual(riesgos, sorted(riesgos, key=lambda r: {"critico": 0, "medio": 1}[r]))


class TestInforme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.escaneo = parsear(MUESTRA)
        cls.hallazgos = construir_hallazgos(cls.escaneo)

    def test_cuenta_los_hallazgos_esperados(self):
        conteo = resumen_por_riesgo(self.hallazgos)
        self.assertEqual(conteo["critico"], 5)
        self.assertEqual(conteo["alto"], 3)
        self.assertEqual(conteo["medio"], 2)

    def test_los_criticos_van_primero(self):
        self.assertEqual(self.hallazgos[0].firma.riesgo, "critico")
        self.assertEqual(self.hallazgos[-1].firma.riesgo, "medio")

    def test_la_evidencia_cita_ip_y_puerto(self):
        evidencia = self.hallazgos[0].evidencia
        self.assertIn("192.168.56.101", evidencia)
        self.assertRegex(evidencia, r":\d+/tcp")

    def test_markdown_trae_las_secciones(self):
        md = render_markdown(self.escaneo, self.hallazgos, autor="Cesar Frias")
        for seccion in ("# Informe", "## Resumen ejecutivo", "## Superficie expuesta", "## Hallazgos"):
            self.assertIn(seccion, md)
        self.assertIn("Cesar Frias", md)
        self.assertIn("CVE-2011-2523", md)

    def test_cada_hallazgo_trae_correccion(self):
        for h in self.hallazgos:
            self.assertTrue(h.firma.correccion.strip(), f"{h.firma.id} sin correccion")


if __name__ == "__main__":
    unittest.main(verbosity=2)
