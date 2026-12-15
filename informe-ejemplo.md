# Informe de reconocimiento y riesgo

- Generado: 2026-12-15 18:08
- Autor: Cesar Frias
- Comando nmap: `nmap -T4 -sV -O -oX metasploitable2.xml 192.168.56.101`
- Inicio del escaneo: Mon Dec 15 14:20:00 2026
- Hosts activos: 1
- Puertos abiertos: 12

## Resumen ejecutivo

| Severidad | Hallazgos |
|---|---|
| CRITICO | 5 |
| ALTO | 3 |
| MEDIO | 2 |

Se identificaron **5 hallazgos criticos** que permiten ejecucion remota de codigo sin autenticacion. Requieren correccion inmediata.

## Superficie expuesta

### 192.168.56.101 (metasploitable.localdomain)
Sistema operativo estimado: Linux 2.6.9 - 2.6.33

| Puerto | Servicio | Version detectada |
|---|---|---|
| 21/tcp | ftp | vsftpd 2.3.4 |
| 22/tcp | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 protocol 2.0 |
| 23/tcp | telnet | Linux telnetd |
| 25/tcp | smtp | Postfix smtpd |
| 80/tcp | http | Apache httpd 2.2.8 (Ubuntu) DAV/2 |
| 139/tcp | netbios-ssn | Samba smbd 3.0.20-Debian workgroup: WORKGROUP |
| 445/tcp | netbios-ssn | Samba smbd 3.0.20-Debian workgroup: WORKGROUP |
| 513/tcp | login | login |
| 514/tcp | shell | Netkit rshd |
| 3306/tcp | mysql | MySQL 5.0.51a-3ubuntu5 |
| 3632/tcp | distccd | distccd v1 (GNU) 4.2.4 |
| 6667/tcp | irc | UnrealIRCd |

## Hallazgos

### 1. [CRITICO] vsftpd 2.3.4 con puerta trasera distribuida en el tarball oficial

- **Identificador:** VSFTPD-BACKDOOR
- **CVSS:** 10.0
- **Referencia:** CVE-2011-2523
- **Evidencia:** `192.168.56.101:21/tcp -> vsftpd 2.3.4`

**Descripcion.** La version 2.3.4 distribuida en julio de 2011 incluye una puerta trasera: un usuario terminado en ':)' abre una shell de root en el puerto 6200. No requiere credenciales validas.

**Correccion.** Actualizar a vsftpd 3.x desde los repositorios de la distribucion. Verificar la firma GPG del paquete antes de instalar.

### 2. [CRITICO] Samba 3.0.x vulnerable a inyeccion por 'username map script'

- **Identificador:** SAMBA-USERMAP
- **CVSS:** 10.0
- **Referencia:** CVE-2007-2447
- **Evidencia:** `192.168.56.101:139/tcp -> Samba smbd 3.0.20-Debian workgroup: WORKGROUP`

**Descripcion.** Cuando smb.conf define 'username map script', Samba pasa el nombre de usuario a /bin/sh sin sanitizar. Permite ejecucion remota de comandos como root sin autenticacion.

**Correccion.** Actualizar Samba a 3.0.25 o superior. Si no es posible, eliminar la directiva 'username map script' de smb.conf y reiniciar el servicio.

### 3. [CRITICO] Samba 3.0.x vulnerable a inyeccion por 'username map script'

- **Identificador:** SAMBA-USERMAP
- **CVSS:** 10.0
- **Referencia:** CVE-2007-2447
- **Evidencia:** `192.168.56.101:445/tcp -> Samba smbd 3.0.20-Debian workgroup: WORKGROUP`

**Descripcion.** Cuando smb.conf define 'username map script', Samba pasa el nombre de usuario a /bin/sh sin sanitizar. Permite ejecucion remota de comandos como root sin autenticacion.

**Correccion.** Actualizar Samba a 3.0.25 o superior. Si no es posible, eliminar la directiva 'username map script' de smb.conf y reiniciar el servicio.

### 4. [CRITICO] UnrealIRCd 3.2.8.1 con puerta trasera en el tarball

- **Identificador:** UNREALIRCD-BACKDOOR
- **CVSS:** 10.0
- **Referencia:** CVE-2010-2075
- **Evidencia:** `192.168.56.101:6667/tcp -> UnrealIRCd`

**Descripcion.** El paquete distribuido entre noviembre de 2009 y junio de 2010 contiene codigo que ejecuta comandos al recibir la cadena 'AB;'.

**Correccion.** Reinstalar desde una fuente verificada y validar el hash del tarball.

### 5. [CRITICO] distccd acepta tareas de compilacion sin autenticar

- **Identificador:** DISTCC-RCE
- **CVSS:** 9.3
- **Referencia:** CVE-2004-2687
- **Evidencia:** `192.168.56.101:3632/tcp -> distccd v1 (GNU) 4.2.4 (scripts NSE: distcc-cve2004-2687)`

**Descripcion.** El demonio distcc ejecuta comandos recibidos por red sin verificar el origen. Cualquiera con acceso al puerto 3632 ejecuta codigo con los privilegios del demonio.

**Correccion.** Deshabilitar distccd si no se usa. Si se necesita, restringirlo con --allow a la red de compilacion y protegerlo tras un firewall.

### 6. [ALTO] Telnet transporta credenciales en texto claro

- **Identificador:** TELNET-CLARO
- **CVSS:** 7.5
- **Referencia:** sin CVE asignado
- **Evidencia:** `192.168.56.101:23/tcp -> Linux telnetd`

**Descripcion.** Telnet no cifra la sesion. Cualquiera en el camino de red captura usuario y contrasena con un sniffer pasivo.

**Correccion.** Deshabilitar telnetd y usar SSH con autenticacion por clave.

### 7. [ALTO] Servicios r-* (rlogin, rsh, rexec) expuestos

- **Identificador:** RSERVICES
- **CVSS:** 7.5
- **Referencia:** sin CVE asignado
- **Evidencia:** `192.168.56.101:513/tcp -> login`

**Descripcion.** Los servicios r-* confian en el host de origen y transmiten sin cifrar. Un archivo .rhosts permisivo concede acceso sin contrasena.

**Correccion.** Deshabilitar rlogind, rshd y rexecd. Reemplazar por SSH.

### 8. [ALTO] Servicios r-* (rlogin, rsh, rexec) expuestos

- **Identificador:** RSERVICES
- **CVSS:** 7.5
- **Referencia:** sin CVE asignado
- **Evidencia:** `192.168.56.101:514/tcp -> Netkit rshd`

**Descripcion.** Los servicios r-* confian en el host de origen y transmiten sin cifrar. Un archivo .rhosts permisivo concede acceso sin contrasena.

**Correccion.** Deshabilitar rlogind, rshd y rexecd. Reemplazar por SSH.

### 9. [MEDIO] OpenSSH anterior a 7.0

- **Identificador:** SSH-OBSOLETO
- **CVSS:** 5.3
- **Referencia:** sin CVE asignado
- **Evidencia:** `192.168.56.101:22/tcp -> OpenSSH 4.7p1 Debian 8ubuntu1 protocol 2.0`

**Descripcion.** Las versiones previas a 7.0 habilitan algoritmos debiles por defecto (SSHv1, DSA de 1024 bits, cifrados CBC) y acumulan CVE.

**Correccion.** Actualizar OpenSSH y endurecer sshd_config con cifrados modernos.

### 10. [MEDIO] Servicio FTP accesible en red

- **Identificador:** FTP-EXPUESTO
- **CVSS:** 5.0
- **Referencia:** sin CVE asignado
- **Evidencia:** `192.168.56.101:21/tcp -> vsftpd 2.3.4`

**Descripcion.** FTP sin TLS envia credenciales y datos en claro. Conviene verificar si acepta sesion anonima y si permite escritura.

**Correccion.** Migrar a SFTP o FTPS. Si se mantiene FTP, deshabilitar el acceso anonimo.
