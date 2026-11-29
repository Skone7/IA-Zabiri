# Falcon Next-Gen SIEM — Biblioteca Avanzada de Queries LQL
### SOC Agent Query Library · v1.0 · DEEPSEEK

> **Motor:** CrowdStrike Falcon® Next-Gen SIEM (LogScale Query Language — LQL)
> **Objetivo:** 143 queries de hunting, detección, triage, investigación y tuning, organizadas por MITRE ATT&CK.
> **Autor:** SOC Engineering · **Licencia:** uso interno

---

## 📑 Índice

1. [Convenciones y esquema](#-convenciones-y-esquema)
2. [TA0001 — Initial Access](#-ta0001--initial-access-q001q010)
3. [TA0002 — Execution](#-ta0002--execution-q011q023)
4. [TA0003 — Persistence](#-ta0003--persistence-q024q037)
5. [TA0004 — Privilege Escalation](#-ta0004--privilege-escalation-q038q048)
6. [TA0005 — Defense Evasion](#-ta0005--defense-evasion-q049q062)
7. [TA0006 — Credential Access](#-ta0006--credential-access-q063q074)
8. [TA0007 — Discovery](#-ta0007--discovery-q075q082)
9. [TA0008 — Lateral Movement](#-ta0008--lateral-movement-q083q092)
10. [TA0009 — Collection](#-ta0009--collection-q093q097)
11. [TA0011 — Command & Control](#-ta0011--command--control-q098q108)
12. [TA0010 — Exfiltration](#-ta0010--exfiltration-q109q113)
13. [TA0040 — Impact](#-ta0040--impact-q114q120)
14. [Hunting / Anomalías](#-hunting--anomalías-q121q130)
15. [Triage / Investigación](#-triage--investigación-q131q138)
16. [Tuning / Gestión de FP](#-tuning--gestión-de-fp-q139q143)

---

## 🧭 Convenciones y esquema

| Elemento | Descripción |
|---|---|
| `#event_simpleName=X` | Filtro de origen de datos (equivalente a `#type`). |
| `field=/regex/i` | Regex inline (case-insensitive con `i`). |
| `field=*glob*` | Wildcard glob. |
| `if(cond, a, b)` / `case{}` | Condicionales. |
| `groupBy([...], function=[...])` | Agregaciones. |
| `bucket(span=...)` | Ventana temporal para anomalías. |
| `match(file="...", field=...)` | Lookup table. |

**Event types más usados:** `DetectionSummaryEvent`, `ProcessRollup2`, `SyntheticProcessRollup2`, `NetworkConnectIP4/6`, `DnsRequest`, `FileWritten`, `ImageHash`, `UserLogon`, `UserLogonFailed2`, `ScheduledTaskRegistered`, `ServiceStarted`, `CreateService`, `AsepValueUpdate`, `RegGenericValueUpdate`, `RegKeyCreate`, `RegKeyDelete`, `PrivilegedProcess`, `SuspiciousProcessAccess`, `SuspiciousScript`, `KerberosServiceTicket`, `KerberosTgsRequest`, `LdapSearch`, `UserAccountCreated`, `UserAccountModified`, `FirewallMatchEvent`, `RemoteResponseSession`, `CloudTrail`, `Okta`, `IdentityProtectionEvent`.

**Nota de plataforma:** LQL no usa SPL. Ajusta `ComputerName`/`aid` según tu parser; en despliegues cloud-native (AWS/Azure/GCP/Okta) utiliza los `#event_simpleName` correspondientes.

---

## 🎯 TA0001 — Initial Access (Q001–Q010)

### Q001 — Office/PowerShell child process (macro phishing)
**ATT&CK:** T1566.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| ImageFileName=/(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|wmic)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
```

**Campos clave:** `ParentBaseFileName`, `ImageFileName`, `CommandLine`, `ComputerName`, `UserName`
**Falsos positivos:** Add-ins corporativos, macros firmadas, herramientas de reporting.
**Investigación:** Aislar host, verificar linaje completo con Q131, revisar `CommandLine` (URLs, Base64, `-enc`), comprobar firma del binario hijo.

---

### Q002 — Descarga directa desde navegador a carpeta temp
**ATT&CK:** T1566 / T1105 · **Origen:** `FileWritten`

```lql
#event_simpleName=FileWritten
| FilePath=/(?i)(\\Users\\[^\\]+\\Downloads\\|\\AppData\\Local\\Temp\\|/tmp/|/var/tmp/)/
| FileName=/\.(exe|dll|scr|iso|img|vhd|js|hta|lnk|ps1|vbs)$/i
| table([@timestamp, ComputerName, UserName, FileName, FilePath, SHA256HashData])
```

**Campos clave:** `FilePath`, `FileName`, `SHA256HashData`
**Falsos positivos:** Instaladores legítimos, actualizaciones de software, descargas de TI.
**Investigación:** Correlacionar `SHA256HashData` con VirusTotal / Falcon X; verificar `ProcessRollup2` posterior (Q011) para saber si se ejecutó.

---

### Q003 — ClickFix / Fake CAPTCHA — ejecución vía mshta/run dialog
**ATT&CK:** T1566 / T1059.005 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(mshta|wscript|cscript|rundll32)\.exe$/i
| CommandLine=/(?i)(https?:\/\/|javascript:|vbscript:|about:<)/ 
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Campos clave:** `CommandLine`, `ImageFileName`
**Falsos positivos:** Scripts corporativos vía GPO, herramientas de automatización.
**Investigación:** Extraer URL del `CommandLine`, verificar `DnsRequest` (Q098) al mismo dominio en ±5 min, aislar host.

---

### Q004 — WMI/PsExec remoto entrante (movimiento lateral externo)
**ATT&CK:** T1021.002 / T1047 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(psexec|paexec|wmic|winrs)\.exe$/i
| ParentBaseFileName=/^(services|wmiprvse|svchost)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
```

**Campos clave:** `ParentBaseFileName`, `ImageFileName`
**Falsos positivos:** Herramientas de administración legítimas (SCCM, Ivanti, PDQ).
**Investigación:** Verificar origen del movimiento (Q083), revisar cuentas usadas, chequear `ServiceStarted` (Q025).

---

### Q005 — Login desde geolocalización imposible
**ATT&CK:** T1078 · **Origen:** `UserLogon` / `IdentityProtectionEvent`

```lql
#event_simpleName=UserLogon
| groupBy([UserName, Country], function=count(as=logins))
| filter(logins > 0)
| selfJoin(query={#event_simpleName=UserLogon | groupBy([UserName, Country], function=count(as=logins2))}, field=UserName)
| filter(Country != Country2)
| table([UserName, Country, logins, Country2, logins2])
```
> *Si tienes enriquecimiento geoIP:* usa `ClientIP` + `match(file="geoip.csv", field=ClientIP)` y filtra `distance_km > 800`.

**Campos clave:** `UserName`, `ClientIP`, `Country`
**Falsos positivos:** VPN corporativa, viajeros, túneles.
**Investigación:** Confirmar con MFA logs (Q065), revisar `ImpossibleTravel` de Falcon Identity Protection.

---

### Q006 — Enumeración de VPN/RDP desde IPs externas
**ATT&CK:** T1133 · **Origen:** `FirewallMatchEvent` / `NetworkConnectIP4`

```lql
#event_simpleName=FirewallMatchEvent
| RemotePort=/(3389|22|5900|5985|5986)/
| LocalAddressIP4=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/  /* destino interno */
| RemoteAddressIP4!=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/
| groupBy([RemoteAddressIP4], function=count(as=accesos), min(@timestamp, as=primero), max(@timestamp, as=ultimo))
| sort(accesos, order=desc, limit=50)
```

**Campos clave:** `RemoteAddressIP4`, `RemotePort`
**Falsos positivos:** Escáneres corporativos externos autorizados (pentest, ASM).
**Investigación:** Blacklist en firewall perimetral, verificar `UserLogon` correlacionado, comprobar si hay éxito.

---

### Q007 — Descarga masiva desde SharePoint/OneDrive por usuario anómalo
**ATT&CK:** T1567.002 · **Origen:** eventos de colaboración (parser MS365/Azure)

```lql
#event_simpleName=CloudTrail OR #event_simpleName=AzureActivity OR #event_simpleName=M365
| Operation=/(?i)(DownloadFile|FileDownloaded|DownloadedFile)/
| groupBy([UserName], function=count(as=descargas), countDistinct(FileName, as=archivos_unicos))
| filter(descargas > 100 AND archivos_unicos > 50)
| sort(descargas, order=desc)
```

**Campos clave:** `UserName`, `FileName`, `Operation`
**Falsos positivos:** Equipos de migración, backups legítimos.
**Investigación:** Comparar con baseline del usuario (Q123), verificar IP origen.

---

### Q008 — USB mass-storage montado + copia de archivos
**ATT&CK:** T1091 / T1052.001 · **Origen:** `DcUsbDeviceConnected` + `FileWritten`

```lql
#event_simpleName=DcUsbDeviceConnected
| UsbClass="Mass Storage"
| join(query={#event_simpleName=FileWritten | FilePath=/^[A-Z]:\\/ | filter(FilePath!=/^C:/)}, field=ComputerName, mode=inner)
| table([@timestamp, ComputerName, UserName, DeviceName, FileName, FilePath])
```
> *Alternativa más robusta:* regla `VolumeMountEvent` → `FileWritten` en la letra de unidad asignada.

**Campos clave:** `DeviceName`, `FilePath`
**Falsos positivos:** Backups locales autorizados, llaves YubiKey (no mass storage).
**Investigación:** Verificar autorización del usuario (ticketing), cantidad y tipo de archivos copiados.

---

### Q009 — Ejecución desde recurso de red (WebDAV/UNC)
**ATT&CK:** T1204.002 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/^\\\\[^\\]+\\/ OR CommandLine=/^("?)\\\\[^\\]+\\/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Campos clave:** `ImageFileName`, `CommandLine`
**Falsos positivos:** Software corporativo en file share (SCCM `\\sccm\...`).
**Investigación:** Resolver IP del share (Q098), verificar permiso de escritura del share, buscar persistencia asociada.

---

### Q010 — RDP entrante desde cuentas sin baseline
**ATT&CK:** T1133 / T1021.001 · **Origen:** `UserLogon`

```lql
#event_simpleName=UserLogon
| LogonType=10
| join(query={#event_simpleName=UserLogon | bucket(span=30d) | groupBy([UserName], function=count(as=base)) | filter(base < 2)}, field=UserName, mode=inner)
| table([@timestamp, ComputerName, UserName, ClientIP])
```

**Campos clave:** `LogonType`, `ClientIP`
**Falsos positivos:** Nuevos empleados, cuentas de soporte recién creadas.
**Investigación:** Verificar creación de cuenta (Q036), revisar Q005 para el `ClientIP`.

---

## ⚡ TA0002 — Execution (Q011–Q023)

### Q011 — PowerShell con `-enc` / Base64 (obfuscación)
**ATT&CK:** T1059.001 / T1027 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(powershell|pwsh)\.exe$/i
| CommandLine=/(?i)(-enc(odedcommand)?\s|FromBase64String|\[Convert\]::)/ 
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```

**Campos clave:** `CommandLine`
**Falsos positivos:** Scripts de administración firmados, Ansible, DSC.
**Investigación:** Decodificar Base64 (`echo <b64> | base64 -d`), correlacionar `DnsRequest`/`NetworkConnectIP4`.

---

### Q012 — PowerShell con bypass de política + download cradle
**ATT&CK:** T1059.001 / T1105 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(powershell|pwsh)\.exe$/i
| CommandLine=/(?i)(-ep bypass|-executionpolicy bypass|IEX|Invoke-Expression|DownloadString|WebClient|Invoke-WebRequest|iwr\s)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Campos clave:** `CommandLine`
**Falsos positivos:** Chocolately, instaladores de software.
**Investigación:** Extraer URI del `CommandLine`, pivot con Q098, revisar proceso hijo (Q131).

---

### Q013 — PowerShell spawn desde servicio o proceso inusual
**ATT&CK:** T1059.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(powershell|pwsh)\.exe$/i
| ParentBaseFileName=/(services|spoolsv|w3wp|httpd|nginx|tomcat|java)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```

**Falsos positivos:** Monitorización legítima (SCOM, Nagios) vía svchost.
**Investigación:** Verificar `CommandLine`, revisar `ImageFileName` del padre (posible web shell → PowerShell).

---

### Q014 — LOLBins con URL o ejecución remota
**ATT&CK:** T1218 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(certutil|bitsadmin|mshta|rundll32|regsvr32|installutil|msbuild|wmic|cmstp)\.exe$/i
| CommandLine=/(?i)(https?:\/\/|ftp:\/\/|scrobj\.dll|javascript:|vbscript:)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Actualizaciones de certificados corporativos (certutil), BITS en WSUS.
**Investigación:** Dominio destino → reputación, verificar `ParentBaseFileName` y firma digital del LOLBin (todos son Microsoft, pero el uso es anómalo).

---

### Q015 — Certutil download
**ATT&CK:** T1105 / T1140 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/certutil\.exe$/i
| CommandLine=/(?i)(-urlcache|-split|-f\s+https?:\/\/)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** PKI corporativa, scripts legacy.
**Investigación:** Extraer URL, verificar destino (Q098), comprobar `FileWritten` asociado (Q002).

---

### Q016 — Script interpretado desde directorio temporal
**ATT&CK:** T1059 / T1204 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(wscript|cscript|mshta|powershell|pwsh)\.exe$/i
| CommandLine=/(?i)(\\Temp\\|\\Downloads\\|\/tmp\/|\/var\/tmp\/)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Campos clave:** `CommandLine`
**Falsos positivos:** Instaladores MSI invocando VBScript temporal.
**Investigación:** Correlacionar con Q002 (descarga previa), calcular delta temporal.

---

### Q017 — WMI exec (Win32_Process Create)
**ATT&CK:** T1047 · **Origen:** `ProcessRollup2` (con `ParentBaseFileName=WmiPrvSE.exe`)

```lql
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/WmiPrvSE\.exe$/i
| ImageFileName!=/(wmiprvse|svchost|conhost|taskhostw)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
```

**Falsos positivos:** Software de inventario (Lansweeper, SCCM, Tanium) usando WMI.
**Investigación:** Verificar `CommandLine`, correlacionar con Q004, revisar `NetworkConnectIP4` del proceso.

---

### Q018 — Uso de `regsvr32` con scrobj.dll (Squiblydoo)
**ATT&CK:** T1218.010 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/regsvr32\.exe$/i
| CommandLine=/(?i)(scrobj\.dll|\/i:https?:\/\/|\/i:\\)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Instaladores de OCX legítimos.
**Investigación:** La combinación `scrobj.dll` + URL es casi siempre maliciosa; aislar host, extraer SCT.

---

### Q019 — BITS jobs creados con URL externa
**ATT&CK:** T1197 / T1105 · **Origen:** `ProcessRollup2` + `FileWritten`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/bitsadmin\.exe$/i
| CommandLine=/(?i)(\/transfer|https?:\/\/)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** WSUS, OneDrive, agentes de actualización.
**Investigación:** URL destino → reputación, revisar `FileWritten` resultado, verificar `ScheduledTaskRegistered` para persistencia.

---

### Q020 — Instalación MSI silenciosa desde ubicación de usuario
**ATT&CK:** T1218.007 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/msiexec\.exe$/i
| CommandLine=/(?i)\/i\s+.*(\\Temp\\|\\Downloads\\|AppData)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Instalaciones de usuarios (Chrome Enterprise, Zoom).
**Investigación:** Extraer ruta `.msi`, verificar firma, comprobar si viene de Q002.

---

### Q021 — Python/Node.js ejecutando script de directorio temp (cross-platform)
**ATT&CK:** T1059.006 / T1059.007 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(python|python3|node|perl|ruby)$/i
| CommandLine=/(?i)(\/tmp\/|\\Temp\\|AppData\\Local\\Temp)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** CI/CD runners, Jupyter notebooks, devs locales.
**Investigación:** Verificar si el host es workstation de desarrollo, revisar `ParentImageFileName`, hash del script.

---

### Q022 — Kernel module/driver instalado (Linux)
**ATT&CK:** T1547.006 · **Origen:** `FileWritten` / `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| event_platform=Lin
| ImageFileName=/(insmod|modprobe|kmod)$/i
| CommandLine=/(?i)(\.ko|\.ko\.xz|\.ko\.zst)/
| table([@timestamp, ComputerName, CommandLine, SHA256HashData])
```

**Falsos positivos:** Actualizaciones de kernel, DKMS.
**Investigación:** Verificar `lsmod` en host, hash del `.ko` contra VirusTotal, revisar Q109 (rootkit).

---

### Q023 — Shell reverso (bash /dev/tcp, nc -e, socat)
**ATT&CK:** T1059.004 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| event_platform=Lin
| CommandLine=/(?i)(bash\s+-i|/dev\/tcp\/|nc\s+-e|ncat\s+-e|socat\s+.*exec)/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```

**Falsos positivos:** Scripts de pentesting internos, red team autorizado.
**Investigación:** Extraer IP:puerto, pivotar con `NetworkConnectIP4` (Q098), verificar autorización del host (assets RT).

---

## 🔒 TA0003 — Persistence (Q024–Q037)

### Q024 — Scheduled Task creada con binario sospechoso
**ATT&CK:** T1053.005 · **Origen:** `ScheduledTaskRegistered` + `ProcessRollup2`

```lql
#event_simpleName=ScheduledTaskRegistered
| TaskExecCommand=/(?i)(powershell|wscript|mshta|rundll32|cmd\.exe\s\/c|\\Temp\\|AppData)/
| table([@timestamp, ComputerName, UserName, TaskName, TaskExecCommand])
```

**Campos clave:** `TaskName`, `TaskExecCommand`, `TaskAuthor`
**Falsos positivos:** Update tasks (Chrome, Adobe), agentes de backup.
**Investigación:** Verificar `TaskAuthor`, `TaskExecCommand`, cadencia (`TaskTrigger`), path del binario.

---

### Q025 — Servicio Windows creado apuntando a binario fuera de `System32`
**ATT&CK:** T1543.003 · **Origen:** `CreateService`

```lql
#event_simpleName=CreateService
| ImagePath=/.*(?i)(\\Temp\\|\\Users\\|\\ProgramData\\|\\AppData\\)/
| ImagePath!=/(?i)(\\Program Files)/
| table([@timestamp, ComputerName, ServiceName, ImagePath, ServiceStartType])
```

**Falsos positivos:** Software third-party instalado en ubicaciones no estándar.
**Investigación:** Verificar firma del binario (`ImageHash`, Q021), `ServiceStartType` (auto = persistencia), correlacionar con Q023.

---

### Q026 — Run key modificada con comando con intérprete
**ATT&CK:** T1547.001 · **Origen:** `RegGenericValueUpdate`

```lql
#event_simpleName=RegGenericValueUpdate
| RegObjectName=/(?i)(CurrentVersion\\Run|CurrentVersion\\RunOnce)/
| RegStringValue=/(?i)(powershell|wscript|cscript|mshta|cmd\.exe|rundll32|regsvr32|\\Temp\\|AppData|\\\\[^\\]+\\)/
| table([@timestamp, ComputerName, UserName, RegObjectName, RegValueName, RegStringValue])
```

**Campos clave:** `RegObjectName`, `RegValueName`, `RegStringValue`
**Falsos positivos:** Updaters legítimos (Teams, Slack), agentes corporativos.
**Investigación:** Verificar el binario del `RegStringValue`, revisar autoría temporal, comprobar Q002.

---

### Q027 — Startup folder write
**ATT&CK:** T1547.001 · **Origen:** `FileWritten`

```lql
#event_simpleName=FileWritten
| FilePath=/(?i)(\\Start Menu\\Programs\\Startup\\|\\Startup\\|/etc/init.d/|/etc/rc.local)/
| FileName=/\.(exe|dll|lnk|bat|cmd|ps1|vbs|scr|sh)$/i
| table([@timestamp, ComputerName, UserName, FileName, FilePath, SHA256HashData])
```

**Falsos positivos:** Instaladores de software corporativo.
**Investigación:** Verificar firma del binario, revisar `ProcessRollup2` de escritura (padre).

---

### Q028 — Creación de cuenta local/user fuera de baseline
**ATT&CK:** T1136.001 · **Origen:** `UserAccountCreated`

```lql
#event_simpleName=UserAccountCreated
| UserName!=/(?i)(^svc_|^healthmailbox|^_vmware)/
| table([@timestamp, ComputerName, UserName, UserSid, LogonType])
```

**Falsos positivos:** Creación automática por MDM, Azure AD Connect.
**Investigación:** Verificar ticket de creación, revisar Q029 (admin group), Q030 (eventlog clear).

---

### Q029 — Cuenta añadida a grupo privilegiado
**ATT&CK:** T1098 / T1068 · **Origen:** `UserAccountModified` / `GroupRoleModified`

```lql
#event_simpleName=GroupRoleModified
| GroupName=/(?i)(Administrators|Domain Admins|Enterprise Admins|Schema Admins|Backup Operators|Remote Desktop Users)/
| table([@timestamp, ComputerName, UserName, GroupName, MemberName, MemberSid])
```

**Falsos positivos:** Provisioning automatizado, scripts de onboarding.
**Investigación:** Verificar identidad del actor, revisar login (Q005) del usuario que ejecutó el cambio.

---

### Q030 — Creación de servicio Linux con `systemd`
**ATT&CK:** T1543.002 · **Origen:** `FileWritten` + `ProcessRollup2`

```lql
#event_simpleName=FileWritten
| event_platform=Lin
| FilePath=/\/etc\/systemd\/system\/.*\.service$/
| FileName=/\.service$/
| table([@timestamp, ComputerName, FilePath, SHA256HashData])
```

**Falsos positivos:** Instalaciones legítimas vía `apt`/`yum` (que crean `.service`).
**Investigación:** Verificar `ExecStart=` en el archivo, comprobar binario destino (Q022), revisar timing.

---

### Q031 — Cron job creado
**ATT&CK:** T1053.003 · **Origen:** `ProcessRollup2` / `FileWritten`

```lql
#event_simpleName=ProcessRollup2
| event_platform=Lin
| ImageFileName=/(crontab|at)$/i
| CommandLine=/(?i)(-e|-r|\/var\/spool\/cron|\.sh|\/tmp\/|\/var\/tmp)/ 
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Ansible, Chef, Puppet, scripts de backup.
**Investigación:** Verificar `CommandLine`, leer `/etc/cron*` del host vía RTR (Q135), correlacionar con Q023.

---

### Q032 — WMI event subscription (persistencia fileless)
**ATT&CK:** T1546.003 · **Origen:** `AsepValueUpdate` / `RegGenericValueUpdate`

```lql
#event_simpleName=AsepValueUpdate
| AsepClass=/__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer/
| table([@timestamp, ComputerName, AsepClass, AsepKey, AsepValue, UserName])
```

**Falsos positivos:** Herramientas de monitorización WMI (SCOM, SCCM).
**Investigación:** Extraer `AsepValue`, comprobar `Consumer` y `Filter` en el mismo host, revisar `ParentBaseFileName` del proceso que lo creó.

---

### Q033 — DLL side-loading: DLL cargada fuera de su path esperado
**ATT&CK:** T1574.002 · **Origen:** `ImageLoad` / `ImageHash`

```lql
#event_simpleName=ImageHash
| FileName=/\.dll$/i
| FilePath=/(?i)(\\Temp\\|\\Users\\|\\ProgramData\\|\\AppData\\)/
| table([@timestamp, ComputerName, FileName, FilePath, SHA256HashData, Signed])
```

**Falsos positivos:** Aplicaciones portables, actualizadores.
**Investigación:** Verificar firma (`Signed=false` es sospechoso), comparar hash con versión de catálogo.

---

### Q034 — Modificación de `boot.ini` / `BCD` / `GRUB`
**ATT&CK:** T1542.003 · **Origen:** `ProcessRollup2` / `FileWritten`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(bcdedit|bootrec|grub-install|update-grub)\.exe$/i OR ImageFileName=/(bcdedit|grub-install|update-grub)$/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Actualizaciones de Windows Update / kernel.
**Investigación:** Verificar contexto (¿ticket de cambios abierto?), revisar `FileWritten` en `/boot/`.

---

### Q035 — Account operator (backdoor domain account)
**ATT&CK:** T1098 · **Origen:** `UserAccountCreated` + `GroupRoleModified`

```lql
#event_simpleName=UserAccountCreated
| join(query={#event_simpleName=GroupRoleModified | filter(GroupName=/Domain Admins/i)}, field=MemberName, mode=inner)
| table([@timestamp, ComputerName, UserName, MemberName, GroupName])
```

**Falsos positivos:** Provisioning automatizado (Azure AD Connect, Okta SCIM).
**Investigación:** Correlacionar con Q029, verificar quién y cuándo, revisar login del creador.

---

### Q036 — Crontab + curl/wget en el mismo host (dropper)
**ATT&CK:** T1053.003 + T1105 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| event_platform=Lin
| ImageFileName=/(crontab)$/i
| join(query={#event_simpleName=ProcessRollup2 | ImageFileName=/(curl|wget)$/i}, field=ComputerName, mode=inner)
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de deploy legítimos.
**Investigación:** Verificar el contenido del crontab, la URL del curl/wget, hash de los binarios descargados.

---

### Q037 — Reemplazo de binario legítimo (`utilman.exe` / `sethc.exe` / `magnify.exe`)
**ATT&CK:** T1546.008 · **Origen:** `FileWritten` / `ImageHash`

```lql
#event_simpleName=FileWritten
| FilePath=/(?i)\\(System32|SysWOW64)\\(utilman|sethc|magnify|osk|narrator|displayswitch|atbroker)\.exe/
| table([@timestamp, ComputerName, UserName, FilePath, SHA256HashData])
```

**Falsos positivos:** Windows Update (raro pero ocurre).
**Investigación:** Comparar hash con `catalog.microsoft.com`, verificar `Signed` (Q033), revisar Q036 (persistencia).

---

## 🔑 TA0004 — Privilege Escalation (Q038–Q048)

### Q038 — UAC bypass (fodhelper / eventvwr / sdclt)
**ATT&CK:** T1548.002 · **Origen:** `ProcessRollup2` + `RegGenericValueUpdate`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(fodhelper|eventvwr|sdclt|computerdefaults|slui)\.exe$/i
| ParentBaseFileName!=/(explorer|svchost|userinit)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
```

**Falsos positivos:** Apertura legítima de la UI de Windows.
**Investigación:** Verificar `ParentBaseFileName`, revisar Q026 (Run key `DelegateExecute`), pivotar con Q131.

---

### Q039 — Token manipulation / SeDebugPrivilege abuse
**ATT&CK:** T1134.001 · **Origen:** `SuspiciousProcessAccess`

```lql
#event_simpleName=SuspiciousProcessAccess
| TargetImageFileName=/(lsass|winlogon|wininit|services)\.exe$/i
| table([@timestamp, ComputerName, SourceImageFileName, TargetImageFileName, GrantedAccess])
```

**Campos clave:** `SourceImageFileName`, `TargetImageFileName`, `GrantedAccess`
**Falsos positivos:** AV/EDR, Sysinternals, backup agents.
**Investigación:** Verificar firma del `SourceImageFileName`, si es Microsoft y de `Program Files` es bajo riesgo; si no, aislar.

---

### Q040 — Ejecución de `whoami /priv` + `whoami /groups`
**ATT&CK:** T1033 / T1069.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/whoami\.exe$/i
| CommandLine=/(?i)(\/priv|\/groups|\/all)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de diagnóstico.
**Investigación:** Verificar `ParentBaseFileName` y si ocurrió tras acceso inicial (Q131), revisar Q023.

---

### Q041 — Impersonation via `runas` / `runas /savecred`
**ATT&CK:** T1134.002 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/runas\.exe$/i
| CommandLine=/(?i)\/savecred/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Admins legítimos.
**Investigación:** Verificar usuario destino, cuentas involucradas, revisar Q063 (acceso a credenciales).

---

### Q042 — Escalada vía SUID/SGID (Linux) — setuid shell
**ATT&CK:** T1548.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| event_platform=Lin
| ImageFileName=/(bash|sh|dash|zsh|ksh|python|perl)$/i
| CommandLine=/(?i)(-p\s|setuid|setgid)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Scripts de administración legítimos.
**Investigación:** Verificar `ls -la` del binario, revisar capabilities (`getcap`), correlacionar con Q033.

---

### Q043 — Pipe abuse (named pipe impersonation) — Mimikatz-style
**ATT&CK:** T1134.001 · **Origen:** `ProcessRollup2` / `NetworkConnectIP4`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName!=/(svchost|lsass|services|System)\.exe$/i
| CommandLine=/(?i)(pipe\\|\\\\\.\\pipe\\|spoolss|lsarpc|netlogon|samr)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Herramientas de administración (Sysinternals PsExec).
**Investigación:** Verificar hash del binario, revisar Q039 (LSASS access), buscar Q023.

---

### Q044 — PrintNightmare / Print Spooler exploitation
**ATT&CK:** T1068 / T1547.012 · **Origen:** `ProcessRollup2` / `FileWritten`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/spoolsv\.exe$/i
| ParentBaseFileName!=/(services|svchost)\.exe$/i
| CommandLine=/(?i)(\.dll|\\\\|\\Temp\\|AppData)/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```

**Falsos positivos:** Impresoras corporativas, drivers firmados.
**Investigación:** Verificar DLL cargada (`ImageLoad`), si viene de `C:\Windows\System32\spool\drivers\...` o de `\Temp\`.

---

### Q045 — Kernel driver load no firmado
**ATT&CK:** T1068 / T1543.003 · **Origen:** `ImageLoad`

```lql
#event_simpleName=ImageLoad
| FileName=/\.sys$/i
| Signed=false
| table([@timestamp, ComputerName, FileName, FilePath, SHA256HashData, Signed])
```

**Falsos positivos:** Drivers de hardware legacy no firmados.
**Investigación:** Verificar hash, comprobar `Signed=false` es real (a veces parser falla), revisar Q022.

---

### Q046 — Proceso hijo de `spoolsv.exe` ejecutando shell
**ATT&CK:** T1068 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/spoolsv\.exe$/i
| ImageFileName!=/(splwow64|printfilterpipelinesvc|conhost)\.exe$/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Drivers de impresora third-party.
**Investigación:** Verificar `ParentBaseFileName` chain, comprobar firma del hijo, revisar Q044.

---

### Q047 — Uso de `net localgroup administrators` para añadir cuenta
**ATT&CK:** T1098 / T1068 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/net\.exe$/i
| CommandLine=/(?i)(localgroup\s+administrators\s+\/add|localgroup\s+administrators\s+.*\s\/add)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Instalación de software que requiere admin local.
**Investigación:** Verificar usuario destino, revisar Q029 (evento de grupo), Q028 (creación).

---

### Q048 — Bypass de AppLocker / WDAC (creación de política)
**ATT&CK:** T1562.001 · **Origen:** `RegGenericValueUpdate` / `FileWritten`

```lql
#event_simpleName=RegGenericValueUpdate
| RegObjectName=/(?i)(AppLocker|DeviceGuard|CI\\Policy)/
| table([@timestamp, ComputerName, UserName, RegObjectName, RegValueName, RegStringValue])
```

**Falsos positivos:** Group Policy refresh de TI.
**Investigación:** Verificar GPO que originó el cambio, `UserName` que lo aplicó, revisar Q036.

---

## 🛡️ TA0005 — Defense Evasion (Q049–Q062)

### Q049 — Eventlog cleared (`wevtutil` / `Clear-EventLog`)
**ATT&CK:** T1070.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(wevtutil\s+cl|Clear-EventLog|Remove-EventLog)/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```

**Falsos positivos:** Scripts de mantenimiento (raro).
**Investigación:** Aislar inmediatamente, revisar Q135 (RTR al host), recopilar logs externos (SIEM).

---

### Q050 — `history -c` o borrado de bash history
**ATT&CK:** T1070.003 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| event_platform=Lin
| CommandLine=/(?i)(history\s+-c|rm\s+.*\.bash_history|unset\s+HISTFILE|HISTFILE=\/dev\/null)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Contenedores efímeros, scripts de limpieza.
**Investigación:** Verificar si el host es contenedor, revisar procesos hijos (Q131), buscar Q023.

---

### Q051 — Timestomping (`Set-MpPreference` / `touch -t` / `SetFileTime`)
**ATT&CK:** T1070.006 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(touch\s+-[rt]|SetFileTime|Set-ItemProperty.*LastWriteTime|Set-MpPreference\s+-DisableRealtimeMonitoring)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Deploy tools.
**Investigación:** Extraer timestamp modificado, verificar archivo afectado (`FileWritten`), revisar Q002.

---

### Q052 — Disable Windows Defender
**ATT&CK:** T1562.001 · **Origen:** `ProcessRollup2` / `RegGenericValueUpdate`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(Set-MpPreference\s+-Disable|sc\s+stop\s+WinDefend|Add-MpPreference\s+-ExclusionPath|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de TI legítimos (ticketing), auditoría.
**Investigación:** Verificar usuario, revisar Q035 (nuevas cuentas), Q053 (exclusiones de path).

---

### Q053 — Exclusión de ruta en AV/EDR
**ATT&CK:** T1562.001 · **Origen:** `RegGenericValueUpdate`

```lql
#event_simpleName=RegGenericValueUpdate
| RegObjectName=/(?i)(Windows Defender\\Exclusions|Exclusion)/
| table([@timestamp, ComputerName, UserName, RegObjectName, RegValueName, RegStringValue])
```

**Falsos positivos:** Instaladores de software third-party.
**Investigación:** Verificar path excluido (¿Temp/AppData?), revisar Q052 (contexto), usuario que ejecutó el cambio.

---

### Q054 — Descarga y ejecución de PowerShell con `-nop -w hidden`
**ATT&CK:** T1059.001 / T1027 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(powershell|pwsh)\.exe$/i
| CommandLine=/(?i)(-nop|-noprofile).*(-w\s+hidden|-windowstyle\s+hidden)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts corporativos, RMM legítimo.
**Investigación:** Revisar `ParentBaseFileName`, extraer payload codificado, correlacionar con Q098.

---

### Q055 — `rundll32` desde proceso browser (LOLBin abuse)
**ATT&CK:** T1218.011 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/rundll32\.exe$/i
| ParentBaseFileName=/(chrome|msedge|firefox|iexplore|brave|opera)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```

**Falsos positivos:** Extensiones legítimas, add-ins.
**Investigación:** Extraer DLL invocada, verificar ruta (`AppData`, `Temp` = malicioso), revisar Q002.

---

### Q056 — `bitsadmin` con persistencia (BITS job) — `-SetNotifyCmdLine`
**ATT&CK:** T1197 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/bitsadmin\.exe$/i
| CommandLine=/(?i)\/SetNotifyCmdLine|\/SetMinRetryDelay/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Actualizadores corporativos.
**Investigación:** Extraer comando notificado, verificar URL origen, revisar Q024 (scheduled task asociada).

---

### Q057 — Firewall deshabilitado por `netsh`
**ATT&CK:** T1562.004 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/netsh\.exe$/i
| CommandLine=/(?i)(advfirewall\s+set\s+allprofiles\s+state\s+off|advfirewall\s+set\s+profile.*state\s+off|firewall\s+set\s+opmode\s+disable)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de TI (ticketing), troubleshooting.
**Investigación:** Correlacionar con Q052, verificar usuario, revisar conexiones salientes posteriores.

---

### Q058 — Copia de SAM/SECURITY hive
**ATT&CK:** T1003.002 · **Origen:** `ProcessRollup2` / `FileWritten`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(reg\s+save\s+hklm\\(sam|security|system)|esentutl.*\/y|ntdsutil.*ifm|vssadmin.*create.*shadow|copype)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Herramientas de backup (Veeam, Commvault).
**Investigación:** Aislar, revisar `FileWritten` resultante, correlacionar Q063.

---

### Q059 — Uso de `wmic` para eliminar logs o defensas
**ATT&CK:** T1562.001 / T1070 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/wmic\.exe$/i
| CommandLine=/(?i)(delete.*shadowcopy|path.*AntiVirus|path.*Defender|path.*Windows Defender)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Herramientas de administración.
**Investigación:** Aislar, revisar Q058 (shadow copy), verificar usuario.

---

### Q060 — PSEXESVC / servicio remoto creado por PsExec
**ATT&CK:** T1021.002 / T1543.003 · **Origen:** `ServiceStarted`

```lql
#event_simpleName=ServiceStarted
| ServiceName=/(?i)(PSEXESVC|PAEXECSVC|PSEXEC)/
| table([@timestamp, ComputerName, ServiceName, ImagePath, UserName])
```

**Falsos positivos:** Uso autorizado de PsExec (IT).
**Investigación:** Verificar IP origen (Q083), usuario, revisar Q004.

---

### Q061 — Logon con tipo 3 desde IP sospechosa (pass-the-hash indicator)
**ATT&CK:** T1550.002 · **Origen:** `UserLogon`

```lql
#event_simpleName=UserLogon
| LogonType=3
| ClientIP!=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/
| UserName!=/(ANONYMOUS|LOCAL SERVICE|NETWORK SERVICE|\$$)/
| table([@timestamp, ComputerName, UserName, ClientIP, LogonType])
```

**Falsos positivos:** VPN corporativa, acceso remoto autorizado.
**Investigación:** Verificar Q005 (impossible travel), revisar `ClientIP` en threat intel, pivotar Q063.

---

### Q062 — `svchost.exe` fuera de `System32`
**ATT&CK:** T1036.005 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/svchost\.exe$/i
| ImageFileName!=/(?i)\\System32\\svchost\.exe$/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, SHA256HashData])
```

**Falsos positivos:** Windows Update reubicación, WOW64.
**Investigación:** Verificar `ImageFileName` path, hash del binario, firma (`Signed`), revisar Q033.

---

## 🗝️ TA0006 — Credential Access (Q063–Q074)

### Q063 — Acceso a memoria de LSASS
**ATT&CK:** T1003.001 · **Origen:** `SuspiciousProcessAccess`

```lql
#event_simpleName=SuspiciousProcessAccess
| TargetImageFileName=/lsass\.exe$/i
| SourceImageFileName!=/(MsMpEng|CSFalconService|Sysmon|Procmon|windbg|taskmgr|WerFault)\.exe$/i
| table([@timestamp, ComputerName, SourceImageFileName, TargetImageFileName, GrantedAccess])
```

**Campos clave:** `SourceImageFileName`, `GrantedAccess` (`0x1FFFFF` = full)
**Falsos positivos:** AV/EDR, herramientas de diagnóstico.
**Investigación:** Aislar host, verificar firma (`Signed`), revisar `CommandLine` del source, pivotar Q058.

---

### Q064 — `procdump` o `rundll32 comsvcs.dll` para volcar LSASS
**ATT&CK:** T1003.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(procdump.*lsass|comsvcs\.dll.*MiniDump|comsvcs\.dll.*#24|comsvcs.*#24)/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```

**Falsos positivos:** Herramientas forenses autorizadas.
**Investigación:** Aislar, revisar Q063 (acceso a LSASS), verificar destino del dump (`FileWritten`).

---

### Q065 — Kerberoasting: TGS request anómalo
**ATT&CK:** T1558.003 · **Origen:** `KerberosTgsRequest` / `KerberosServiceTicket`

```lql
#event_simpleName=KerberosTgsRequest
| TicketEncryptionType!=0x12
| groupBy([UserName], function=count(as=requests), countDistinct(TargetUserName, as=services))
| filter(services > 20)
| sort(requests, order=desc)
```

**Campos clave:** `TicketEncryptionType`, `TargetUserName`
**Falsos positivos:** Service accounts que solicitan tickets normalmente.
**Investigación:** Verificar usuario origen, revisar `ComputerName`, correlacionar Q067 (AS-REP), buscar Q063.

---

### Q066 — AS-REP Roasting
**ATT&CK:** T1558.004 · **Origen:** `KerberosAsRequest`

```lql
#event_simpleName=KerberosAsRequest
| PreAuthDisabled=true
| table([@timestamp, ComputerName, UserName, TargetUserName])
```

**Campos clave:** `PreAuthDisabled`, `TargetUserName`
**Falsos positivos:** Cuentas legacy con pre-auth deshabilitado (auditar AD).
**Investigación:** Verificar si el TargetUser tiene `DoesNotRequirePreAuth` en AD, revisar origen.

---

### Q067 — DCSync (replicación de directorio)
**ATT&CK:** T1003.006 · **Origen:** `ProcessRollup2` / `WindowsSecurityEvent`

```lql
#event_simpleName=WindowsSecurityEvent
| EventID=4662
| AccessMask=/(?i)(0x100|Control Access|Replicating Directory Changes)/
| table([@timestamp, ComputerName, UserName, TargetUserName])
```

**Falsos positivos:** DCs legítimos, Azure AD Connect.
**Investigación:** Verificar `UserName` (¿cuenta no-DC?), revisar `SourceIP`, correlacionar Q058.

---

### Q068 — Uso de `mimikatz` o variantes (secretsdump / sekurlsa)
**ATT&CK:** T1003 / T1555 · **Origen:** `ProcessRollup2` / `ImageHash`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(mimikatz|secretsdump|pwdump|gsecdump)\.exe$/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, SHA256HashData])
```

**Falsos positivos:** Pentesters autorizados.
**Investigación:** Aislar, verificar autorización (asset de red team), revisar Q063.

---

### Q069 — Dump de SAM o NTDS.dit
**ATT&CK:** T1003.002 / T1003.003 · **Origen:** `ProcessRollup2` / `FileWritten`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(ntdsutil.*ifm|ntdsutil.*ac\s+i|vssadmin.*create.*shadow|reg\s+save\s+hklm\\sam)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Backup autorizado de DC.
**Investigación:** Aislar DC, revisar `FileWritten` de `NTDS.dit` / `SAM`, verificar autorización.

---

### Q070 — Password spraying (múltiples failed logins, ventana corta)
**ATT&CK:** T1110.003 · **Origen:** `UserLogonFailed2`

```lql
#event_simpleName=UserLogonFailed2
| bucket(span=5m)
| groupBy([_bucket, UserName], function=count(as=fails))
| filter(fails > 20)
| sort(fails, order=desc)
```

**Falsos positivos:** Cuentas de servicio con password expirado, aplicaciones mal configuradas.
**Investigación:** Aislar IP origen, revisar Q005 (geolocalización), contar usuarios únicos víctimas.

---

### Q071 — Login fallido desde múltiples cuentas, mismo host
**ATT&CK:** T1110 / T1078 · **Origen:** `UserLogonFailed2`

```lql
#event_simpleName=UserLogonFailed2
| bucket(span=10m)
| groupBy([_bucket, SourceIP], function=count(as=fails), countDistinct(UserName, as=users))
| filter(users > 5)
| sort(fails, order=desc)
```

**Falsos positivos:** NAT corporativo (muchos usuarios detrás de misma IP), VPN.
**Investigación:** Verificar `SourceIP` (interno vs externo), revisar Q070, comprobar si es DC/puerta de entrada.

---

### Q072 — Kerberos pre-auth failure masivo (password spray Kerberos)
**ATT&CK:** T1110.003 · **Origen:** `KerberosAsRequest` (fallos)

```lql
#event_simpleName=KerberosAsRequest
| Status!=0x0
| bucket(span=5m)
| groupBy([_bucket, UserName], function=count(as=fails))
| filter(fails > 10)
| sort(fails, order=desc)
```

**Falsos positivos:** Cuentas de servicio, password expirado.
**Investigación:** Correlacionar Q070, verificar IP de origen, revisar Q005.

---

### Q073 — Impacket / smbexec / wmiexec (herramientas de credenciales)
**ATT&CK:** T1021.002 / T1550 · **Origen:** `ProcessRollup2` / `NetworkConnectIP4`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(impacket|smbexec|wmiexec|atexec|dcomexec|psexec\.py|secretsdump\.py)/
| table([@timestamp, ComputerName, UserName, CommandLine, SHA256HashData])
```

**Falsos positivos:** Red team autorizado.
**Investigación:** Verificar asset, revisar Q063, Q068, aislar host.

---

### Q074 — Lsassy / SafetyKatz (variantes)
**ATT&CK:** T1003.001 · **Origen:** `ImageHash` / `ProcessRollup2`

```lql
#event_simpleName=ImageHash
| FileName=/(?i)(lsassy|safetykatz|sharphound|rubeus|certify|seatbelt|sharpup|nanodump)/
| table([@timestamp, ComputerName, FileName, FilePath, SHA256HashData])
```

**Falsos positivos:** Pentest autorizado.
**Investigación:** Aislar, revisar Q063, revisar chain de ejecución (Q131).

---

## 👁️ TA0007 — Discovery (Q075–Q082)

### Q075 — Enumeración de dominio con `net.exe`
**ATT&CK:** T1087.002 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/net\.exe$/i
| CommandLine=/(?i)(group\s+"?domain admins"?\s+\/domain|user\s+\/domain|view\s+\/domain|accounts\s+\/domain)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de onboarding de TI.
**Investigación:** Correlacionar con Q029, Q035, revisar `ParentBaseFileName`, verificar Q078.

---

### Q076 — AD enumeration con `dsquery` / `dsget`
**ATT&CK:** T1087.002 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(dsquery|dsget|adfind|ldifde|csvde)\.exe$/i
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de auditoría de TI.
**Investigación:** Extraer objetos consultados, verificar host, revisar Q078 (BloodHound).

---

### Q077 — Recon de red (`arp -a`, `nltest`, `net view`)
**ATT&CK:** T1016 / T1018 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(nltest\s+\/dclist|nltest\s+\/domain_trusts|net\s+view|arp\s+-a|route\s+print|ipconfig\s+\/all)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de inventario.
**Investigación:** Verificar `ParentBaseFileName` (¿shell?), correlacionar con Q075–Q076, revisar Q083.

---

### Q078 — BloodHound / SharpHound (recon AD)
**ATT&CK:** T1087.002 / T1069.002 · **Origen:** `ImageHash` / `ProcessRollup2`

```lql
#event_simpleName=ImageHash
| FileName=/(?i)(sharphound|bloodhound|azurehound|adfind)\.(exe|ps1|dll)/
| table([@timestamp, ComputerName, FileName, FilePath, SHA256HashData])
```

**Falsos positivos:** Red team autorizado.
**Investigación:** Aislar, revisar Q078 de hosts vecinos, revisar Q063.

---

### Q079 — Enumeración de procesos y servicios (`tasklist`, `sc query`, `Get-Process`)
**ATT&CK:** T1057 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(tasklist|sc\s+query|Get-Process|Get-Service|wmic\s+process\s+list|ps\s+-ef)/
| bucket(span=5m)
| groupBy([_bucket, ComputerName], function=count(as=cmds))
| filter(cmds > 10)
| sort(cmds, order=desc)
```

**Falsos positivos:** Monitorización legítima (Nagios, Zabbix).
**Investigación:** Verificar `ParentBaseFileName`, revisar Q075, Q131.

---

### Q080 — Recon de shares (`net share`, `smbclient -L`)
**ATT&CK:** T1135 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(net\s+share|smbclient\s+-L|Get-SmbShare|showmount\s+-e)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Inventario de TI.
**Investigación:** Verificar `ParentBaseFileName`, revisar Q083 (SMB outbound).

---

### Q081 — `nltest` para descubrir DCs
**ATT&CK:** T1018 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/nltest\.exe$/i
| CommandLine=/(?i)(\/dclist|\/domain_trusts|\/sc_query|\/dsgetdc)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Diagnósticos de TI, scripts de login.
**Investigación:** Verificar autorización, revisar Q076, Q083.

---

### Q082 — Recon de cuentas locales (`net user`, `Get-LocalUser`)
**ATT&CK:** T1087.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(net\s+user\s*$|net\s+user\s+[^\/]|Get-LocalUser|Get-LocalGroupMember)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de onboarding.
**Investigación:** Correlacionar con Q028 (creación de cuenta), Q029.

---

## 🚀 TA0008 — Lateral Movement (Q083–Q092)

### Q083 — SMB outbound desde workstation a múltiples hosts
**ATT&CK:** T1021.002 · **Origen:** `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| RemotePort=445
| event_platform=Win
| bucket(span=10m)
| groupBy([_bucket, ComputerName], function=countDistinct(RemoteAddressIP4, as=hosts))
| filter(hosts > 5)
| sort(hosts, order=desc)
```

**Campos clave:** `RemoteAddressIP4`, `RemotePort`
**Falsos positivos:** File servers, backup servers, SCCM.
**Investigación:** Verificar si `ComputerName` es workstation (no server), revisar Q083 en hosts destino, Q060.

---

### Q084 — RDP outbound a múltiples hosts
**ATT&CK:** T1021.001 · **Origen:** `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| RemotePort=3389
| bucket(span=10m)
| groupBy([_bucket, ComputerName], function=countDistinct(RemoteAddressIP4, as=hosts))
| filter(hosts > 3)
| sort(hosts, order=desc)
```

**Falsos positivos:** Admins legítimos, jump servers.
**Investigación:** Verificar `ComputerName` (¿jump host legítimo?), revisar Q010 en hosts destino.

---

### Q085 — `net use` con credenciales
**ATT&CK:** T1021.002 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/net\.exe$/i
| CommandLine=/(?i)(net\s+use\s+\\\\[^\\]+\\)/
| CommandLine=/(?i)(\/user:|password|passwd)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de mapeo de shares.
**Investigación:** Extraer host destino y usuario, revisar Q083, correlacionar con Q061.

---

### Q086 — WinRM / PSRemoting
**ATT&CK:** T1021.006 · **Origen:** `ProcessRollup2` / `NetworkConnectIP4`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(Enter-PSSession|New-PSSession|Invoke-Command\s+-ComputerName)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de administración (Ansible, SCCM).
**Investigación:** Extraer host destino, revisar Q085, Q083, Q010.

---

### Q087 — PsExec-like tools (paexec, smbexec, wmiexec, atexec)
**ATT&CK:** T1021.002 / T1569.002 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(psexec|paexec|smbexec|wmiexec|atexec|dcomexec|csexec)\.exe$/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Admin autorizado.
**Investigación:** Verificar `ComputerName` origen, revisar Q004, Q060.

---

### Q088 — SMB session start desde IP externa
**ATT&CK:** T1021.002 · **Origen:** `NetworkReceiveAcceptIP4` / `NetworkConnectIP4`

```lql
#event_simpleName=NetworkReceiveAcceptIP4
| LocalPort=445
| RemoteAddressIP4!=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/
| table([@timestamp, ComputerName, LocalPort, RemoteAddressIP4])
```

**Falsos positivos:** VPN corporativa (IP NAT), filiales.
**Investigación:** Verificar `RemoteAddressIP4`, revisar Q005, Q061, Q006.

---

### Q089 — WMI remoto (`wmic /node:`)
**ATT&CK:** T1047 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/wmic\.exe$/i
| CommandLine=/(?i)(\/node:|process\s+call\s+create)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Inventario de TI (Lansweeper).
**Investigación:** Extraer host destino, revisar Q017, Q083.

---

### Q090 — SSH outbound a múltiples hosts (Linux lateral)
**ATT&CK:** T1021.004 · **Origen:** `ProcessRollup2` / `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| event_platform=Lin
| RemotePort=22
| bucket(span=10m)
| groupBy([_bucket, ComputerName], function=countDistinct(RemoteAddressIP4, as=hosts))
| filter(hosts > 5)
| sort(hosts, order=desc)
```

**Falsos positivos:** Ansible/Chef/Puppet controller, jump host.
**Investigación:** Verificar `ComputerName` (¿jump host?), revisar Q023, Q037.

---

### Q091 — Pass-the-hash indicator: NTLM auth desde workstation no autorizada
**ATT&CK:** T1550.002 · **Origen:** `UserLogon` (NTLM)

```lql
#event_simpleName=UserLogon
| LogonType=3
| AuthenticationPackage=/(?i)NTLM/
| UserName!=/.*\$$/
| table([@timestamp, ComputerName, UserName, ClientIP, AuthenticationPackage])
```

**Falsos positivos:** Aplicaciones legacy NTLM.
**Investigación:** Verificar Q061, Q086, revisar IP cliente contra inventario.

---

### Q092 — `sc.exe \\host create` (creación de servicio remoto)
**ATT&CK:** T1021.002 / T1543.003 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/sc\.exe$/i
| CommandLine=/(?i)(\\\\[^\\]+\s+create|\\\\[^\\]+\s+config)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Admin legítimo.
**Investigación:** Extraer host destino, revisar Q025, Q083.

---

## 📦 TA0009 — Collection (Q093–Q097)

### Q093 — Compresión masiva (`rar`, `7z`, `zip`, `tar`)
**ATT&CK:** T1560.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(rar|7z|zip|tar|gzip|bzip2|makecab|compress)\.exe$/i OR ImageFileName=/(rar|7z|zip|tar|gzip|bzip2)$/i
| CommandLine=/(?i)(-r|-recurse|--recurse|\.rar|\.7z|\.zip|\.tar\.gz)/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Backups legítimos, devs.
**Investigación:** Verificar tamaño y destino, revisar Q094 (archive en shares/usb), Q108 (exfil).

---

### Q094 — Acceso masivo a archivos (sensitive shares)
**ATT&CK:** T1039 / T1005 · **Origen:** `FileWritten` / `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| RemotePort=445
| join(query={#event_simpleName=FileWritten | FilePath=/.*\.(docx|xlsx|pdf|pptx|txt|csv)$/i | bucket(span=10m) | groupBy([_bucket], function=count(as=files)) | filter(files > 200)}, field=_bucket, mode=inner)
| table([@timestamp, ComputerName, RemoteAddressIP4, RemotePort])
```

**Falsos positivos:** Backup agents, Sync tools (OneDrive, Dropbox).
**Investigación:** Verificar usuario, contar archivos, correlacionar Q093 (compresión), Q108.

---

### Q095 — Screenshot / captura de pantalla
**ATT&CK:** T1113 · **Origen:** `ProcessRollup2` / `FileWritten`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(screenshot|snippingtool|snipandsketch|screenclip|gnome-screenshot|scrot|import|flameshot)$/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Soporte remoto, screenshots de trabajo.
**Investigación:** Verificar `ParentBaseFileName`, revisar Q002 (descarga), Q093.

---

### Q096 — Clipboard access / copy masivo
**ATT&CK:** T1115 · **Origen:** `ProcessRollup2` (herramientas específicas) / `RegGenericValueUpdate`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(clip|pbcopy|pbpaste|xclip|xsel|clip\.exe|Get-Clipboard|Set-Clipboard)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Herramientas de productividad, RMM.
**Investigación:** Verificar si es RMM legítimo, revisar Q095, Q093.

---

### Q097 — Email mass exfil (regla de reenvío)
**ATT&CK:** T1114.003 · **Origen:** `CloudTrail` / `M365` (parser)

```lql
#event_simpleName=CloudTrail OR #event_simpleName=M365
| Operation=/(?i)(New-InboxRule|Set-InboxRule|Forwarding|Set-Mailbox)/
| Parameters=/(?i)(ForwardTo|ForwardAsAttachmentTo|RedirectTo|ForwardingSmtpAddress)/
| table([@timestamp, UserName, Operation, Parameters])
```

**Falsos positivos:** Reglas de reenvío legítimas (vacaciones).
**Investigación:** Verificar destino externo (`ForwardTo` fuera de dominio), revisar Q006, Q007.

---

## 🌐 TA0011 — Command & Control (Q098–Q108)

### Q098 — DGA / DNS query a dominio de alto entropy
**ATT&CK:** T1568.002 · **Origen:** `DnsRequest`

```lql
#event_simpleName=DnsRequest
| DnsDomainName!=/(?i)(\.(com|net|org|edu|gov|mil|io|co|es|mx|ar|br|uk|de|fr|jp|cn|in|ru)$)/
| DnsDomainName=/(?i)^[a-z0-9]{15,}/
| table([@timestamp, ComputerName, UserName, DnsDomainName])
```

**Campos clave:** `DnsDomainName`
**Falsos positivos:** Dominios CDN con paths largos, telemetría.
**Investigación:** Extraer base domain (`splitString` por `.`), calcular entropy, revisar `NetworkConnectIP4` al mismo dominio, Q100.

---

### Q099 — DNS query a TLD sospechoso / nuevo (reputación)
**ATT&CK:** T1568 · **Origen:** `DnsRequest`

```lql
#event_simpleName=DnsRequest
| DnsDomainName=/(?i)\.(top|xyz|tk|ml|ga|cf|gq|work|click|link|country|stream|download|review|science|party)$/
| table([@timestamp, ComputerName, UserName, DnsDomainName])
```

**Falsos positivos:** APIs legítimas (raro en estos TLD).
**Investigación:** Enriquecer con VirusTotal/URLhaus, revisar Q100, Q101.

---

### Q100 — Beaconing (intervalo regular a IP externa)
**ATT&CK:** T1071 · **Origen:** `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4!=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.)/
| bucket(span=1m, field=@timestamp, as=minuto)
| groupBy([ComputerName, RemoteAddressIP4, RemotePort, minuto], function=count(as=hits))
| groupBy([ComputerName, RemoteAddressIP4, RemotePort], function=count(as=minutos_con_trafico))
| filter(minutos_con_trafico > 30)
| sort(minutos_con_trafico, order=desc)
```

**Falsos positivos:** Telemetría (EDR, backups, monitoring).
**Investigación:** Verificar intervalo (varianza baja = C2), revisar proceso (`ProcessRollup2`), hash del binario.

---

### Q101 — Conexión a IP en lista negra (threat intel)
**ATT&CK:** T1071 · **Origen:** `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| match(file="ti_ip_blocklist.csv", field=RemoteAddressIP4, strict=false)
| table([@timestamp, ComputerName, UserName, RemoteAddressIP4, RemotePort, ImageFileName])
```

**Falsos positivos:** Falsos positivos de TI (IP reciclada).
**Investigación:** Aislar, revisar Q100, Q104 (dominio asociado), verificar el proceso.

---

### Q102 — DGA vía `nslookup`/`Resolve-DnsName` repetitivo
**ATT&CK:** T1568.002 · **Origen:** `ProcessRollup2` + `DnsRequest`

```lql
#event_simpleName=DnsRequest
| DnsDomainName=/(?i)^[a-z0-9]{10,}\./
| bucket(span=5m)
| groupBy([_bucket, ComputerName], function=countDistinct(DnsDomainName, as=domains))
| filter(domains > 50)
| sort(domains, order=desc)
```

**Falsos positivos:** Herramientas de pentest autorizadas, SAST.
**Investigación:** Extraer dominios, verificar si son de base domain distinto, revisar Q098, Q100.

---

### Q103 — HTTP POST a dominio raro con datos (exfil o C2)
**ATT&CK:** T1071.001 / T1041 · **Origen:** `HttpRequest` / proxy logs

```lql
#event_simpleName=HttpRequest
| HttpMethod=POST
| ContentLength > 1000000
| Url=/(?i)(\.top|\.xyz|\.tk|\.ml|\.cf|\.gq|pastebin|transfer\.sh|0x0\.st|discord\.com|telegram\.org|t\.me)/
| table([@timestamp, ComputerName, UserName, Url, ContentLength])
```

**Falsos positivos:** APIs legítimas (raro).
**Investigación:** Verificar destino, revisar Q100, Q104, Q109.

---

### Q104 — Uso de `curl`/`wget` para C2
**ATT&CK:** T1105 / T1071.001 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(curl|wget)\.exe$/i OR ImageFileName=/(curl|wget)$/i
| CommandLine=/(?i)(http[s]?:\/\/|ftp:\/\/)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** CI/CD, scripts de deploy.
**Investigación:** Extraer URL, reputación, revisar Q098, Q100, Q002 (archivos escritos).

---

### Q105 — DNS tunneling (query larga y frecuente)
**ATT&CK:** T1071.004 · **Origen:** `DnsRequest`

```lql
#event_simpleName=DnsRequest
| DnsDomainName=/(?i)^[a-z0-9]{30,}\./
| bucket(span=1h)
| groupBy([_bucket, ComputerName], function=count(as=queries), avg(length(DnsDomainName), as=avg_len))
| filter(queries > 100)
| sort(queries, order=desc)
```

**Falsos positivos:** Herramientas CDN con hashes largos (raro).
**Investigación:** Identificar base domain, revisar Q098, Q100, extraer payload (`splitString`).

---

### Q106 — HTTPS a puerto no estándar (8443, 4443, 9443) desde binario inusual
**ATT&CK:** T1571 · **Origen:** `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| RemotePort=/(8443|4443|9443|10443|1443|8080|8888)/
| RemoteAddressIP4!=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/
| ImageFileName!=/(chrome|msedge|firefox|svchost|teams|slack|zoom|outlook)\.exe$/i
| table([@timestamp, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
```

**Falsos positivos:** Software third-party legítimo (Jenkins, Kubernetes).
**Investigación:** Verificar firma del `ImageFileName`, revisar Q100, Q104.

---

### Q107 — Uso de túnel (`ngrok`, `chisel`, `frp`, `cloudflared`)
**ATT&CK:** T1572 · **Origen:** `ProcessRollup2` / `DnsRequest`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(ngrok|chisel|frpc|frps|cloudflared|localtunnel|pagekite)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Devs con ngrok autorizado (raro).
**Investigación:** Aislar, revisar Q098 (dominios `ngrok.io`, `trycloudflare.com`), verificar autorización, revisar Q100.

---

### Q108 — DNS query a dominio recién registrado (NRD)
**ATT&CK:** T1583.001 · **Origen:** `DnsRequest` + lookup

```lql
#event_simpleName=DnsRequest
| lookup(field=DnsDomainName, file="nrd_30d.csv", include=[domain, creation_date], strict=false)
| filter(isNotNull(creation_date))
| table([@timestamp, ComputerName, UserName, DnsDomainName, creation_date])
```

**Falsos positivos:** Dominios legítimos nuevos (startups, CDN).
**Investigación:** Reputación, revisar Q100, Q101, verificar si el host hizo Q002.

---

## 📤 TA0010 — Exfiltration (Q109–Q113)

### Q109 — Subida masiva a servicios cloud desde host inusual
**ATT&CK:** T1567.002 · **Origen:** `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4!=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/
| RemotePort=443
| bucket(span=1h)
| groupBy([_bucket, ComputerName], function=count(as=conn), countDistinct(RemoteAddressIP4, as=ips), sum(@timestamp, as=dummy))
| filter(conn > 500)
| sort(conn, order=desc)
```

**Falsos positivos:** OneDrive/SharePoint/Teams legítimos.
**Investigación:** Verificar IP destino (rango CDN específico), revisar Q103, Q108, correlacionar Q093 (compresión previa).

---

### Q110 — FTP/SFTP outbound a IP externa
**ATT&CK:** T1048 · **Origen:** `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| RemotePort=/(21|22|990|989)/
| RemoteAddressIP4!=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/
| ImageFileName!=/(ssh|sftp|ftp|scp|WinSCP|FileZilla)/
| table([@timestamp, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
```

**Falsos positivos:** Transferencia legítima a proveedores.
**Investigación:** Verificar `ImageFileName` (¿no es cliente FTP legítimo?), revisar Q093, Q108.

---

### Q111 — Transferencia por ICMP/DNS (covert channel)
**ATT&CK:** T1048.003 · **Origen:** `NetworkConnectIP4` (ICMP) / `DnsRequest`

```lql
#event_simpleName=DnsRequest
| DnsDomainName=/(?i)^[a-z0-9]{40,}\./
| bucket(span=5m)
| groupBy([_bucket, ComputerName], function=count(as=queries))
| filter(queries > 50)
| sort(queries, order=desc)
```

**Falsos positivos:** Herramientas de diagnóstico autorizadas.
**Investigación:** Extraer base domain, revisar Q100, Q105, verificar proceso origen (`DnsRequest` no tiene padre, buscar `ProcessRollup2` cercano).

---

### Q112 — Subida a pastebin / transfer.sh / file.io
**ATT&CK:** T1567.002 · **Origen:** `HttpRequest`

```lql
#event_simpleName=HttpRequest
| Url=/(?i)(pastebin\.com|transfer\.sh|file\.io|0x0\.st|hastebin|ghostbin|paste\.ee|termbin)/
| table([@timestamp, ComputerName, UserName, Url, HttpMethod, ContentLength])
```

**Falsos positivos:** Desarrolladores legítimos, scripts.
**Investigación:** Aislar, revisar Q103, verificar contenido subido (si posible).

---

### Q113 — Outbound a puerto raro con datos
**ATT&CK:** T1571 / T1041 · **Origen:** `NetworkConnectIP4`

```lql
#event_simpleName=NetworkConnectIP4
| RemotePort=/(53|123|161|500|1900|5353|11211|6379|9200|27017)/
| RemoteAddressIP4!=/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/
| table([@timestamp, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
```

**Falsos positivos:** NTP (123), DNS (53) a servidores conocidos.
**Investigación:** Verificar destino (¿público?), revisar Q100, Q108, Q109.

---

## 💥 TA0040 — Impact (Q114–Q120)

### Q114 — Borrado masivo de archivos (`del`, `rm`, `Remove-Item`)
**ATT&CK:** T1485 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(del\s+\/[sfq].*\\\\|rm\s+-rf\s+\/|Remove-Item\s+-Recurse\s+-Force|Clear-RecycleBin|del\s+\/f\s+\/s\s+\/q)/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
```

**Falsos positivos:** Scripts de limpieza.
**Investigación:** Aislar, revisar `FileWritten` masivo previo, Q116 (shadow copy), verificar usuario.

---

### Q115 — VSS/shadow copy eliminada
**ATT&CK:** T1490 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(vssadmin.*delete.*shadow|wmic.*shadowcopy.*delete|Get-WmiObject.*Win32_ShadowCopy.*Delete|bcdedit.*recoveryenabled.*no)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de mantenimiento (raro).
**Investigación:** Aislar inmediatamente (ransomware precursor), revisar Q116, Q114.

---

### Q116 — `bcdedit` / `wbadmin` deshabilitando recovery
**ATT&CK:** T1490 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(bcdedit|wbadmin)\.exe$/i
| CommandLine=/(?i)(\/set.*recoveryenabled\s+no|delete\s+catalog|delete\s+backup|disable\s+backup)/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Scripts de TI legítimos.
**Investigación:** Aislar, revisar Q115, Q114.

---

### Q117 — Ransomware note extension (lectura de archivos con extensiones conocidas)
**ATT&CK:** T1486 · **Origen:** `FileWritten`

```lql
#event_simpleName=FileWritten
| FileName=/(?i)\.(locked|encrypted|crypt|enc|wncry|lockbit|conti|revil|ryuk|maze|babuk|hive|blackcat|akira|royal)$/
| table([@timestamp, ComputerName, FileName, FilePath, SHA256HashData])
```

**Falsos positivos:** Herramientas de cifrado legítimas (raro).
**Investigación:** Aislar inmediatamente, notificar IR, revisar Q114, Q115, Q116.

---

### Q118 — `cipher /w` o wipe de disco
**ATT&CK:** T1485 / T1561 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(cipher|sdelete|shred|dd|wipe)\.exe$/i OR ImageFileName=/(cipher|sdelete|shred|dd|wipe)$/i
| CommandLine=/(?i)(\/w| -w |if=\/dev\/zero|if=\/dev\/urandom|\/pass| -p )/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Decommissioning autorizado.
**Investigación:** Aislar, verificar autorización, revisar Q114.

---

### Q119 — Denial of service a servicio crítico
**ATT&CK:** T1489 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(sc\s+stop\s+(winmgmt|w3svc|mssqlserver|termservice|dnscache|netlogon)|net\s+stop\s+(winmgmt|w3svc|mssqlserver|termservice|dnscache|netlogon))/
| table([@timestamp, ComputerName, UserName, CommandLine])
```

**Falsos positivos:** Mantenimiento autorizado.
**Investigación:** Verificar autorización, revisar Q120 (masivo), Q024 (scheduled task).

---

### Q120 — Múltiples servicios detenidos en ventana corta
**ATT&CK:** T1489 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(net|sc)\.exe$/i
| CommandLine=/(?i)(\s+stop\s+)/
| bucket(span=5m)
| groupBy([_bucket, ComputerName], function=count(as=stops))
| filter(stops > 5)
| sort(stops, order=desc)
```

**Falsos positivos:** Reboot legítimo, mantenimiento.
**Investigación:** Revisar Q119, verificar usuario, Q114.

---

## 🔍 Hunting / Anomalías (Q121–Q130)

### Q121 — Rare processes (frecuencia < 5 en 30 días)
**ATT&CK:** Transversal · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| bucket(span=30d, field=@timestamp, as=mes)
| groupBy([mes, ImageFileName], function=count(as=ejecuciones))
| filter(ejecuciones < 5)
| sort(ejecuciones, order=asc)
| head(200)
```

**Falsos positivos:** Herramientas legacy, software específico de nicho.
**Investigación:** Filtrar por usuario con `ejecuciones` baja, revisar `CommandLine`, `ParentBaseFileName`.

---

### Q122 — Procesos hijos de navegador
**ATT&CK:** T1059 / T1204 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(chrome|msedge|firefox|iexplore|brave|opera|vivaldi)\.exe$/i
| ImageFileName!=/(chrome|msedge|firefox|iexplore|brave|opera|vivaldi|crashpad)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
```

**Falsos positivos:** Extensiones, updates, plugins.
**Investigación:** Verificar `ImageFileName`, si es intérprete o binario, revisar Q002.

---

### Q123 — Anomalía de frecuencia de ejecución de un binario
**ATT&CK:** Transversal · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| bucket(span=1d, field=@timestamp, as=dia)
| groupBy([ImageFileName, dia], function=count(as=ejec))
| avg_e := avg(ejec)
| stddev_e := stddev(ejec)
| thresh := avg_e + (3 * stddev_e)
| filter(ejec > thresh)
| table([ImageFileName, dia, ejec, avg_e, thresh])
```

**Falsos positivos:** Updates masivos, tareas programadas.
**Investigación:** Verificar si el pico coincide con patch Tuesday / deploy.

---

### Q124 — Procesos con nombres ofuscados (muy largos o con caracteres raros)
**ATT&CK:** T1036 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| len_name := length(ImageFileName)
| filter(len_name > 30)
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Binarios con versión en el nombre.
**Investigación:** Verificar `ImageFileName`, hash, `ParentBaseFileName`.

---

### Q125 — Procesos con ruta `%TEMP%` / `AppData\Local\Temp`
**ATT&CK:** T1036 / T1059 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(?i)(\\Temp\\|\\AppData\\Local\\Temp\\|\/tmp\/|\/var\/tmp\/)/
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine])
```

**Falsos positivos:** Instaladores, updaters.
**Investigación:** Verificar `ParentBaseFileName`, hash, revisar Q002.

---

### Q126 — Procesos que corren desde `Downloads`
**ATT&CK:** T1204 · **Origen:** `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| ImageFileName=/(?i)\\Downloads\\/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
```

**Falsos positivos:** Instaladores legítimos.
**Investigación:** Verificar hash, Q002, Q122.

---

### Q127 — Ejecución de binario sin firma (Unsigned)
**ATT&CK:** T1036 / T1553 · **Origen:** `ImageHash` + `ProcessRollup2`

```lql
#event_simpleName=ProcessRollup2
| join(query={#event_simpleName=ImageHash | filter(Signed=false)}, field=SHA256HashData, mode=inner)
| ImageFileName!=/(?i)(\\Program Files\\)/
| table([@timestamp, ComputerName, UserName, ImageFileName, SHA256HashData])
```

**Falsos positivos:** Software de desarrollo, open source sin firma.
**Investigación:** Verificar hash en VT, revisar Q002, Q121.

---

### Q128 — Masiva creación de archivos por usuario inusual
**ATT&CK:** T1486 / T1560 · **Origen:** `FileWritten`

```lql
#event_simpleName=FileWritten
| bucket(span=1m, field=@timestamp, as=min)
| groupBy([min, UserName], function=count(as=files))
| filter(files > 1000)
| sort(files, order=desc)
```

**Falsos positivos:** Instaladores, sync clients (OneDrive).
**Investigación:** Verificar `FileName` extensiones, Q117 (ransom note), Q093.

---

### Q129 — Uso de cuenta de servicio en host interactivo
**ATT&CK:** T1078.002 · **Origen:** `UserLogon`

```lql
#event_simpleName=UserLogon
| UserName=/(?i)(^svc_|^_svc|^svc-|^sa_|^sa-)/
| LogonType=/(2|10)/
| table([@timestamp, ComputerName, UserName, LogonType, ClientIP])
```

**Falsos positivos:** Scripts que usan cuentas de servicio para RDP.
**Investigación:** Verificar Q005, Q010, revisar Q029 (grupos).

---

### Q130 — Cambio de configuración del EDR (tamper)
**ATT&CK:** T1562.001 · **Origen:** `RegGenericValueUpdate` / `ProcessRollup2`

```lql
#event_simpleName=RegGenericValueUpdate
| RegObjectName=/(?i)(CrowdStrike|CSFalcon|Falcon)/
| table([@timestamp, ComputerName, UserName, RegObjectName, RegValueName, RegStringValue])
```

**Falsos positivos:** Updates del agente.
**Investigación:** Aislar, verificar usuario, revisar Q052 (defender disabled), Q049 (eventlog).

---

## 🧪 Triage / Investigación (Q131–Q138)

### Q131 — Timeline completo de un host
**Origen:** `ProcessRollup2`, `FileWritten`, `NetworkConnectIP4`, `DnsRequest`, `UserLogon`

```lql
union(
  [#event_simpleName=ProcessRollup2 | select([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, ParentBaseFileName]) | rename(ImageFileName, as=evento) | rename(CommandLine, as=detalle)],
  [#event_simpleName=FileWritten | select([@timestamp, ComputerName, UserName, FileName, FilePath]) | rename(FileName, as=evento) | rename(FilePath, as=detalle)],
  [#event_simpleName=NetworkConnectIP4 | select([@timestamp, ComputerName, UserName, RemoteAddressIP4, RemotePort]) | rename(RemoteAddressIP4, as=evento) | rename(RemotePort, as=detalle)],
  [#event_simpleName=DnsRequest | select([@timestamp, ComputerName, UserName, DnsDomainName]) | rename(DnsDomainName, as=evento) | rename("dns", as=detalle)],
  [#event_simpleName=UserLogon | select([@timestamp, ComputerName, UserName, LogonType, ClientIP]) | rename(LogonType, as=evento) | rename(ClientIP, as=detalle)]
)
| ComputerName="HOSTNAME_AQUI"
| sort(@timestamp, order=asc)
```

**Uso:** Pivot principal de cualquier alerta. Reemplaza `HOSTNAME_AQUI`.

---

### Q132 — Timeline completo de un usuario
```lql
union(
  [#event_simpleName=UserLogon | select([@timestamp, UserName, ComputerName, LogonType, ClientIP]) | rename("logon", as=evento) | rename(ComputerName, as=detalle)],
  [#event_simpleName=ProcessRollup2 | select([@timestamp, UserName, ComputerName, ImageFileName, CommandLine]) | rename(ImageFileName, as=evento) | rename(CommandLine, as=detalle)],
  [#event_simpleName=UserAccountModified | select([@timestamp, UserName, GroupName, MemberName]) | rename("group_change", as=evento) | rename(GroupName, as=detalle)]
)
| UserName="usuario@dominio.com"
| sort(@timestamp, order=asc)
```

---

### Q133 — Pivot por hash (reputación)
```lql
#event_simpleName=ImageHash OR #event_simpleName=ProcessRollup2
| SHA256HashData="<HASH>"
| table([@timestamp, ComputerName, UserName, ImageFileName, FilePath, CommandLine])
| sort(@timestamp, order=asc)
```

**Uso:** Buscar ejecución de un binario malicioso en todos los hosts. Complementar con VirusTotal.

---

### Q134 — Pivot por IP (quién habló con IP maliciosa)
```lql
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="<IP_MALICIOSA>"
| groupBy([ComputerName, ImageFileName, RemotePort], function=count(as=conn), min(@timestamp, as=primero), max(@timestamp, as=ultimo))
| sort(conn, order=desc)
```

**Uso:** Alcance del compromiso. Cruzar con Q131 para cada host.

---

### Q135 — Pivot por dominio (DGA / C2)
```lql
#event_simpleName=DnsRequest
| DnsDomainName=/(?i)\.?example-c2\.com$/
| join(query={#event_simpleName=NetworkConnectIP4 | RemotePort=443}, field=ComputerName, mode=inner)
| groupBy([ComputerName], function=count(as=queries), min(@timestamp, as=primero))
| sort(queries, order=desc)
```

**Uso:** Identificar hosts que resolvieron el dominio y conectaron.

---

### Q136 — Parent chain reconstruction (árbol de procesos)
```lql
#event_simpleName=ProcessRollup2
| ComputerName="HOSTNAME_AQUI"
| filter(@timestamp > now() - 3600000)
| selfJoin(query={#event_simpleName=ProcessRollup2 | select([TargetProcessId, ImageFileName, ParentBaseFileName, CommandLine])}, field=SourceProcessId, where=[TargetProcessId, ImageFileName, ParentBaseFileName, CommandLine])
| table([@timestamp, ImageFileName, CommandLine, ParentBaseFileName, SourceProcessId, TargetProcessId])
| sort(@timestamp, order=asc)
```

**Uso:** Ver linaje completo. Si `selfJoin` no está disponible, hacer 2 pasadas con Q131.

---

### Q137 — Rare parent-child process combinations
```lql
#event_simpleName=ProcessRollup2
| bucket(span=30d, field=@timestamp, as=mes)
| groupBy([mes, ParentBaseFileName, ImageFileName], function=count(as=ejec))
| filter(ejec < 3)
| sort(ejec, order=asc)
| head(500)
```

**Uso:** Hunting de TTPs raras. Filtrar ruido de updaters conocidos.

---

### Q138 — Beaconing analysis (varianza de intervalos)
```lql
#event_simpleName=NetworkConnectIP4
| ComputerName="HOSTNAME_AQUI"
| RemoteAddressIP4!~/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/
| sort(@timestamp, order=asc)
| delta := @timestamp - lag(@timestamp)
| groupBy([RemoteAddressIP4, RemotePort], function=[avg(delta, as=mean_int), stddev(delta, as=std_int), count(as=hits)])
| filter(std_int < 30 AND hits > 10)
| sort(hits, order=desc)
```

**Uso:** Detectar C2 con jitter bajo. `std_int` pequeño = beaconing.

---

## ⚙️ Tuning / Gestión de FP (Q139–Q143)

### Q139 — Reglas con más volumen (top 50) — candidatas a tuning
```lql
#event_simpleName=DetectionSummaryEvent
| bucket(span=30d, field=@timestamp, as=periodo)
| groupBy([DetectName, SeverityName], function=count(as=detecciones))
| sort(detecciones, order=desc, limit=50)
```

**Uso:** Priorizar qué reglas necesitan exclusión/tuning.

---

### Q140 — Tasa de falsos positivos por regla
```lql
#event_simpleName=DetectionSummaryEvent
| fp := if(AlertStatus="FalsePositive", 1, 0)
| groupBy([DetectName], function=[count(as=total), sum(fp, as=fp_count)])
| fp_pct := (fp_count / total) * 100
| filter(total > 10)
| sort(fp_pct, order=desc)
```

**Uso:** Reglas con `fp_pct > 20%` requieren revisión.

---

### Q141 — Top hosts por volumen de detecciones (ruido)
```lql
#event_simpleName=DetectionSummaryEvent
| bucket(span=7d, field=@timestamp, as=semana)
| groupBy([ComputerName, semana], function=count(as=detecciones))
| filter(detecciones > 50)
| sort(detecciones, order=desc)
```

**Uso:** Hosts ruidosos → verificar si es compromiso real o baseline roto.

---

### Q142 — Detecciones por MITRE technique (cobertura)
```lql
#event_simpleName=DetectionSummaryEvent
| groupBy([Tactic, Technique], function=count(as=alertas))
| sort(alertas, order=desc)
```

**Uso:** Medir cobertura real vs MITRE ATT&CK matrix.

---

### Q143 — Reglas silenciosas (nunca dispararon en 30d)
```lql
#event_simpleName=DetectionSummaryEvent
| bucket(span=30d, field=@timestamp, as=periodo)
| groupBy([DetectName], function=count(as=alertas))
| filter(alertas = 0)
```

**Uso:** Reglas en catálogo que no disparan → verificar si parser está roto o si lógica es muy estricta.

---

## 📎 Apéndices

### A. Campos LQL más utilizados

| Campo | Descripción | Evento |
|---|---|---|
| `ComputerName` | Nombre del host | Todos |
| `UserName` | Usuario en sesión | `ProcessRollup2`, `UserLogon` |
| `ImageFileName` | Ruta del proceso | `ProcessRollup2` |
| `CommandLine` | Línea de comando completa | `ProcessRollup2` |
| `ParentBaseFileName` | Nombre del proceso padre | `ProcessRollup2` |
| `SHA256HashData` | Hash SHA256 | `ImageHash`, `ProcessRollup2` |
| `FilePath` / `FileName` | Ruta y nombre de archivo | `FileWritten` |
| `RemoteAddressIP4` / `RemotePort` | Destino de red | `NetworkConnectIP4` |
| `DnsDomainName` | Dominio consultado | `DnsRequest` |
| `RegObjectName` / `RegValueName` / `RegStringValue` | Clave/valor de registro | `Reg*` |
| `LogonType` | Tipo de logon | `UserLogon` |
| `SeverityName` | Severidad Falcon | `DetectionSummaryEvent` |
| `Tactic` / `Technique` | MITRE | `DetectionSummaryEvent` |

### B. Buenas prácticas

1. **Rango temporal:** acotar siempre (24h–30d) para performance.
2. **`head()` en hunting:** limitar pruebas a 100–500 eventos.
3. **`bucket()` para anomalías:** ventana de 1h/1d según cadencia del atacante.
4. **`match()` para lookups:** mantener CSVs de TI en `lookups/` del repo.
5. **`selfJoin`/`join`:** usar sólo cuando se requiera correlación multi-evento; costoso.
6. **`if()` sobre `case{}`:** más legible para 2–3 ramas.
7. **Validar parser:** cada `#event_simpleName` puede variar según fuente de ingesta (on-prem / cloud / Okta / Azure).

### C. Versionado y contribución

- **v1.0** — Biblioteca inicial (143 queries, cobertura ATT&CK completa).
- **Convención de IDs:** `Q###` no reutilizable; nuevas queries → `Q144+`.
- **Cada PR debe incluir:** query LQL, técnica ATT&CK, campos, FP conocidos, y ejemplo de investigación.
- **Tests:** validar queries contra dataset sintético antes de merge.

---

> ⚠️ **Disclaimer:** Estas queries son punto de partida. Deben ajustarse a tu esquema de ingesta, parsers activos y baseline de tu organización. Revisar en modo `head()` antes de producción. Las reglas de exclusión de FP deben documentarse en el repo de reglas con ticket asociado.
