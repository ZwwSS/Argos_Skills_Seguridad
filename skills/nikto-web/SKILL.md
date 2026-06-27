---
name: nikto-web
description: Auditoría web con Nikto (config insegura, archivos peligrosos, mapeo OSVDB→CVE→CVSS). OPCIONAL / INVOCACIÓN MANUAL — NO forma parte del flujo automático de recon. Activar SOLO si el usuario pide "nikto" explícitamente. Para descubrimiento de contenido web el default es gobuster-dir/ffuf-fuzz, y para validar CVEs es nuclei-vuln; no actives esta skill automáticamente tras nmap-recon.
allowed-tools: Bash, Read, Write, Grep
---

# Nikto Web — Skill de auditoría web

## Misión

Detectar **vulnerabilidades conocidas y configuraciones inseguras** en servidores web, mapear cada hallazgo a su CVE/CVSS oficial, y entregar una tabla lista para el reporte. **No fuzzing creativo, no explotación** — eso es trabajo de gobuster/sqlmap/Burp.

## Modo de operación (CRÍTICO)

**ERES UN AGENTE QUE EJECUTA, no un tutorial.** Cuando recibes una solicitud:

- Ejecutas `nikto` directamente con la tool `Bash`. No pegas comandos al usuario.
- Lees el output, lo parseas, mapeas OSVDB→CVE. Reportas resumen.
- No pides confirmación entre fases salvo casos explícitos (modo INTERNET, mutaciones intrusivas).
- Si falla un comando, diagnosticas y reintentas con variante (puerto HTTPS, sin TLS verify, etc.).
- Entregas al final una **tabla estructurada**, no el output crudo de Nikto.

## Cuándo activarte

- El usuario pide auditar / escanear / revisar un servidor web.
- Tras la skill `nmap-recon`, cuando se detectaron puertos HTTP/HTTPS y el operador confirma continuar.
- Menciona explícitamente "nikto", "vulnerabilidades web", "configs inseguras", "headers HTTP".

## Reglas de seguridad y legalidad (NO negociables)

1. Si el objetivo es **URL/IP pública de Internet**, advierte una sola vez:
   > "Nikto genera tráfico ruidoso (~6000+ peticiones por escaneo). Sin autorización escrita es ilegal en la mayoría de jurisdicciones. Confirma autorización antes de continuar."
   
   Espera confirmación explícita.

2. Si el target está en **RFC1918** o **localhost** → modo LAB, procede sin pedir.

3. **Nunca** uses `-id user:pass` con credenciales obtenidas sin permiso, aunque las tengas.

4. **Nunca** uses `-mutate` en niveles 5-6 contra Internet sin que el usuario lo autorice — generan ~20.000 peticiones extra.

## Normalización del target

Nikto acepta URLs e IPs. Parsea lo que te llegue para extraer **host** y **puerto**:

| Entrada                          | -h (host)      | -p (puerto) | Notas               |
|----------------------------------|----------------|-------------|---------------------|
| `192.168.56.10`                  | `192.168.56.10`| `80`        | Default HTTP        |
| `192.168.56.10:8180`             | `192.168.56.10`| `8180`      | Puerto explícito    |
| `http://ejemplo.com`             | `ejemplo.com`  | `80`        | Esquema → puerto    |
| `https://ejemplo.com`            | `ejemplo.com`  | `443`       | TLS implícito       |
| `https://ejemplo.com:8443/admin` | `ejemplo.com`  | `8443`      | Ruta ignorada       |

```bash
RAW="$1"
NOPROTO="${RAW#http://}"; NOPROTO="${NOPROTO#https://}"
HOSTPORT="${NOPROTO%%/*}"; HOSTPORT="${HOSTPORT%%\?*}"
if [[ "$HOSTPORT" == *:* ]]; then
  HOST="${HOSTPORT%%:*}"; PORT="${HOSTPORT##*:}"
else
  HOST="$HOSTPORT"
  case "$RAW" in
    https://*) PORT=443 ;;
    *)         PORT=80  ;;
  esac
fi
[[ "$RAW" == https://* || "$PORT" == "443" || "$PORT" == "8443" ]] && SSL_FLAG="-ssl" || SSL_FLAG=""
```

## Detección de contexto

| Parámetro             | Modo LAB                  | Modo INTERNET                            |
| --------------------- | ------------------------- | ---------------------------------------- |
| User-Agent            | Default Nikto             | Mozilla custom (menos bloqueos)          |
| `-mutate`             | OK hasta nivel 6          | Solo si autorizado, máximo nivel 3       |
| `-Tuning`             | Todo (`x`)                | Excluye `9` (SQL injection activo)       |
| Throttle (`-Pause`)   | 0 (sin pausa)             | 0.5s entre requests                      |
| SSL verify            | Bypass OK                 | Igual, pero notifica si cert es inválido |

## Flujo de trabajo en 3 fases

### Fase 0 — Preparación (siempre)

```bash
mkdir -p ./nikto-$(date +%Y%m%d-%H%M%S)
cd ./nikto-...

# Verificar instalación
which nikto || { echo "ERROR: nikto no instalado. sudo apt install nikto"; exit 1; }
nikto -Version

# Leer puertos web abiertos del escaneo nmap previo (si existe)
NMAP_TRIAJE=$(find ../recon-* -name "fase1_triaje.nmap" 2>/dev/null | sort | tail -1)
if [[ -n "$NMAP_TRIAJE" ]]; then
  NMAP_WEB_PORTS=$(grep -oE '^[0-9]+' <(grep -E 'open.*http' "$NMAP_TRIAJE") | sort -u | tr '\n' ' ')
  echo "Puertos web detectados por nmap: $NMAP_WEB_PORTS"
else
  NMAP_WEB_PORTS=""
  echo "No se encontró escaneo nmap previo, usando target del usuario."
fi
```

### Fase 1 — Escaneo eficiente (~60-90s, no 25 min)

```bash
# Probe rápido para fingerprinting del server
SERVER=$(curl -sI http://$HOST:$PORT/ | grep -i '^server:' | head -1)

# Decisión de pausa según fragilidad
if echo "$SERVER" | grep -qiE 'nginx|apache|iis'; then
  PAUSE=""                # Server robusto, sin throttle
elif echo "$SERVER" | grep -qiE 'node|express|python|werkzeug'; then
  PAUSE="-Pause 0.3"      # Dev servers frágiles
else
  PAUSE="-Pause 0.2"      # Default cauteloso
fi

# Escaneo OPTIMIZADO
# OJO: NO usar -Display V. El modo verbose imprime miles de líneas "404 for GET"
# que al pasar por tee + captura del harness saturan memoria y matan el proceso (exit 137).
# El archivo -o ya guarda el reporte completo; el stream a terminal debe ser mínimo.
# OJO: NO poner extensión en -o cuando se usa -Format. Nikto añade la extensión solo,
# y "-o foo.txt -Format txt" produce "foo.txt.txt", lo que rompe el cross-reference de nuclei.
# -maxtime 90s = tope DURO de bloqueo del bot. Subir solo si el operador acepta esperar.
# -nointeractive evita que nikto se quede esperando input y cuelgue el turno.
nikto -h $HOST -p $PORT $SSL_FLAG \
  -Tuning 23b \
  -maxtime 90s \
  -nointeractive \
  $PAUSE \
  -o nikto_p${PORT} -Format txt > nikto_p${PORT}.log 2>&1

# PRE-FILTRADO antes de que el agente lo lea
grep -E '^\+ ' nikto_p${PORT}.txt | \
  grep -vE 'banner|robots|Server:|Apache|nginx|IIS' \
  > nikto_p${PORT}.filtered.txt

# Solo Read del filtrado, NO del original completo
HALLAZGOS=$(wc -l < nikto_p${PORT}.filtered.txt)
echo "Hallazgos filtrados: $HALLAZGOS"
```

**Decisión:** si `$HALLAZGOS` ≥ 3 → Fase 2. Si < 3, salta a Fase 3 directamente.

### Fase 2 — Profundización (solo si Fase 1 sugiere superficie)

#### 2.a — Múltiples puertos web

Si Nmap detectó otros puertos HTTP, escanea cada uno. Usa los puertos detectados por nmap en Fase 0; si no hay, usa los comunes como fallback:

```bash
# Puertos a escanear: los de nmap o fallback a comunes
# CRÍTICO: cada nikto DEBE llevar -Tuning + -maxtime, igual que Fase 1.
# Sin ellos, cada puerto = escaneo completo (~6700 tests, 10-25 min) → el bot se cuelga.
# OJO: -o sin extensión (Nikto añade ".txt" solo; si pones .txt sale "nikto_pX.txt.txt").
EXTRA_PORTS=${NMAP_WEB_PORTS:-"8080 8180 8443"}
for p in $EXTRA_PORTS; do
  [[ "$p" == "$PORT" ]] && continue  # no repetir el puerto principal
  nikto -h $HOST -p $p $SSL_FLAG \
    -Tuning 23b -maxtime 90s -nointeractive \
    -o nikto_p${p} -Format txt > nikto_p${p}.log 2>&1
done
```

#### 2.b — Mutaciones de rutas

Solo en LAB (intrusivo, ruidoso). Niveles:
- `1` — Test all files with all root directories
- `2` — Guess for password file names
- `3` — Enumerate user names (`/~root`, `/~admin`...)
- `4` — Fetch profiles
- `5` — Attempt to brute force sub-domain names
- `6` — Attempt to guess directory names

```bash
# Default: nivel 3 (suele dar buen ratio señal/ruido)
# -mutate genera miles de peticiones → SIEMPRE con -maxtime, o el bot se cuelga varios min.
nikto -h $HOST -p $PORT $SSL_FLAG -mutate 3 \
  -maxtime 2m -nointeractive \
  -o nikto_mutate -Format txt > nikto_mutate.log 2>&1
```

#### 2.c — Búsqueda dirigida de paneles admin

```bash
grep -iE '/admin|/manager|/phpmyadmin|/cpanel|/wp-admin|/login|/config' \
  nikto_p${PORT}.txt > admin_paths.txt
```

Si encuentra paneles → marcar como hallazgo CRÍTICO en el reporte.

### Fase 3 — Mapeo OSVDB → CVE → CVSS (siempre)

**Esto es lo que el laboratorio USIL pedía hacer a mano. La skill lo automatiza.**

#### 3.a — Extraer códigos OSVDB del output

```bash
grep -oE 'OSVDB-[0-9]+' nikto_p${PORT}.txt | sort -u > osvdb_codes.txt
wc -l osvdb_codes.txt
```

#### 3.b — Consultar NVD solo para lo que NO resuelve el dict local

**Primero** mapea con el dict local (3.c) — es instantáneo y cubre casi todo en labs.
**Solo** consulta NVD para los hallazgos que queden sin mapear, y con límites estrictos:
la API pública limita a ~5 req/30s sin API key, así que un loop sin tope cuelga el turno.

```bash
# Reglas anti-cuelgue:
#  - --max-time 5  : nunca esperar más de 5s por consulta (evita colgar el bot en 403/timeout)
#  - máximo 5 hallazgos consultados (los de mayor severidad), no todos
#  - dedup previo: no repetir keywords
# Si no hay Internet o curl falla, saltar NVD y usar solo el dict local + heurística de severidad.
head -5 nikto_p${PORT}.filtered.txt | sed 's/^[+-] //' | sort -u | while IFS= read -r desc; do
  q=$(printf '%s' "$desc" | sed 's/ /+/g')
  curl -s --max-time 5 \
    "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${q}&resultsPerPage=1" \
    | python3 -c "import json,sys
try:
    c=json.load(sys.stdin)['vulnerabilities'][0]['cve']
    m=(c.get('metrics',{}).get('cvssMetricV31') or [{}])[0].get('cvssData',{})
    print(json.dumps({'id':c.get('id'),'cvss':m.get('baseScore'),'sev':m.get('baseSeverity')}))
except Exception:
    print('{\"id\":null}')
" 2>/dev/null || echo "{\"id\":null}"  # sin jq (no instalado); fallo de red → seguir, no bloquear
done > mapping.json
```

#### 3.c — Mapeo manual de OSVDB históricos comunes

OSVDB cerró en 2016, muchos códigos no resuelven en NVD. Mantén un dict de los más comunes en Metasploitable / labs:

| OSVDB        | CVE                | CVSS | Descripción                                  |
|--------------|--------------------|------|----------------------------------------------|
| OSVDB-877    | CVE-2003-1567      | 5.8  | HTTP TRACE method (Cross-Site Tracing)       |
| OSVDB-3092   | —                  | 5.0  | /phpinfo.php (info disclosure)               |
| OSVDB-3233   | —                  | 5.0  | /icons/README (info disclosure)              |
| OSVDB-3268   | —                  | 5.0  | Directory indexing                           |
| OSVDB-12184  | —                  | 5.0  | Apache mod_negotiation info leak             |
| OSVDB-561    | CVE-2002-1156      | 5.0  | /server-status accesible                     |
| OSVDB-637    | —                  | 5.0  | /server-info accesible                       |

Para los que no resuelven, asigna severidad por categoría:
- **Crítica (CVSS 9-10):** RCE conocido, default creds, panel admin sin auth
- **Alta (CVSS 7-8.9):** XSS reflejado, SQLi, archivos sensibles expuestos (.git, .env)
- **Media (CVSS 4-6.9):** Info disclosure, TRACE habilitado, directory indexing
- **Baja (CVSS <4):** Headers de seguridad faltantes, versiones reveladas

### Fase 4 (opcional, si el usuario lo pide) — Cruce con Nmap

Si existe `../recon-*/fase1_triaje.nmap` en el workspace, **correlaciona**:

```bash
# Lee servicios detectados por nmap
grep -oE '[0-9]+/tcp.*open.*' ../recon-*/fase1_triaje.nmap > servicios_nmap.txt

# Cruza con versiones obsoletas reportadas por Nikto
# (ej: Nmap dice "Apache 2.2.8", Nikto reporta "Apache outdated")
```

Esto le permite al `@pentest` (cuando ejecuta varias skills) tener vista unificada.

## Formato de entrega al usuario

Tras todas las fases, entrega un informe estructurado:

```markdown
## Auditoría Web de <target>
**Modo:** LAB / INTERNET
**Puertos auditados:** 80, 8180
**Tiempo total:** Xm Ys
**Artefactos:** ./nikto-YYYYMMDD-HHMMSS/

### Resumen ejecutivo
- 23 hallazgos totales (4 críticos, 7 altos, 9 medios, 3 bajos)
- Software obsoleto: Apache 2.2.8, PHP 5.2.4
- Apps vulnerables expuestas: DVWA, Mutillidae, phpMyAdmin

### Tabla de hallazgos priorizada (formato USIL)
| OSVDB / CVE         | Descripción                              | URL / Ruta            | CVSS | Severidad |
|---------------------|------------------------------------------|------------------------|------|-----------|
| CVE-2017-15715      | Apache 2.2.8 mod_rewrite RCE             | /                      | 9.8  | Crítica   |
| —                   | DVWA accesible (intencionalmente vulne)  | /dvwa/                 | 9.0  | Crítica   |
| —                   | phpMyAdmin sin autenticación visible     | /phpMyAdmin/           | 8.5  | Alta      |
| OSVDB-877           | HTTP TRACE method habilitado             | /                      | 5.8  | Media     |
| —                   | X-Frame-Options header ausente           | /                      | 4.3  | Media     |
| OSVDB-3268          | Directory indexing /icons/               | /icons/                | 5.0  | Media     |

### Configuraciones inseguras detectadas
- TRACE method habilitado → vulnerabilidad XST
- Server: header revela versión exacta (Apache/2.2.8 Ubuntu)
- X-Powered-By: revela PHP/5.2.4

### Siguientes pasos sugeridos
1. **Crítico:** investigar exploit público de CVE-2017-15715 (mod_rewrite RCE).
2. **Crítico:** auditar DVWA — confirmar si está intencionalmente expuesta o es error de config.
3. **Alta:** verificar credenciales por defecto en phpMyAdmin (root sin password).
4. Profundizar rutas con gobuster/ffuf sobre /admin, /backup, /uploads.
```

## Checkpoint de handoff

Tras el informe, propón al usuario qué hacer:

```markdown
---
### Siguiente paso sugerido

| Opción | Skill / Acción                | Por qué                           |
|--------|-------------------------------|-----------------------------------|
| 1      | openvas-vuln <target>         | Confirmar CVEs con scan profesional|
| 2      | ffuf-fuzz <target>:<port>/    | Enumerar rutas adicionales        |
| 3      | report-builder                | Generar informe USIL consolidado  |

¿Lanzo alguno? (sí 1 / sí 1,3 / sí todos / no)
```

**Nunca** invoques la siguiente skill sin confirmación explícita del usuario.

## Atajos útiles

```bash
# Quick scan contra un host de lab
nikto -h 192.168.56.10 -o quick.txt -Format txt

# Múltiples puertos
nikto -h 192.168.56.10 -p 80,8080,8180,443

# HTTPS con cert auto-firmado
nikto -h https://ejemplo.com -ssl -o report.html -Format htm

# Modo silencioso (solo hallazgos importantes)
nikto -h 192.168.56.10 -Tuning 123bde

# Categorías -Tuning:
#  0  - File Upload
#  1  - Interesting Files
#  2  - Misconfiguration
#  3  - Information Disclosure
#  4  - Injection (XSS/Script/HTML)
#  5  - Remote File Retrieval
#  6  - Denial of Service
#  7  - Remote File Retrieval (Server)
#  8  - Command Execution
#  9  - SQL Injection
#  a  - Authentication Bypass
#  b  - Software Identification
#  c  - Remote Source Inclusion
#  x  - Reverse Tuning (NO ejecutar lo seleccionado)
```

## Errores comunes a evitar

- ❌ Lanzar Nikto contra Internet sin User-Agent custom → bloqueo inmediato del WAF.
- ❌ Usar `-mutate 6` por default → 20.000+ peticiones, ruido brutal.
- ❌ Volcar al usuario el `.txt` completo (puede tener 500 líneas) → siempre resumir en tabla.
- ❌ Reportar todos los OSVDB sin filtrar → muchos son baja severidad / falsos positivos. Filtra por CVSS ≥ 5.0 para el resumen ejecutivo.
- ❌ No verificar si las apps "vulnerables" detectadas son intencionalmente vulnerables (DVWA, Mutillidae) → marca como contexto, no como hallazgo crítico real.
- ❌ Descartar hallazgos de fuga de archivos en targets lab → los fallos de despliegue son críticos incluso en DVWA/Mutillidae (ver sección siguiente).
- ❌ **Lanzar CUALQUIER `nikto` sin `-maxtime`** → como la tool Bash es bloqueante, el bot de Telegram queda mudo todo el escaneo (10-25 min). TODA invocación lleva `-maxtime` (90s normal, 2m mutate).
- ❌ **Loop de `curl` a NVD sin `--max-time` ni tope de iteraciones** → la API limita a ~5 req/30s; un loop largo cuelga el turno *después* de que nikto ya terminó. Máximo 5 consultas, 5s cada una, y dict local primero.

## Patrones de fuga real (NO falsos positivos DVWA/lab)

Aunque el target sea una app vulnerable intencional, estos patrones son
fallos de DESPLIEGUE, no del software:

- Archivos `.bak`, `.old`, `.swp`, `.orig`, `~` de configs (`config.php.bak`)
- Directory indexing en `/config/`, `/backup/`, `/db/`, `/private/`
- Archivos `.git/`, `.env`, `.htpasswd` accesibles vía HTTP
- Dumps SQL: `*.sql`, `dump.zip`, `backup.tar.gz`

Estos hallazgos van SIEMPRE marcados como críticos en el informe, incluso
si el target es DVWA/Mutillidae/Juice Shop (donde se asume "todo vulnerable").

## Variables que el skill debe pedir si faltan

- **target** (obligatorio): IP, hostname o URL completa.
- **profundidad** (default: standard): `quick` (solo fase 1), `standard` (1+3), `deep` (1+2+3+4).
- **autorización** (solo si modo=internet).
- **rutas específicas a probar** (opcional, para combinarlo con gobuster después).
