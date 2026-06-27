---
name: nuclei-vuln
description: Detección y validación de CVEs con Nuclei en 3 fases (triaje crítico/alto → profundización → cross-reference con Nikto/Nmap). Envía payloads reales para CONFIRMAR cada CVE (no inferencia por versión). Output JSON pre-filtrado a CSV consumible para minimizar tokens. Adapta intensidad según LAB o INTERNET. Cada invocación va acotada con `timeout 150s` para no morir por el watchdog de 180s del Gateway. Activar cuando el usuario pida "nuclei", "valida CVE", "confirma vulnerabilidades", "escanea con templates", o tras nikto-web/nmap-recon para validar hallazgos sospechosos.
allowed-tools: Bash, Read, Write, Grep
---

# Nuclei Vuln — Skill de validación de CVEs

## Misión

**Confirmar con payload real** vulnerabilidades específicas en el target. A diferencia de:
- **Nikto** (detección por versión → alta tasa de falsos positivos)
- **Nmap NSE** (scripts genéricos, no todos prueban realmente)

Nuclei envía la **petición exacta del exploit** y verifica la respuesta. Cada hallazgo viene con prueba reproducible. Resultado: lista de CVEs con alta confianza de explotabilidad, lista para el reporte.

## Modo de operación (CRÍTICO)

**ERES UN AGENTE QUE EJECUTA, no un tutorial.**

- Ejecutas `nuclei` directamente con `Bash`. No describes comandos.
- **Pre-filtras con `python3` ANTES de leer** (jq NO está instalado) — nunca leas el `.jsonl` crudo.
- Si un comando falla, diagnosticas y reintentas con variante.
- Pides confirmación solo en checkpoints definidos (modo INTERNET, paso a Fase 2 con muchos hallazgos).
- Entregas tabla final concisa, no el JSON crudo.

## Cuándo activarte

- El usuario pide `nuclei`, "valida CVE", "confirma vulns".
- Tras `nikto-web` cuando hay versiones obsoletas con CVEs mencionados pero no probados.
- Tras `nmap-recon` cuando hay servicios identificados con versión obsoleta.
- Como segunda opinión cuando Nikto reportó hallazgos con asterisco / sin confirmar.

## Reglas de seguridad y legalidad

1. **Modo INTERNET** → advertencia única:
   > "Nuclei envía payloads de exploit reales (no solo banners). Algunos templates son intrusivos. Sin autorización escrita es ilegal en la mayoría de jurisdicciones. Confirma autorización antes de continuar."
   
   Espera confirmación explícita.

2. **Modo LAB** (RFC1918 / loopback) → procede sin pedir.

3. **NUNCA** uses tags `-tags fuzzing,dast` contra Internet sin autorización explícita (mandan payloads activos a parámetros).

4. **NUNCA** ejecutes templates con tag `dos` sin pedirlo: pueden colgar el servicio.

## Normalización del target

Nuclei acepta URLs completas e IPs:

| Entrada                          | Comando -u                          |
|----------------------------------|-------------------------------------|
| `192.168.56.10`                  | `-u http://192.168.56.10`           |
| `192.168.56.10:8080`             | `-u http://192.168.56.10:8080`      |
| `http://ejemplo.com`             | `-u http://ejemplo.com`             |
| `https://ejemplo.com:8443/admin` | `-u https://ejemplo.com:8443/admin` |

Si el usuario solo da una IP sin esquema, prueba primero HTTP. Si Nikto/Nmap previos detectaron HTTPS, usa HTTPS.

Para múltiples targets: `-l targets.txt` (un target por línea).

## Detección de contexto

| Parámetro             | Modo LAB              | Modo INTERNET                |
| --------------------- | --------------------- | ---------------------------- |
| Severities default    | critical,high,medium  | critical,high (solo)         |
| Tags                  | Cualquiera            | Excluye `fuzz,dast,dos`      |
| Rate-limit            | `-rate-limit 150`     | `-rate-limit 50`             |
| Bulk size             | `-bs 25`              | `-bs 10`                     |
| Timeout por request   | `-timeout 5`          | `-timeout 10`                |
| **Cap de reloj**      | **`timeout 150s` SIEMPRE** | **`timeout 150s` SIEMPRE** |
| Concurrencia (`-c`)   | `-c 25`               | `-c 25`                      |
| Max host errors       | `-mhe 25`             | `-mhe 25`                    |

**Target frágil (Node/Express tipo Juice Shop, apps que segfaultean):** baja a `-c 10 -rate-limit 30 -bs 10`. Detéctalo por el banner/headers de nmap-recon o nikto previos (Express, Node, `X-Powered-By`).

> ⚠️ **GOTCHA de `-mhe` verificado en vivo (DVWA, 2026-06-22): nuclei SUBE `-mhe` hasta `-c` si lo pones menor.** Con `-c 25 -mhe 5` nuclei imprime `Adjusting max-host-error to the concurrency value: 25` → tu `-mhe 5` se ignora. Para que `-mhe` REALMENTE muerda (abandonar rápido un host que se cuelga), **baja también `-c`**: p.ej. `-c 10 -mhe 10`. Por eso el default usa `-mhe 25` (= `-c`, sin sorpresa). `-mhe` bajo NO acelera por sí solo si `-c` sigue alto.

## ⏱️ Watchdog de 180s — ACOTAR SIEMPRE (regla dura)

El Gateway corre esta skill vía el runner `claude-cli`, que **mata la corrida si el agente no emite salida durante 180s** (`FailoverError: CLI produced no output for 180s and was terminated`). Una sola llamada `Bash` a `nuclei` que tarde >180s bloquea al agente sin emitir tokens → **muere la corrida ENTERA** (pierdes la sesión, no solo el escaneo).

⚠️ **OJO — nuclei NO escribe el `.jsonl` incrementalmente: vuelca al cerrar.** Verificado: si `timeout` corta nuclei (SIGTERM o SIGINT), muere antes de volcar y el `-o` **queda vacío o ni se crea**. Por tanto un escaneo cortado (exit 124) **NO deja resultados aprovechables**. El `timeout` NO sirve para "rescatar parciales" — sirve para que el **agente siga vivo** (devuelve el control en vez de morir por el watchdog) y pueda reaccionar acotando. Reglas innegociables:

1. **Envuelve CADA invocación de nuclei en `timeout 150s`** (30s de margen bajo los 180s). Si nuclei no termina, `timeout` lo corta con **exit 124** y el agente recupera el control SIN morir — pero ese escaneo no produjo nada.
2. **El objetivo es que CADA llamada TERMINE (exit 0) dentro del cap.** No planifiques "que se corte y uso lo parcial" (no hay parcial). Si una llamada da 124, su alcance era demasiado amplio → **pártela**.
3. **Una INVOCACIÓN de nuclei = una llamada `Bash`.** Nunca encadenes dos `nuclei` (ni un bucle de varios) en un solo `Bash`: el cap es por proceso, pero el watchdog mide el silencio del agente, y N×150s en un mismo `Bash` lo supera. Entre invocaciones el agente lee/filtra/emite, lo que resetea la ventana de 180s. (La Fase 1 troceada por tecnología es justo esto: varios `nuclei`, cada uno en su propia llamada `Bash`.)
4. **Troceo por tags ante un 124:** si Fase 1 devuelve 124, NO la repitas igual — pártela por tecnología (`-tags apache`, luego `-tags php`, etc.) o por severidad, cada trozo en su propio `timeout 150s`, hasta que cada uno termine en exit 0.
5. **Prefiere acotar el ALCANCE a bajar el rate-limit.** Bajar `-rate-limit` hace el escaneo MÁS lento → más probable que se corte. Para terminar a tiempo: tags acotados + `-c 25` + `-mhe 25` (abandona hosts muertos rápido). Rate-limit bajo solo para targets frágiles.
6. **Maneja el exit 124 explícitamente:** di al usuario que la fase se cortó por el cap (sin resultados) y relánzala con alcance más estrecho. NUNCA presentes un escaneo cortado como completo ni inventes hallazgos que no quedaron en el `.jsonl`.

```bash
# Patrón obligatorio (cap de reloj + bail rápido + stats periódicos)
timeout 150s nuclei -u "$TARGET" \
  -severity critical,high -include-tags cve \
  -rate-limit 150 -c 25 -bs 25 -timeout 5 -mhe 25 \
  -jsonl -o results_fase1.jsonl -stats -si 15 -silent
RC=$?   # 0 = terminó (jsonl completo y válido) · 124 = cortado por el cap (SIN resultados → acota y relanza)
[[ $RC -eq 124 ]] && echo "AVISO: Fase 1 cortada por el cap de 150s SIN resultados. Acota por tags y relanza."
```

## Flujo de trabajo en 3 fases

### Fase 0 — Preparación

```bash
# Workspace
mkdir -p ./nuclei-$(date +%Y%m%d-%H%M%S)
cd ./nuclei-...

# Verificar instalación
which nuclei || { 
  echo "ERROR: nuclei no instalado."
  echo "Instala con: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  echo "   o: sudo apt install nuclei"
  exit 1
}
nuclei -version 2>&1 | head -3

# Actualizar templates (solo primera vez o si >7 días desde última sync)
TEMPLATES_DIR="${HOME}/.local/nuclei-templates"
if [[ ! -d "$TEMPLATES_DIR" ]] || [[ $(find "$TEMPLATES_DIR" -maxdepth 0 -mtime +7) ]]; then
  echo "Actualizando templates..."
  nuclei -ut -silent 2>&1 | tail -3
fi
```

### Fase 1 — Triaje CVE TROCEADO por tecnología (critical + high)

El barrido `-include-tags cve` completo (miles de templates) roza o supera el cap de 150s. En vez de una pasada amplia, **detecta el stack y lanza un nuclei ACOTADO por cada tecnología**, así cada chunk termina holgado y el target solo recibe los templates que le aplican.

> 🚫 **REGLA DURA — un chunk = UNA llamada `Bash`.** NO metas los chunks en un bucle de un solo `Bash`: el cap de 150s es POR `nuclei`, pero el watchdog mide el silencio del AGENTE. 3 chunks × ~120s en un mismo `Bash` = 360s sin que el agente emita → muere por watchdog. Corre cada `nuclei` en su propia llamada `Bash`, leyendo/emitiendo entre una y otra (eso resetea la ventana de 180s).

**Paso 1a — Detección de stack (una llamada `Bash`, cap propio).** Identifica qué corre el target:

```bash
timeout 90s nuclei -u $TARGET -tags tech \
  -rate-limit 150 -c 25 -mhe 25 \
  -jsonl -o f1_techdetect.jsonl -silent -stats -si 15
```

**Paso 1b — Derivar las etiquetas de tecnología.** Combina la detección de nuclei con los productos que nombró nmap (`-sV`) / nikto, y **filtra contra una whitelist de tags reales de nuclei** — así el nombre de producto de nmap (la fuente fiable) entra y la basura de los fingerprints (`google-font-api`, `wappalyzer`…) se descarta. ⚠️ **Sin `jq`** (no está instalado en esta Kali): se parsea el JSONL con `python3`.

```bash
{
  # tech-detect de nuclei (JSONL parseado SIN jq)
  python3 -c "import json
for l in open('f1_techdetect.jsonl'):
    l=l.strip()
    if not l: continue
    try: o=json.loads(l)
    except: continue
    print(o.get('template-id') or ''); print(o.get('matcher-name') or ''); print((o.get('info') or {}).get('name') or '')
" 2>/dev/null
  # productos que nombraron nmap (-sV) y nikto previos
  find . .. -maxdepth 2 \( -name 'fase1*.nmap' -o -name 'nikto_*.txt' \) 2>/dev/null -exec cat {} \;
} | grep -oiwE 'apache|httpd|nginx|tomcat|iis|php|wordpress|drupal|joomla|jira|jenkins|gitlab|gitea|grafana|kibana|elasticsearch|solr|openssh|ssh|proftpd|vsftpd|mysql|mssql|postgresql|postgres|mongodb|redis|express|node|nodejs|jboss|weblogic|struts|spring|springboot|laravel|magento|confluence|zabbix|prometheus|phpmyadmin|coldfusion|citrix|fortinet|vmware|samba|rdp' \
  | tr 'A-Z' 'a-z' | sort -u > f1_techs.txt
echo "Tecnologías candidatas (tags válidos):"; cat f1_techs.txt
[[ ! -s f1_techs.txt ]] && echo "Sin tecnologías reconocidas → salta directo al Paso 1d (red de seguridad critical-cve)."
```

> La whitelist es un punto de partida; amplíala con el producto que veas en nmap si no está. Un tag que no exista en nuclei corre 0 templates (inocuo), pero la whitelist evita lanzar cientos de chunks-basura.

**Paso 1c — Un nuclei CVE por tecnología, CADA UNO EN SU PROPIA llamada `Bash`.** Plantilla por chunk (sustituye `$TAG`):

```bash
# >>> UNA llamada Bash por tag. Repite cambiando $TAG; NO lo metas en un while/for. <<<
TAG=apache   # ← una tecnología de f1_techs.txt
timeout 150s nuclei -u $TARGET -tags "$TAG" -severity critical,high \
  -exclude-tags oast,intrusive,dos -no-interactsh \
  -rate-limit 150 -c 25 -bs 25 -timeout 5 -mhe 25 \
  -jsonl -o "f1_${TAG}.jsonl" -silent -stats -si 15
RC=$?   # 0 = completa · 124 = cortada (ver escalada abajo)
[[ $RC -eq 124 ]] && echo "AVISO: tag '$TAG' cortado por el cap."
```

> **`-exclude-tags oast,intrusive,dos -no-interactsh` en LAB:** higiene recomendada (los templates OAST/interactsh esperan un callback out-of-band que en un LAB sin internet nunca llega), pero **NO basta para que un tag-paraguas quepa en el cap** (verificado: `-tags apache -severity critical` se corta a 150s incluso con esto y con `-c 10 -mhe 10`).
>
> ⚠️ **Verdad incómoda (DVWA, 2026-06-22): los tags-paraguas NO caben en el cap.** `apache` agrupa **~141 templates** de Struts/Solr/OFBiz/Log4j (no solo httpd) y algunos disparan decenas de requests → `-tags apache` se corta a 150s pase lo que pase. Un template SUELTO corre en ~0.3s; el problema es la AMPLITUD del tag, no el target (DVWA responde en 5ms). **Escalada ante un 124 (en orden):**
> 1. Baja a `-severity critical` solo (luego `high` aparte). Para tags estrechos suele bastar.
> 2. Si el tag es paraguas y sigue cortándose, **NO insistas con `-tags`** → apunta a **CVE-IDs concretos** del producto+versión que nikto/nmap/searchsploit ya señalaron: `-id CVE-2021-41773,CVE-2019-0211,...`. Es lo que nuclei hace mejor (confirmar CVEs puntuales) y cabe de sobra en el cap.
> 3. **Alternativa que evita el cap por completo:** corre el escaneo amplio en **background** y **pollea** su progreso emitiendo tokens cada ~30s (esto alimenta el watchdog sin trocear y obtiene resultados COMPLETOS). Es la táctica que el propio agente tiende a usar; para tags-paraguas suele ser mejor que pelear con el cap en foreground.

**Paso 1d — Red de seguridad: CVEs CRÍTICOS no atados a una tecnología detectada** (set menor que critical+high, su propia llamada `Bash`):

```bash
timeout 150s nuclei -u $TARGET -severity critical -include-tags cve \
  -exclude-tags oast,intrusive,dos -no-interactsh \
  -rate-limit 150 -c 25 -bs 25 -timeout 5 -mhe 25 \
  -jsonl -o f1_critical.jsonl -silent -stats -si 15
RC=$?
[[ $RC -eq 124 ]] && echo "AVISO: barrido critical-cve cortado; el target aplica a demasiados templates. Apóyate solo en los chunks por tecnología."
```

**Paso 1e — Consolidar todos los chunks en `results_fase1.jsonl`** (una llamada `Bash`; solo concatena los que existan, y deduplica):

```bash
: > results_fase1.jsonl
for f in f1_*.jsonl; do
  [[ "$f" == "f1_techdetect.jsonl" ]] && continue   # detección, no es hallazgo CVE
  [[ -s "$f" ]] && cat "$f" >> results_fase1.jsonl
done
sort -u results_fase1.jsonl -o results_fase1.jsonl
echo "Fase 1 troceada: $(wc -l < results_fase1.jsonl) hallazgos (deduplicados de $(ls f1_*.jsonl 2>/dev/null | grep -vc techdetect) chunks)"
```

> El `for` del Paso 1e SÍ puede ir en un solo `Bash`: solo concatena archivos (instantáneo), no lanza nuclei.

**Pre-filtrado obligatorio antes de que el agente lo lea** (solo si `RC == 0` y el `.jsonl` existe; si fue 124, NO hay archivo → acota y relanza primero):

```bash
# Guarda: sin jsonl no hay nada que filtrar
[[ ! -s results_fase1.jsonl ]] && { echo "Sin results_fase1.jsonl (cortado o 0 hallazgos). No pre-filtrar."; }
# Tabla CSV mínima (SIN jq — no está instalado; usa python3): severidad, CVE, CVSS, nombre, URL
python3 -c "import json,csv,sys
w=csv.writer(sys.stdout, quoting=csv.QUOTE_ALL)
for l in open('results_fase1.jsonl'):
    l=l.strip()
    if not l: continue
    try: o=json.loads(l)
    except: continue
    info=o.get('info') or {}; cl=info.get('classification') or {}
    ids=cl.get('cve-id') or []; cve=ids[0] if ids else 'N/A'
    cvss=cl.get('cvss-score'); cvss='N/A' if cvss is None else cvss
    w.writerow([info.get('severity') or '', cve, cvss, info.get('name') or '', o.get('matched-at') or ''])
" > hallazgos_fase1.csv

# Conteos
TOTAL=$(wc -l < hallazgos_fase1.csv)
CRIT=$(grep -c '^"critical"' hallazgos_fase1.csv || echo 0)
HIGH=$(grep -c '^"high"' hallazgos_fase1.csv || echo 0)
echo "Fase 1: $TOTAL hallazgos ($CRIT críticos, $HIGH altos)"
```

**Decisión automática:**
- Si `$TOTAL == 0` → reporta "Sin CVEs críticos/altos detectados" y pregunta si quiere Fase 2 (incluye medios) o cerrar.
- Si `$TOTAL` entre 1-10 → continúa a Fase 2 automáticamente para enriquecer.
- Si `$TOTAL > 10` → pregunta al usuario: *"Fase 1 ya tiene N hallazgos. ¿Continuar con Fase 2 (medium) o pasar a Fase 3 (cross-reference)?"*

### Fase 2 — Profundización (medium + misconfig)

Solo si tiene sentido tras Fase 1. Añade severidad media y categorías que no son CVEs estrictos pero sí relevantes (misconfig, exposure).

```bash
timeout 150s nuclei -u $TARGET \
  -severity medium \
  -tags cve,misconfig,exposure,default-login \
  -exclude-tags fuzz,dos,dast \
  -rate-limit 150 -c 25 -bs 25 \
  -timeout 5 -mhe 25 \
  -jsonl -o results_fase2.jsonl \
  -silent -stats -si 15
RC=$?   # 0 = completa · 124 = cortada por el cap, SIN resultados (nuclei no vuelca al cortarse)
[[ $RC -eq 124 ]] && echo "AVISO: Fase 2 cortada por el cap de 150s SIN resultados. Trocea por tags y relanza."
```

Pre-filtrado igual que Fase 1 (SIN jq → python3):

```bash
python3 -c "import json,csv,sys
w=csv.writer(sys.stdout, quoting=csv.QUOTE_ALL)
for l in open('results_fase2.jsonl'):
    l=l.strip()
    if not l: continue
    try: o=json.loads(l)
    except: continue
    info=o.get('info') or {}; cl=info.get('classification') or {}
    ids=cl.get('cve-id') or []; cve=ids[0] if ids else 'N/A'
    cvss=cl.get('cvss-score'); cvss='N/A' if cvss is None else cvss
    w.writerow([info.get('severity') or '', cve, cvss, info.get('name') or '', o.get('matched-at') or ''])
" > hallazgos_fase2.csv

# Concatenar todo
cat hallazgos_fase1.csv hallazgos_fase2.csv | sort -u > hallazgos_total.csv
```

### Fase 3 — Cross-reference con skills previas (la diferencia clave)

Si existen artefactos de skills previas en el workspace común, **valida cruzadamente y reusa rutas descubiertas**.

**Rutas vivas de gobuster/ffuf como targets adicionales de nuclei (flujo por defecto):**
gobuster-dir/ffuf-fuzz son ahora el descubrimiento web por defecto (nikto salió del flujo automático). Si hallaron
rutas vivas, dáselas a nuclei como URLs concretas para escanear, no solo la raíz:

```bash
# Construir lista de URLs vivas desde gobuster (códigos 200/301/302/403)
GOB_OUT=$(find ../gobuster-* -name "gobuster_p*.txt" 2>/dev/null | sort | tail -1)
if [[ -n "$GOB_OUT" ]]; then
  grep -oE '/[^ ]+ +\(Status: (200|301|302|403)\)' "$GOB_OUT" \
    | awk -v b="$TARGET" '{print b $1}' | sort -u > urls_vivas.txt
  # nuclei sobre rutas concretas además de la raíz (acotado por el watchdog)
  [[ -s urls_vivas.txt ]] && timeout 150s nuclei -l urls_vivas.txt -severity critical,high \
    -rate-limit 150 -c 25 -mhe 25 -jsonl -o results_rutas.jsonl -silent -stats -si 15
fi
# (ffuf JSON, sin jq: python3 -c "import json,glob;[print(r['url']) for f in glob.glob('../ffuf-*/ffuf_*.json') for r in json.load(open(f)).get('results',[])]" | sort -u >> urls_vivas.txt)
```

**Cross-reference con nikto (solo si el usuario lo corrió manualmente — ya no es automático):**

```bash
# Buscar artefactos previos (nikto solo existe si se invocó a mano)
NIKTO_OUT=$(find ../nikto-* -name "nikto_p*.txt" 2>/dev/null | sort | tail -1)
NMAP_OUT=$(find ../recon-* -name "fase1*.nmap" 2>/dev/null | sort | tail -1)  # el agente escribe fase1.nmap

if [[ -n "$NIKTO_OUT" ]]; then
  # Extraer CVEs que Nikto mencionó
  grep -oE 'CVE-[0-9]+-[0-9]+' "$NIKTO_OUT" | sort -u > cves_nikto.txt
  
  # Extraer CVEs que Nuclei confirmó
  cut -d',' -f2 hallazgos_total.csv | tr -d '"' | grep -v "N/A" | sort -u > cves_nuclei.txt
  
  # Cross-reference
  echo "=== CVEs mencionados por Nikto Y confirmados por Nuclei (HIGH CONFIDENCE) ==="
  comm -12 cves_nikto.txt cves_nuclei.txt > cves_confirmados.txt
  cat cves_confirmados.txt
  
  echo "=== CVEs mencionados por Nikto pero NO confirmados por Nuclei (FALSO POSITIVO probable) ==="
  comm -23 cves_nikto.txt cves_nuclei.txt > cves_falsos_pos.txt
  cat cves_falsos_pos.txt
  
  echo "=== CVEs detectados solo por Nuclei (Nikto no los conocía) ==="
  comm -13 cves_nikto.txt cves_nuclei.txt > cves_solo_nuclei.txt
  cat cves_solo_nuclei.txt
fi
```

**Este cross-reference es la magia de tener las 3 herramientas.** Reduces el reporte de "CVEs posibles" a tres categorías claras:
1. **Confirmados** (Nikto + Nuclei coinciden) → alta confianza
2. **Descartados** (Nikto mencionó, Nuclei no confirmó) → falso positivo
3. **Nuevos** (solo Nuclei) → CVEs modernas que Nikto no conoce

## Formato de entrega al usuario

```markdown
## Validación de Vulnerabilidades en <target>
**Modo:** LAB / INTERNET
**Tiempo total:** Xm Ys
**Templates usadas:** ~9000+ (sync: YYYY-MM-DD)
**Artefactos:** ./nuclei-YYYYMMDD-HHMMSS/

### Resumen ejecutivo
- N CVEs **confirmados** (payload validó respuesta esperada)
- M misconfigurations / exposures detectadas
- K falsos positivos de Nikto **descartados** por Nuclei

### CVEs confirmados (tabla priorizada)
| CVE             | CVSS | Severidad | Nombre                          | URL afectada            |
|-----------------|------|-----------|---------------------------------|--------------------------|
| CVE-2017-15715  | 9.8  | Crítica   | Apache mod_rewrite RCE          | http://target/           |
| CVE-2019-0211   | 7.8  | Alta      | Apache privilege escalation     | http://target/           |

### Cross-reference con Nikto (si existe)

**✅ Confirmados por ambos (HIGH CONFIDENCE):**
- CVE-2019-0211 (Apache privesc)

**❌ Falsos positivos de Nikto (Nuclei descartó):**
- CVE-2021-41773 (path traversal) — no aplica a Apache 2.4.25

**🆕 Solo detectados por Nuclei:**
- CVE-2023-XXXX (template moderna que Nikto no conocía)

### Misconfigurations relevantes
- `/config/config.inc.php.bak` accesible (info disclosure)
- Default credentials en panel admin

### Siguientes pasos sugeridos
1. **Crítico:** Verificar manualmente CVE-2017-15715 con exploit público de Exploit-DB.
2. **Alta:** Aplicar parche de Apache.
3. Generar reporte consolidado con report-builder.
```

## Checkpoint de handoff

```markdown
---
### Siguiente paso sugerido

| Opción | Skill / Acción           | Por qué                                |
|--------|--------------------------|----------------------------------------|
| 1      | report-builder           | Consolidar Nmap + Nikto + Nuclei      |
| 2      | gobuster-fuzz / ffuf     | Descubrir rutas adicionales (no CVE) |
| 3      | profundizar CVE manual   | Validar exploit público de CVE crítico|

¿Lanzo alguno? (sí 1 / sí 2 / sí todos / no)
```

**Nunca** invoques la siguiente skill sin confirmación explícita (modo Opción A).

## Atajos útiles

> Si los ejecutas **tú (el agente)** y no son triviales (`-id`/`-tl`/`-version`), envuélvelos en `timeout 150s` igual que las fases — el watchdog no distingue atajos de fases.

```bash
# Quick scan contra un host (acotado al watchdog de 180s)
timeout 150s nuclei -u http://192.168.56.10 -severity critical,high -c 25 -mhe 25 -jsonl -o quick.jsonl -silent -stats -si 15

# Solo un CVE específico (validación dirigida — rápido, no necesita cap)
nuclei -u http://192.168.56.10 -id CVE-2017-15715

# Lista de CVEs específicos (rápido)
nuclei -u http://192.168.56.10 -id CVE-2017-15715,CVE-2019-0211,CVE-2021-41773

# Por tags concretos (acotado: un set de tags puede tardar)
timeout 150s nuclei -u http://192.168.56.10 -tags apache,php -c 25 -mhe 25

# Excluir falsos positivos comunes
nuclei -u http://192.168.56.10 -exclude-tags intrusive,fuzz,dos

# Workflow completo en una línea (Apache stack) — acotado
timeout 150s nuclei -u http://192.168.56.10 -tags apache,php,mysql -severity high,critical -c 25 -mhe 25 -jsonl -o apache.jsonl

# Múltiples targets desde archivo — acotado (más targets = más tiempo; trocea la lista si da 124)
timeout 150s nuclei -l targets.txt -severity critical,high -c 25 -mhe 25 -jsonl -o multi.jsonl

# Actualizar templates manualmente
nuclei -ut

# Ver qué templates corresponden a un CVE
nuclei -tl -id CVE-2021-41773
```

## Errores comunes a evitar

- ❌ Olvidar `-jsonl` → output texto difícil de parsear, mucho más tokens.
- ❌ Leer `results.jsonl` crudo sin pre-filtrar con `jq` → 100x más tokens innecesarios.
- ❌ Usar `-severity info,low` en Fase 1 → ruido, reporta cosas como "Server header expuesto".
- ❌ No actualizar templates en meses → CVEs nuevas no detectadas.
- ❌ Lanzar `-tags dos` sin avisar → puede tumbar el target.
- ❌ Lanzar contra Internet sin `-rate-limit` bajo → IP bloqueada en minutos.
- ❌ Volcar el JSONL completo al chat → respeta la regla "filtra antes de leer".
- ❌ **Lanzar `nuclei` SIN `timeout 150s`** → si tarda >180s el watchdog del Gateway mata la corrida entera (`CLI produced no output for 180s`) y pierdes todo. Ver "⏱️ Watchdog de 180s".
- ❌ Encadenar dos nuclei largos en un mismo `Bash` → la suma se come la ventana de 180s. Una fase = una llamada acotada.
- ❌ Bajar el `-rate-limit` para "ir con cuidado" en un target normal → lo hace MÁS lento y choca antes con el watchdog. Rate-limit bajo solo para targets frágiles.

## Variables que el skill debe pedir si faltan

- **target** (obligatorio): URL, IP o ruta a archivo de targets.
- **profundidad** (default: triaje + profundización): `quick` (solo Fase 1), `standard` (1+2), `deep` (1+2+3).
- **autorización** (solo si modo=internet).
- **template path personalizado** (opcional, si tienes templates custom).

## Notas sobre instalación en Kali

Si nuclei no está instalado en la Kali:

```bash
# Opción 1: apt (más viejo pero funciona)
sudo apt update && sudo apt install -y nuclei

# Opción 2: Go (más actual)
sudo apt install -y golang-go
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc
source ~/.bashrc

# Primera sync de templates
nuclei -ut

# Verificar
nuclei -version
nuclei -tl | wc -l   # Debe mostrar miles de templates
```
