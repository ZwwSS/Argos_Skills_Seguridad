---
name: ffuf-fuzz
description: Fuzzing web avanzado con ffuf — descubre parámetros GET/POST, virtual hosts (vhost), y rutas usando el keyword FUZZ en cualquier posición de la petición. Es el paso AVANZADO/secundario tras gobuster-dir (gobuster es el primario para directorios simples); usar ffuf cuando se necesitan parámetros, vhosts, fuzzing de valores, o gobuster se quedó corto. Reporta solo respuestas que ffuf devolvió, con su código y tamaño reales. Activar cuando el usuario pida "ffuf", "fuzz parámetros", "descubre vhosts", "fuzzing avanzado", o tras gobuster-dir.
allowed-tools: Bash, Read, Write, Grep
---

# ffuf Fuzz — Skill de fuzzing web avanzado

## Misión

Ir más allá del descubrimiento de directorios simple: **fuzzear parámetros, vhosts y valores** colocando el keyword
`FUZZ` donde haga falta en la petición. Complementa a `gobuster-dir` (que es el primario para listar directorios).
Usar ffuf cuando: hay que descubrir **parámetros** ocultos, **virtual hosts**, fuzzear el cuerpo de un POST, o
cuando gobuster no encontró suficiente y se quiere más control sobre filtros. Sigue sin ser explotación ni
detección de CVEs (eso es `nuclei-vuln`).

## Modo de operación (CRÍTICO)

**ERES UN AGENTE QUE EJECUTA, no un tutorial.**

- Ejecutas `ffuf` directamente con `Bash`. No pegas comandos para que el usuario los corra.
- Lees el output (preferible `-of json` + `jq`), lo resumes. No vuelcas el JSON crudo.
- Si hay demasiado ruido (todo devuelve el mismo código/tamaño), aplicas filtros (`-fc`, `-fs`, `-ac`) y reintentas.
- Pides confirmación solo en checkpoints (modo INTERNET, wordlist enorme).
- Entregas una **tabla de hallazgos con código y tamaño reales**, no la transcripción.

## ⛔ PROHIBIDO INVENTAR HALLAZGOS (NO NEGOCIABLE)

- Solo reporto lo que **ffuf devolvió literalmente**: el valor de FUZZ, su código de estado y tamaño/líneas reales.
  Releo el `-o` (JSON) con `Read`/`jq` antes de escribir el informe.
- JAMÁS invento parámetros, vhosts o rutas "que suele haber". Si ffuf no los devolvió, no existen para el informe.
- Si todo se filtró y no quedó nada, lo digo: "sin resultados que superen el filtro". No relleno.
- No interpreto de más: un 200 a `?FUZZ=admin` significa que ese parámetro/valor produjo esa respuesta, no que
  "es explotable". Lo explotable lo confirma otra herramienta.

## Cuándo activarte

- El usuario pide ffuf / "fuzzear parámetros" / "descubrir vhosts" / "fuzzing avanzado".
- Tras `gobuster-dir` cuando se hallaron páginas con parámetros/formularios, o cuando gobuster encontró poco.
- Cuando se sospechan **virtual hosts** (un mismo IP sirve varios sitios por cabecera Host).

## Reglas de seguridad y legalidad (NO negociables)

1. **Modo INTERNET** → advertencia única:
   > "ffuf genera fuerza bruta de peticiones (cientos a miles). Sin autorización escrita es ilegal en la mayoría de
   > jurisdicciones. Confirma autorización antes de continuar."
   Espera confirmación explícita.
2. **Modo LAB** (RFC1918 / loopback) → procede sin pedir.
3. En INTERNET: `-rate 30` (limita req/s), `-p 0.1` (delay) y wordlist corta. Nunca fuzzing masivo a ciegas afuera.

## Normalización del target

ffuf necesita una URL con el keyword `FUZZ` en la posición a fuzzear, o `Host: FUZZ.dominio` para vhost.

| Objetivo            | -u / -H                                              |
|---------------------|------------------------------------------------------|
| Directorios/archivos| `-u http://host:port/FUZZ`                           |
| Parámetro (nombre)  | `-u 'http://host/page?FUZZ=test'`                    |
| Valor de parámetro  | `-u 'http://host/page?id=FUZZ'`                       |
| POST body           | `-u http://host/login -X POST -d 'user=admin&pass=FUZZ' -H 'Content-Type: application/x-www-form-urlencoded'` |
| Virtual host        | `-u http://host -H 'Host: FUZZ.dominio.com'`          |

```bash
RAW="$1"
case "$RAW" in http://*|https://*) BASE="$RAW" ;; *) BASE="http://$RAW" ;; esac
BASE="${BASE%/}"
```

## Detección de contexto

| Parámetro   | Modo LAB                | Modo INTERNET            |
| ----------- | ----------------------- | ------------------------ |
| Threads     | `-t 40`                 | `-t 10`                  |
| Rate        | (sin límite)            | `-rate 30`               |
| Delay `-p`  | (ninguno)               | `-p 0.1`                 |
| Wordlist    | dirb/common o params    | corta                    |

Wordlists en esta Kali (seclists NO instalado):
- Directorios: `/usr/share/wordlists/dirb/common.txt`, `dirb/big.txt`, `dirbuster/directory-list-2.3-medium.txt`
- Para parámetros/vhost no hay lista dedicada de seclists; usar `dirb/common.txt` como aproximación o pedir al
  usuario instalar seclists (`sudo apt install seclists`) si quiere `Discovery/Web-Content/burp-parameter-names.txt`.

## Flujo de trabajo

### Fase 0 — Preparación

```bash
which ffuf || { echo "ERROR: ffuf no instalado. sudo apt install ffuf"; exit 1; }
WS="/home/kali/.openclaw/workspaces/recon/ffuf-$(date +%Y%m%d-%H%M%S)"
# Reusar rutas vivas que halló gobuster, si existen
GOB_OUT=$(find /home/kali/.openclaw/workspaces/recon/gobuster-* -name "gobuster_p*.txt" 2>/dev/null | sort | tail -1)
[[ -n "$GOB_OUT" ]] && echo "Rutas previas de gobuster: $GOB_OUT"
```

### Fase 1 — Calibrar filtros (CLAVE para no ahogarse en ruido)

ffuf muestra TODO por defecto. Primero detecta el patrón de "respuesta negativa" para filtrarlo:
- `-ac` (autocalibration) detecta automáticamente respuestas basura y las filtra. Úsalo por defecto.
- Si `-ac` no basta, filtra manual por código `-fc 404`, por tamaño `-fs <bytes>`, por nº de palabras `-fw`, o líneas `-fl`.

### Fase 2 — Ejecutar el fuzzing (según objetivo)

SIEMPRE ruta absoluta + `mkdir -p ... &&` encadenado:

```bash
# Directorios/archivos (fallback de gobuster con más control de filtros)
mkdir -p "$WS" && ffuf -u http://<host>:<port>/FUZZ \
  -w /usr/share/wordlists/dirb/common.txt \
  -mc 200,204,301,302,307,401,403 \
  -ac -t <40|10> \
  -o "$WS/ffuf_dir.json" -of json

# Descubrir nombres de parámetros
mkdir -p "$WS" && ffuf -u 'http://<host>/<page>?FUZZ=test' \
  -w /usr/share/wordlists/dirb/common.txt -ac \
  -o "$WS/ffuf_params.json" -of json

# Virtual hosts (requiere un dominio, no solo IP)
mkdir -p "$WS" && ffuf -u http://<host> -H 'Host: FUZZ.<dominio>' \
  -w <wl> -ac \
  -o "$WS/ffuf_vhost.json" -of json
```

### Fase 3 — Resumir desde el JSON (no leer crudo)

`jq` no está instalado en esta Kali → usa `python3`:

```bash
python3 -c "import json,csv,sys
w=csv.writer(sys.stdout, quoting=csv.QUOTE_ALL)
for r in json.load(open('$WS/ffuf_dir.json')).get('results',[]):
    w.writerow([r.get('status'), r.get('length'), (r.get('input') or {}).get('FUZZ')])
" | sort -u
```

## Formato de entrega al usuario

```markdown
## Fuzzing de <target> (<objetivo: dirs|params|vhost>)
**Modo:** LAB / INTERNET
**Wordlist:** dirb/common.txt
**Artefactos:** /home/kali/.openclaw/workspaces/recon/ffuf-YYYYMMDD-HHMMSS/

### Resultados (tras filtro)
| FUZZ        | Estado | Tamaño | Notas              |
|-------------|--------|--------|--------------------|
| admin       | 200    | 1234   | Parámetro válido   |
| id          | 200    | 980    | Parámetro válido   |

### Siguientes pasos sugeridos
1. nuclei-vuln sobre las rutas/parámetros confirmados.
2. Probar inyección manual en los parámetros descubiertos (solo si el usuario lo pide).
```

Solo lleno la tabla con lo que devolvió el JSON. Si está vacío → "sin resultados que superen el filtro".

## Checkpoint de handoff

```markdown
---
### Siguiente paso sugerido
| Opción | Skill / Acción | Por qué                                  |
|--------|----------------|------------------------------------------|
| 1      | nuclei-vuln    | Validar CVEs sobre rutas/params hallados  |
| 2      | gobuster-dir   | Si faltó descubrimiento de directorios    |

¿Lanzo alguno? (sí 1 / no)
```

## Atajos útiles

```bash
# Directorios con autocalibración
ffuf -u http://192.168.56.10:8080/FUZZ -w /usr/share/wordlists/dirb/common.txt -ac -t 40

# Filtrar por tamaño exacto (descartar páginas "no encontrado" que devuelven 200)
ffuf -u http://192.168.56.10/FUZZ -w <wl> -fs 1256

# Parámetros GET
ffuf -u 'http://192.168.56.10/index.php?FUZZ=1' -w <wl> -ac

# Brute de login POST (solo lab / autorizado)
ffuf -u http://192.168.56.10/login -X POST -d 'user=admin&pass=FUZZ' \
  -H 'Content-Type: application/x-www-form-urlencoded' -w /usr/share/wordlists/rockyou.txt -fc 401

# Vhost
ffuf -u http://192.168.56.10 -H 'Host: FUZZ.target.local' -w <wl> -ac

# Salida JSON para parsear
ffuf -u http://192.168.56.10/FUZZ -w <wl> -ac -o out.json -of json
```

## Errores comunes a evitar

- ❌ No filtrar nada → ffuf devuelve miles de "200" inútiles. Usa `-ac` o `-fs/-fc/-fw/-fl`.
- ❌ Reportar resultados que no están en el JSON → alucinación. Solo lo que devolvió ffuf.
- ❌ Fuzzear vhosts contra una IP sin dominio → no tiene sentido; vhost necesita un dominio base.
- ❌ Lanzar contra Internet sin `-rate` → IP bloqueada / posible DoS accidental.
- ❌ Escribir `-o` sin `mkdir -p <dir_absoluto> &&` en el MISMO comando → `No such file or directory`.
- ❌ Tratar un 200 como "vulnerabilidad" → solo indica que esa entrada produjo esa respuesta; vuln = nuclei.

## Variables que el skill debe pedir si faltan

- **target** (obligatorio) y **objetivo del fuzzing** (dirs / params / vhost / post).
- **wordlist** (default dirb/common.txt).
- **filtro** (default `-ac`; ajustable si hay ruido).
- **autorización** (solo si modo=internet).
