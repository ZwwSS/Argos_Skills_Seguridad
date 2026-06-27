---
name: gobuster-dir
description: Descubrimiento de contenido web con Gobuster (modo dir) — encuentra directorios y archivos ocultos, paneles, rutas admin, backups y endpoints no enlazados en servidores HTTP/HTTPS. Herramienta PRIMARIA de content-discovery (para fuzzing avanzado de parámetros/vhost usar ffuf-fuzz). Reporta solo rutas que el escaneo devolvió con su código de estado real. Activar cuando el usuario pida "gobuster", "descubre rutas/directorios", "busca paneles/admin", "enumera la web", o tras nmap-recon cuando hay un servicio web y la app no está claramente fingerprinteada.
allowed-tools: Bash, Read, Write, Grep
---

# Gobuster Dir — Skill de descubrimiento de contenido web

## Misión

Encontrar **rutas que existen pero no están enlazadas** en un servidor web: directorios, archivos, paneles
(`/manager`, `/admin`), backups (`.bak`, `.old`), configs expuestas. Es **descubrimiento**, no explotación ni
detección de CVEs — eso es trabajo de `nuclei-vuln`. Para fuzzing de parámetros/vhost o cuando gobuster se queda
corto, el siguiente paso es `ffuf-fuzz`.

## Modo de operación (CRÍTICO)

**ERES UN AGENTE QUE EJECUTA, no un tutorial.**

- Ejecutas `gobuster` directamente con `Bash`. No pegas comandos al usuario para que los corra.
- Lees el output, lo parseas, reportas un resumen. No vuelcas el archivo crudo.
- Si un comando falla, diagnosticas y reintentas con variante (HTTPS `-k`, otro puerto, wordlist más corta).
- Pides confirmación solo en checkpoints definidos (modo INTERNET sin autorización, wordlist "deep" muy grande).
- Entregas al final una **tabla de rutas encontradas con su código de estado**, no la transcripción.

## ⛔ PROHIBIDO INVENTAR RUTAS (NO NEGOCIABLE)

- Solo reporto rutas que **gobuster devolvió literalmente** en su salida, **con el código de estado real** que dio
  (200, 301, 403, etc.). Releo el archivo `-o` con `Read`/`Grep` antes de escribir el informe.
- JAMÁS añado rutas "que suele tener una app así" (`/wp-admin`, `/phpmyadmin`…) si gobuster no las devolvió. Eso es
  alucinación.
- Si gobuster no encontró nada, lo digo: "sin rutas adicionales descubiertas con la wordlist X". No relleno.
- Un 403/401 es un hallazgo válido (ruta existe pero protegida) — lo reporto tal cual, sin afirmar qué hay detrás.

## Cuándo activarte

- El usuario pide gobuster / "descubrir directorios" / "buscar rutas o paneles ocultos".
- Tras `nmap-recon` cuando hay puerto web (80/443/8080/8180/8443/8000/8888…) y la app **no** está claramente
  identificada como una app conocida con plantillas nuclei propias.
- Como paso previo a `nuclei-vuln` para alimentarle rutas vivas que escanear.

## Reglas de seguridad y legalidad (NO negociables)

1. **Modo INTERNET** (IP/host público) → advertencia única:
   > "Gobuster genera cientos/miles de peticiones (fuerza bruta de rutas). Sin autorización escrita es ilegal en la
   > mayoría de jurisdicciones. Confirma autorización antes de continuar."
   Espera confirmación explícita.
2. **Modo LAB** (RFC1918 / loopback) → procede sin pedir.
3. En INTERNET baja la concurrencia (`-t 10`), añade `--delay 100ms` y usa wordlist corta para no tumbar el server
   ni quemar la IP.

## Normalización del target

Gobuster `dir` necesita una **URL base con esquema**: `http://host:puerto` o `https://host:puerto`.

| Entrada usuario                | -u (URL base)                  | Notas                          |
|--------------------------------|--------------------------------|--------------------------------|
| `192.168.56.10`                | `http://192.168.56.10`         | Default HTTP                   |
| `192.168.56.10:8080`           | `http://192.168.56.10:8080`    | Puerto explícito               |
| `https://ejemplo.com`          | `https://ejemplo.com`          | TLS → añadir `-k`              |
| `https://ejemplo.com:8443/x`   | `https://ejemplo.com:8443`     | Ruta base se ignora en dir     |

```bash
RAW="$1"
case "$RAW" in
  http://*|https://*) URL="$RAW" ;;
  *) URL="http://$RAW" ;;   # sin esquema → asumir HTTP
esac
URL="${URL%/}"             # quitar slash final
[[ "$URL" == https://* ]] && TLS="-k" || TLS=""
```

## Detección de contexto

| Parámetro     | Modo LAB                              | Modo INTERNET                         |
| ------------- | ------------------------------------- | ------------------------------------- |
| Threads `-t`  | `50`                                  | `10`                                  |
| Delay         | (ninguno)                             | `--delay 100ms`                       |
| Wordlist      | `dirb/common.txt` (default) o medium  | `dirb/common.txt` (corta)             |
| Timeout       | `--timeout 10s`                       | `--timeout 10s`                       |

Wordlists disponibles en esta Kali (seclists NO está instalado):
- **Rápida/default:** `/usr/share/wordlists/dirb/common.txt` (~4600 entradas)
- **Media:** `/usr/share/wordlists/dirb/big.txt`
- **Profunda (solo si lo piden):** `/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt`

## Flujo de trabajo

### Fase 0 — Preparación (siempre)

```bash
# Verificar instalación
which gobuster || { echo "ERROR: gobuster no instalado. sudo apt install gobuster"; exit 1; }

# Workspace con ruta ABSOLUTA. mkdir -p encadenado con la escritura (Regla de Oro de AGENTS.md).
WS="/home/kali/.openclaw/workspaces/recon/gobuster-$(date +%Y%m%d-%H%M%S)"

# Reusar los puertos web que detectó nmap, si hay artefacto previo
NMAP_OUT=$(find /home/kali/.openclaw/workspaces/recon/recon-* -name "fase1*.nmap" 2>/dev/null | sort | tail -1)
if [[ -n "$NMAP_OUT" ]]; then
  WEB_PORTS=$(grep -E 'open.*(http|ssl)' "$NMAP_OUT" | grep -oE '^[0-9]+' | sort -u | tr '\n' ' ')
  echo "Puertos web según nmap: $WEB_PORTS"
fi
```

### Fase 1 — Descubrimiento de directorios

Un comando por puerto web. SIEMPRE ruta absoluta y `mkdir -p ... &&` encadenado:

```bash
mkdir -p "$WS" && gobuster dir \
  -u http://<host>:<port> \
  -w /usr/share/wordlists/dirb/common.txt \
  -t <50|10> \
  -q --no-error \
  --timeout 10s \
  $TLS \
  -o "$WS/gobuster_p<port>.txt"
```

Si nmap reveló la tecnología (PHP, JSP…), añade extensiones para cazar archivos:

```bash
# Tomcat/JSP → -x jsp ;  PHP → -x php,txt ;  genérico → -x txt,html,bak,old
gobuster dir -u http://<host>:<port> -w <wl> -x php,txt,html,bak,old -t 50 -q -o "$WS/gobuster_p<port>.txt"
```

**Decisión tras Fase 1:**
- ¿Encontró rutas interesantes (200/301/403 en `/admin`, `/manager`, `/backup`, `.git`, etc.)? → marcarlas para
  pasarlas a `nuclei-vuln` y, si hay parámetros/formularios, a `ffuf-fuzz`.
- ¿Pocas o ninguna ruta con `common.txt`? → ofrecer repetir con `big.txt`/`directory-list-2.3-medium.txt` (deep).
- No repetir automáticamente la wordlist deep sin avisar: tarda mucho más.

## Formato de entrega al usuario

```markdown
## Descubrimiento web de <target>:<port>
**Modo:** LAB / INTERNET
**Wordlist:** dirb/common.txt (4614 entradas)
**Artefactos:** /home/kali/.openclaw/workspaces/recon/gobuster-YYYYMMDD-HHMMSS/

### Rutas encontradas
| Ruta            | Estado | Notas                          |
|-----------------|--------|--------------------------------|
| /manager        | 401    | Requiere auth (panel Tomcat)   |
| /docs           | 200    | Documentación                  |
| /backup         | 301    | Redirige — revisar             |

### Siguientes pasos sugeridos
1. nuclei-vuln sobre las rutas vivas para validar CVEs reales.
2. ffuf-fuzz si hay parámetros/formularios o se sospechan vhosts.
3. Probar credenciales por defecto en paneles 401/403 (solo si el usuario lo pide).
```

Solo lleno la tabla con lo que está en `gobuster_p<port>.txt`. Si está vacío → "sin rutas adicionales".

## Checkpoint de handoff

```markdown
---
### Siguiente paso sugerido
| Opción | Skill / Acción      | Por qué                                       |
|--------|---------------------|-----------------------------------------------|
| 1      | nuclei-vuln         | Validar CVEs sobre las rutas/servicio hallados|
| 2      | ffuf-fuzz           | Fuzzear parámetros / vhosts / fallback        |
| 3      | gobuster deep       | Repetir con wordlist grande (más cobertura)   |

¿Lanzo alguno? (sí 1 / sí 1,2 / no)
```

## Atajos útiles

```bash
# Quick contra un host de lab
gobuster dir -u http://192.168.56.10:8080 -w /usr/share/wordlists/dirb/common.txt -t 50 -q

# Con extensiones (PHP)
gobuster dir -u http://192.168.56.10 -w /usr/share/wordlists/dirb/common.txt -x php,txt,bak -t 50 -q

# HTTPS con cert auto-firmado
gobuster dir -u https://192.168.56.10:8443 -w /usr/share/wordlists/dirb/common.txt -k -t 50 -q

# Deep (wordlist grande) — avisar que tarda
gobuster dir -u http://192.168.56.10 -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -t 50 -q

# Mostrar solo ciertos códigos (gobuster filtra 404 por defecto)
gobuster dir -u http://192.168.56.10 -w <wl> -s 200,204,301,302,307,401,403 -b "" -q
```

## Errores comunes a evitar

- ❌ Reportar rutas "típicas" que gobuster NO devolvió → alucinación. Solo lo que está en el `-o`.
- ❌ Olvidar `-k` en HTTPS con cert auto-firmado → todos los requests fallan.
- ❌ Usar `-t 100` contra Internet → tumbas el server o te bloquean. Máximo `-t 10` + `--delay`.
- ❌ Lanzar la wordlist `directory-list-2.3-medium` por default → tarda muchísimo; es opt-in.
- ❌ Escribir el `-o` sin `mkdir -p <dir_absoluto> &&` en el MISMO comando → `No such file or directory`.
- ❌ Volcar el `.txt` completo al chat → resumir SIEMPRE en tabla.
- ❌ Confundir esto con detección de vulnerabilidades: gobuster encuentra rutas, NO confirma CVEs (eso es nuclei).

## Variables que el skill debe pedir si faltan

- **target** (obligatorio): IP/host/URL. Si no hay esquema se asume HTTP.
- **puerto** (auto desde nmap si existe; default 80/443).
- **profundidad** (default: `common.txt`): `quick`=common, `deep`=directory-list-2.3-medium.
- **autorización** (solo si modo=internet).
