# ARGOS — Agente de pentesting autónomo (OpenClaw)

**ARGOS** es un agente de **reconocimiento y validación de vulnerabilidades** que corre sobre
[OpenClaw](https://openclaw.ai) en una VM Kali Linux. Encadena herramientas estándar de pentesting
(Nmap → Nikto/Gobuster/ffuf → Nuclei → explotación puntual) bajo un conjunto estricto de
**reglas anti-alucinación**: nunca inventa versiones, CVEs ni hallazgos que la herramienta no haya
emitido realmente.

> ⚠️ **Uso autorizado únicamente.** Estas skills están pensadas para laboratorios propios, CTFs y
> engagements de pentesting **con autorización por escrito**. El agente aplica una compuerta de
> legalidad: en loopback/LAB procede; contra Internet exige confirmación explícita de autorización.

## Qué hay en este repo

```
skills/        Las 6 skills del agente (un SKILL.md por herramienta)
soul/          El "alma" / entity del agente: instrucciones y personalidad
```

### `skills/` — capacidades del agente

| Skill                | Rol                                                                              |
|----------------------|----------------------------------------------------------------------------------|
| `nmap-recon`         | Descubrimiento de puertos/servicios en 2 fases (triaje + HTTP). Sin `sudo` (`-sT -sV`). |
| `gobuster-dir`       | Content-discovery primario (directorios/archivos).                               |
| `ffuf-fuzz`          | Fuzzing avanzado (parámetros, vhosts, fallback).                                 |
| `nuclei-vuln`        | Validación de CVEs con payloads reales en 3 fases. Endurecida contra el watchdog de 180s (troceo por tags + `timeout`). |
| `nikto-web`          | Auditoría web (invocación **manual**, fuera del flujo automático).               |
| `sqli-login-bypass`  | Skill de **explotación**: SQLi de bypass de login; declara éxito solo con sesión/JWT real y genera PoC con evidencia. Invocación manual + gate de legalidad reforzado. |

Todas las skills son **autocontenidas** (parsean con `python3`, sin dependencia de `jq`).

### `soul/` — el alma del agente

- **`AGENTS.md`** — el grueso del comportamiento: reglas anti-alucinación (`⛔ PROHIBIDO INVENTAR
  DATOS`), routing post-nmap (rama web vs sin-web), **modo por saltos / checkpoints** (una
  herramienta por turno, con pausa), naturaleza ejecutiva.
- **`SOUL.md`** — identidad, valores, tono y límites del agente.
- `IDENTITY.md`, `USER.md`, `TOOLS.md`, `HEARTBEAT.md` — scaffolding de workspace de OpenClaw.

## Instalación rápida

```bash
# 1. Skills
cp -r skills/* ~/.openclaw/skills/

# 2. Alma del agente (a su workspace)
cp soul/*.md ~/.openclaw/workspaces/<tu-agente>/

# 3. En tu openclaw.json, añade las skills a la lista del agente:
#    "skills": ["nmap-recon","gobuster-dir","ffuf-fuzz","nuclei-vuln","nikto-web","sqli-login-bypass"]

# 4. Recarga el Gateway de OpenClaw para que lea las skills nuevas
```

## Licencia

MIT — ver [`LICENSE`](LICENSE).
