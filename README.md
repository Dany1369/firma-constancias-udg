# Escenario 5 — Firma de constancias académicas

Prototipo que firma constancias PDF con **Ed25519 sobre SHA-256** y permite a cualquiera verificarlas. Incluye app web local, CLI, demo de ataque por reutilización de nonce en ECDSA y 45 pruebas visibles también desde la pestaña **Pruebas** de la app.

## Inicio rápido
| Windows | Linux / macOS |
|---|---|
| `documentacion\instalar_windows.bat` | `bash documentacion/instalar_linux_mac.sh` |
| `documentacion\iniciar_web_windows.bat` | `bash documentacion/iniciar_web_linux_mac.sh` |

Abre `http://127.0.0.1:5000` → **Llaves** → **Emitir constancia** → **Verificar**.

## Ejecutar en línea (GitHub Codespaces)
1. En la página del repositorio: **Code → Codespaces → Create codespace on main**.
2. Espera a que termine la instalación automática (1–2 min).
3. En la terminal del Codespace: `python web/app.py`
4. Se abre la app en una pestaña nueva (o en **Ports → 5000 → Open in Browser**).

Las pruebas también se ejecutan automáticamente en cada `push` (pestaña **Actions**).

## Estructura
```
constancias/
├── src/main_secure.py       # Núcleo criptográfico (cryptography) + CLI
├── web/                     # App web local (Flask): app.py, templates/, static/
├── attack/demo_attack.py    # Demo vulnerable (ecdsa, nonce reutilizado)
├── tests/                   # test_secure.py · test_attack.py · test_web.py
├── docs_prueba/             # Generador de PDFs + constancias A y B
├── documentacion/           # INSTALACION.md, GUIA_USO.md, scripts .bat/.sh
├── keys/                    # Llaves generadas en ejecución (ignoradas por git)
├── reporte/REPORTE_TECNICO.md
└── requirements.txt
```

## Comandos
```bash
python web/app.py --abrir                       # app web
python src/main_secure.py keygen|sign|verify    # CLI
python attack/demo_attack.py                    # demo de ataque
python -m pytest -v                             # pruebas
```

Más detalle en [`documentacion/INSTALACION.md`](documentacion/INSTALACION.md) y [`documentacion/GUIA_USO.md`](documentacion/GUIA_USO.md).
