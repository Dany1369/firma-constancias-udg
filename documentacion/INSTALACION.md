# Guía de instalación y puesta en marcha

Prototipo: **Firma de constancias académicas (Escenario 5)** — app web local + CLI.

## 1. Requisitos
| Requisito | Detalle |
|---|---|
| Sistema operativo | Windows 10/11, Linux (Ubuntu/Debian/Fedora) o macOS 12+ |
| Python | **3.10 o superior** ([python.org](https://www.python.org/downloads/)) |
| Navegador | Chrome, Edge o Firefox actualizados (para ver los PDF) |
| Disco | ~60 MB (entorno virtual y dependencias) |
| Internet | Solo durante la instalación de dependencias |

Dependencias (`requirements.txt`):
| Paquete | Uso |
|---|---|
| `cryptography` | **Única** librería criptográfica de la solución (Ed25519, SHA-256, cifrado de llave) |
| `flask` | Servidor web local (capa de presentación, sin criptografía) |
| `ecdsa` | **Solo** para la demo de ataque (`attack/demo_attack.py`) |
| `pytest` | Pruebas automatizadas |

## 2. Instalación rápida (scripts incluidos)

### Windows
1. Instale Python marcando **"Add python.exe to PATH"**.
2. Descomprima el proyecto (p. ej. en `C:\constancias`).
3. Doble clic en `documentacion\instalar_windows.bat` → crea el entorno virtual, instala dependencias y ejecuta las pruebas.
4. Doble clic en `documentacion\iniciar_web_windows.bat` → abre el navegador en `http://127.0.0.1:5000`.

### Linux / macOS
```bash
cd constancias
bash documentacion/instalar_linux_mac.sh
bash documentacion/iniciar_web_linux_mac.sh
```
> En Debian/Ubuntu, si falla la creación del entorno: `sudo apt install python3-venv`.

## 3. Instalación manual (equivalente)
```bash
cd constancias
python -m venv .venv                 # Linux/macOS: python3 -m venv .venv
.venv\Scripts\activate               # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python docs_prueba/generar_pdfs.py   # PDFs de prueba A y B
python -m pytest -v                  # 45 pruebas
python web/app.py --abrir            # app web en http://127.0.0.1:5000
```

## 4. Primer uso
1. En la app, pestaña **Llaves** → defina una passphrase (≥ 12 caracteres) → **Generar llaves**.
   - Se crean `keys/universidad_priv.pem` (cifrada) y `keys/universidad_pub.pem`.
   - **La passphrase no se guarda.** Si se olvida, borre ambos archivos de `keys/` y genere un par nuevo (las firmas anteriores dejarán de verificarse con la llave nueva).
2. Continúe con la [Guía de uso](GUIA_USO.md).

## 5. Configuración opcional
| Variable de entorno | Efecto |
|---|---|
| `CONSTANCIAS_KEYS_DIR` | Carpeta alternativa para las llaves (por defecto `keys/`) |
| `CONSTANCIAS_PASSPHRASE` | Solo CLI: evita que se pida la passphrase por consola |

Puerto distinto: `python web/app.py --puerto 8080 --abrir`.

## 6. Verificar que todo está correcto
```bash
python -m pytest -v            # esperado: 45 passed (44 + 1 omitida en Windows)
python attack/demo_attack.py   # esperado: "¿d recuperada == d real? True"
```

## 7. Solución de problemas
| Síntoma | Causa / solución |
|---|---|
| `'python' no se reconoce…` (Windows) | Python no está en el PATH: reinstale marcando la casilla o use `py` en lugar de `python` |
| `ModuleNotFoundError: flask` | El entorno virtual no está activo: ejecute el script de instalación o `activate` |
| `Address already in use` / puerto ocupado | Use `--puerto 5050` |
| La vista previa del PDF aparece en blanco | Use Chrome/Edge/Firefox; algunos navegadores bloquean visores PDF embebidos |
| "No fue posible firmar el documento." | Passphrase incorrecta o no hay llaves generadas (mensaje genérico a propósito) |
| "NO VÁLIDO" con un PDF recién descargado | Asegúrese de usar el `.sig` correspondiente y de no haber abierto/guardado el PDF con un editor (re-guardar cambia los bytes) |
| 1 prueba "skipped" en Windows | Normal: la prueba de permisos POSIX 0600 no aplica en Windows |

## 8. Desinstalar
Borre la carpeta del proyecto. No se instala nada fuera de ella (todo vive en `.venv/`).
