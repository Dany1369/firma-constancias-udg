"""
web/pruebas.py — Ejecución CONTROLADA de las pruebas y de la demo de ataque
para mostrarlas en la interfaz web.

Por qué es seguro exponerlo en la app:
  * Lista blanca: solo existen dos comandos FIJOS (la suite de pytest y la
    demo de ataque). El usuario no envía rutas, filtros ni argumentos.
  * Sin shell: subprocess recibe una tupla de argumentos (shell=False), así
    que no hay inyección de comandos.
  * Aislamiento: las pruebas usan carpetas temporales propias (tmp_path) y
    NUNCA leen ni escriben las llaves reales de keys/. El entorno del proceso
    hijo se construye desde cero y no hereda CONSTANCIAS_PASSPHRASE ni
    CONSTANCIAS_KEYS_DIR.
  * La demo de ataque se ejecuta en un proceso aparte: la librería ecdsa
    nunca se importa dentro de la app (sigue aislada en attack/).
  * Disponibilidad: una sola ejecución a la vez, pausa mínima entre
    ejecuciones y tiempo límite por proceso.
  * Se puede desactivar con CONSTANCIAS_PANEL_PRUEBAS=0.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET  # solo se parsea XML generado por nuestro propio pytest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SUITE_TIMEOUT = 180  # segundos
DEMO_TIMEOUT = 60
COOLDOWN = 3.0       # segundos mínimos entre ejecuciones
MAX_OUTPUT = 20_000  # caracteres de salida que se devuelven como máximo

_lock = threading.Lock()
_last_run = 0.0


class Ocupado(Exception):
    """Ya hay una ejecución en curso o se pidió demasiado pronto."""


class FalloEjecucion(Exception):
    """El proceso no pudo completarse (tiempo agotado, error al arrancar)."""


def habilitado() -> bool:
    return os.environ.get("CONSTANCIAS_PANEL_PRUEBAS", "1").strip().lower() not in {"0", "false", "no", "off"}


# ----------------------------------------------------------------- comandos ---
def comando_suite(junit_path: str) -> tuple[str, ...]:
    """Comando FIJO de la suite. Lo único variable es el archivo temporal de salida."""
    return (sys.executable, "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider",
            "-o", "addopts=", f"--junitxml={junit_path}")


def comando_demo() -> tuple[str, ...]:
    """
    Comando FIJO de la demo. No se usa `python -I`: esa opción ignora las
    librerías instaladas en el sitio del usuario (~/.local), donde pip las
    instala en Codespaces, y la demo no encontraría `ecdsa`. El aislamiento
    lo da el entorno limpio de _entorno_limpio() (sin PYTHONPATH ni secretos).
    """
    return (sys.executable, str(ROOT / "attack" / "demo_attack.py"))


def _entorno_limpio() -> dict[str, str]:
    """Entorno mínimo para el proceso hijo: sin passphrase ni rutas de llaves."""
    permitidas = {"PATH", "HOME", "USERPROFILE", "LANG", "LC_ALL", "SYSTEMROOT", "SYSTEMDRIVE",
                  "TEMP", "TMP", "TMPDIR", "WINDIR", "COMSPEC", "PATHEXT", "VIRTUAL_ENV"}
    env = {k: v for k, v in os.environ.items() if k in permitidas}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    return env


def _ejecutar(cmd: tuple[str, ...], timeout: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, cwd=ROOT, env=_entorno_limpio(), capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, shell=False, check=False)
    except (subprocess.TimeoutExpired, OSError):
        raise FalloEjecucion from None


def _con_candado(fn):
    """Una ejecución a la vez y una pausa mínima entre ejecuciones."""
    def envoltura():
        global _last_run
        if not _lock.acquire(blocking=False):
            raise Ocupado
        try:
            if time.monotonic() - _last_run < COOLDOWN:
                raise Ocupado
            return fn()
        finally:
            _last_run = time.monotonic()
            _lock.release()
    return envoltura


# ------------------------------------------------------------ descripciones ---
GRUPOS = {
    "test_secure": ("Núcleo criptográfico", "src/main_secure.py: firma, verificación y manejo de llaves"),
    "test_attack": ("Demo de ataque", "attack/demo_attack.py: ECDSA con nonce reutilizado"),
    "test_web": ("Aplicación web", "web/app.py: API, cabeceras y validación de entradas"),
}

DESCRIPCIONES = {
    # Núcleo
    "test_firma_y_verificacion_valida": "Firma una constancia y la verifica como VÁLIDA",
    "test_formato_del_sobre": "El archivo .sig declara Ed25519, SHA-256 y una firma de 64 bytes",
    "test_ed25519_determinista": "Ed25519 es determinista: mismo documento, misma firma",
    "test_rechaza_documento_modificado_un_byte": "Rechaza el PDF si se cambia un solo byte",
    "test_rechaza_documento_con_bytes_agregados": "Rechaza el PDF si se le agregan bytes al final",
    "test_rechaza_firma_de_otra_llave": "Rechaza una firma hecha con otra llave",
    "test_rechaza_firma_alterada": "Rechaza la firma si se altera un bit",
    "test_rechaza_firma_trasplantada": "Rechaza usar la firma de la constancia A en la B",
    "test_rechaza_sig_corrupto_o_ausente": "Rechaza un .sig vacío, corrupto o con otro algoritmo",
    "test_sin_archivo_sig": "Rechaza el documento si no tiene archivo .sig",
    "test_passphrase_incorrecta_error_generico": "Passphrase incorrecta: error genérico, sin detalles",
    "test_llave_privada_cifrada": "La llave privada se guarda cifrada (PKCS#8)",
    "test_llave_privada_permisos_0600": "La llave privada tiene permisos 0600 (solo Linux/macOS)",
    "test_error_de_verificacion_no_revela_causa": "Un fallo de verificación no revela la causa",
    "test_codigo_no_usa_random_ni_llaves_hardcodeadas": "El código no usa random ni contiene llaves",
    # Ataque
    "test_recupera_llave_privada": "Recupera la llave privada a partir de dos firmas con el mismo nonce",
    "test_falsificacion_aceptada_por_llave_publica_victima": "Con la llave robada se falsifica una constancia aceptada",
    "test_sin_reutilizacion_de_nonce_el_ataque_falla": "Sin nonce repetido el ataque no funciona",
    "test_demo_completa_termina_ok": "La demo completa se ejecuta de principio a fin",
    "test_demo_no_usa_random": "La demo tampoco usa el módulo random",
    # Web
    "test_estado_sin_llaves": "Informa correctamente cuando no hay llaves",
    "test_index_y_cabeceras_de_seguridad": "Envía cabeceras CSP, nosniff y no-store",
    "test_keygen_rechaza_passphrase_corta_o_distinta": "Rechaza passphrases cortas o que no coinciden",
    "test_keygen_no_sobrescribe": "No permite reemplazar llaves existentes",
    "test_emitir_y_verificar_ok": "Emite una constancia y la verifica como VÁLIDA",
    "test_emitir_passphrase_incorrecta_mensaje_generico": "Passphrase incorrecta al emitir: mensaje genérico",
    "test_emitir_valida_entradas": "Rechaza entradas maliciosas o fuera de rango",
    "test_verificar_rechaza_pdf_alterado": "Rechaza un PDF alterado y no muestra detalles",
    "test_verificar_rechaza_sig_corrupto": "Rechaza un .sig que no es JSON válido",
    "test_firmar_pdf_subido_y_verificar": "Firma un PDF subido y lo verifica",
    "test_firmar_rechaza_no_pdf": "Rechaza archivos que no son PDF",
    "test_firma_de_otra_universidad_rechazada": "Rechaza constancias firmadas por otra universidad",
    "test_descarga_llave_publica": "Permite descargar la llave pública",
    "test_panel_pruebas_requiere_cabecera": "Panel de pruebas: bloquea peticiones de otros sitios",
    "test_panel_pruebas_desactivable": "Panel de pruebas: se puede desactivar por configuración",
    "test_panel_pruebas_una_a_la_vez": "Panel de pruebas: solo una ejecución a la vez",
    "test_panel_pruebas_comandos_fijos": "Panel de pruebas: comandos fijos, sin shell y sin argumentos del usuario",
    "test_panel_demo_de_ataque": "Panel de pruebas: la demo recupera la llave y lo reporta",
}

_PARAM_RE = re.compile(r"^(?P<base>[^\[]+)(?:\[(?P<param>.*)\])?$")


def _describir(nombre: str) -> tuple[str, str | None]:
    m = _PARAM_RE.match(nombre)
    base, param = m.group("base"), m.group("param")
    desc = DESCRIPCIONES.get(base, base.replace("test_", "").replace("_", " ").capitalize())
    return desc, param


# ------------------------------------------------------------------ suite ---
@_con_candado
def ejecutar_suite() -> dict:
    inicio = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="constancias_pruebas_") as tmp:
        junit = os.path.join(tmp, "resultado.xml")
        proc = _ejecutar(comando_suite(junit), SUITE_TIMEOUT)
        try:
            raiz = ET.parse(junit).getroot()
        except (OSError, ET.ParseError):
            raise FalloEjecucion from None

    grupos: dict[str, dict] = {}
    totales = {"aprobadas": 0, "fallidas": 0, "omitidas": 0}
    for caso in raiz.iter("testcase"):
        modulo = caso.get("classname", "").split(".")[-1]
        titulo, subtitulo = GRUPOS.get(modulo, (modulo, ""))
        g = grupos.setdefault(modulo, {"archivo": f"tests/{modulo}.py", "titulo": titulo,
                                       "subtitulo": subtitulo, "pruebas": []})
        nombre = caso.get("name", "")
        desc, param = _describir(nombre)
        estado, detalle = "aprobada", None
        for etiqueta, est in (("failure", "fallida"), ("error", "fallida"), ("skipped", "omitida")):
            nodo = caso.find(etiqueta)
            if nodo is not None:
                estado = est
                detalle = (nodo.get("message") or "").splitlines()[0][:200] if nodo.get("message") else None
                break
        totales[{"aprobada": "aprobadas", "fallida": "fallidas", "omitida": "omitidas"}[estado]] += 1
        g["pruebas"].append({"nombre": nombre, "descripcion": desc, "parametro": param,
                             "estado": estado, "segundos": round(float(caso.get("time", 0) or 0), 3),
                             "detalle": detalle})

    orden = [m for m in GRUPOS if m in grupos] + [m for m in grupos if m not in GRUPOS]
    return {
        "ok": proc.returncode == 0 and totales["fallidas"] == 0,
        "total": sum(totales.values()), **totales,
        "segundos": round(time.monotonic() - inicio, 2),
        "python": sys.version.split()[0],
        "grupos": [grupos[m] for m in orden],
    }


# ------------------------------------------------------------------- demo ---
_HEX = re.compile(r"0x[0-9a-f]{8,}")


@_con_candado
def ejecutar_demo() -> dict:
    inicio = time.monotonic()
    proc = _ejecutar(comando_demo(), DEMO_TIMEOUT)
    salida = proc.stdout[:MAX_OUTPUT]
    lineas = [l.rstrip() for l in salida.splitlines()]

    def valor(prefijo: str) -> str | None:
        for l in lineas:
            if l.strip().startswith(prefijo):
                m = _HEX.search(l)
                return m.group(0) if m else None
        return None

    # Si la demo falla, se informa solo la última línea del error
    # (p. ej. "ModuleNotFoundError: No module named 'ecdsa'"), nunca rutas ni secretos.
    error = None
    if proc.returncode != 0:
        ult = [l for l in proc.stderr.strip().splitlines() if l.strip()]
        error = ult[-1][:200] if ult else "La demo terminó con error."
    return {
        "ok": proc.returncode == 0,
        "error": error,
        "segundos": round(time.monotonic() - inicio, 2),
        "r1": valor("r1 ="), "r2": valor("r2 ="),
        "k": valor("k recuperado"), "d": valor("d recuperada"),
        "nonce_repetido": any("¿r1 == r2? True" in l for l in lineas),
        "llave_recuperada": any("¿d recuperada == d real? True" in l for l in lineas),
        "falsificacion_aceptada": any("ACEPTA la constancia falsa" in l for l in lineas),
        "salida": lineas,
    }
