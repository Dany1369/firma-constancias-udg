# Proyecto Integrador: Diseño y Análisis de Algoritmos Seguros
## Escenario 5 — Firma de constancias académicas

---

## 1. Portada
- Título del proyecto · Escenario 5
- Institución: Universidad de Guadalajara — Centro Universitario de Guadalajara (CUGDL) · Lic. en Ciberseguridad
- Materia / Docente: _[completar]_
- Integrante(s) y código(s): _[completar]_
- Fecha de entrega: _[completar]_
- Repositorio / versión del código: _[completar]_

---

## 2. Problema
_[Completar con ~1 página]_
- 2.1 Contexto: emisión de constancias en PDF por la universidad.
- 2.2 Necesidad: cualquier tercero (empleador, otra institución) debe poder verificar **autenticidad** (la emitió la universidad) e **integridad** (no fue alterada) sin contactar a la universidad.
- 2.3 Objetivos de seguridad: integridad, autenticidad de origen, no repudio de la emisión, verificación pública.
- 2.4 Fuera de alcance: confidencialidad del contenido, revocación en línea, sellado de tiempo.

---

## 3. Modelo de amenazas (borrador)

### 3.1 Activos
| Activo | Propiedad a proteger | Impacto si se compromete |
|---|---|---|
| Llave privada de firma de la universidad | Confidencialidad | **Crítico**: cualquiera emite constancias "auténticas" |
| Contenido de cada constancia (PDF) | Integridad | Alto: calificaciones/grados falsificados |
| Llave pública de verificación | Integridad / autenticidad de distribución | Alto: si se sustituye, se aceptan firmas del atacante |
| Archivo de firma `.sig` | Integridad | Bajo: alterarlo solo provoca rechazo (fallo seguro) |

### 3.2 Actores de amenaza
- **A1 – Alumno o tercero malicioso**: posee constancias legítimas y quiere modificarlas (subir promedio, cambiar nombre o grado).
- **A2 – Falsificador externo**: no tiene constancias; quiere fabricar una desde cero con apariencia oficial.
- **A3 – Observador pasivo**: recolecta muchas constancias firmadas públicas para analizar las firmas (p. ej. detectar nonces repetidos).
- **A4 – Insider / atacante con acceso al servidor** (riesgo residual): busca extraer la llave privada.

Capacidades asumidas: el atacante conoce el algoritmo (principio de Kerckhoffs), dispone de cómputo clásico considerable, puede obtener un número ilimitado de pares (documento, firma) legítimos y puede presentar archivos arbitrarios al verificador.

### 3.3 Clasificación STRIDE
STRIDE (Microsoft) agrupa las amenazas en seis categorías. Cada categoría se aplica al sistema de constancias de la siguiente manera; la columna **IDs** remite al detalle de §3.4.

| Categoría STRIDE | Propiedad violada | Amenaza concreta en el escenario | Control implementado | Estado | IDs |
|---|---|---|---|---|---|
| **S** – Suplantación (*Spoofing*) | Autenticidad | Un tercero emite constancias haciéndose pasar por la universidad o firma con su propia llave | Firma Ed25519 (EUF-CMA); verificación solo contra la llave pública oficial; `key_id` impreso en el PDF y en el `.sig` | Mitigada | T2, T3, T6 |
| **T** – Manipulación (*Tampering*) | Integridad | Modificar el PDF (promedio, nombre), el `.sig`, o reutilizar la firma de otro documento | Firma sobre SHA-256 de todos los bytes; el hash se recalcula al verificar; separación de dominio | Mitigada | T1, T4, T5, T10 |
| **R** – Repudio (*Repudiation*) | No repudio | La universidad niega haber emitido una constancia | Solo la llave privada de la universidad produce firmas válidas: la firma prueba el origen | Parcial: falta sello de tiempo y bitácora de emisión (§9) | — |
| **I** – Divulgación de información (*Information disclosure*) | Confidencialidad | Fuga de la llave privada; mensajes de error que revelan la causa del fallo (oráculo) | PKCS#8 cifrado con passphrase, permisos 0600, sin llaves en el código; un único mensaje genérico | Mitigada (el contenido de la constancia es público por diseño) | T7, T8 |
| **D** – Denegación de servicio (*Denial of service*) | Disponibilidad | Saturar la app con archivos enormes o malformados | Límite de 10 MB, validación `%PDF-`, servidor solo en 127.0.0.1 | Parcial (prototipo local) | — |
| **E** – Elevación de privilegios (*Elevation of privilege*) | Autorización | Usar la app web para firmar o regenerar llaves sin ser emisor autorizado | Firmar exige la passphrase; la web no permite sobrescribir llaves; solo acceso local | Parcial: no hay login de emisores (§9) | — |

### 3.4 Amenazas detalladas y controles
| ID | Amenaza | Vector | Control en el diseño |
|---|---|---|---|
| T1 | **Alteración** del PDF firmado | Editar bytes, añadir *incremental update* | Se firma SHA-256 de **todos** los bytes; cualquier cambio cambia el digest (resistencia a segunda preimagen ≈ 2²⁵⁶) |
| T2 | **Falsificación existencial** de firma | Crear un par (doc, firma) válido sin la llave | Ed25519: EUF-CMA, nivel ≈ 128 bits (logaritmo discreto en Curve25519) |
| T3 | **Firma generada por otra llave** | El atacante firma con su propia llave | Verificación exclusiva contra la llave pública oficial; `key_id` = huella SHA-256 |
| T4 | **Trasplante** de firma entre documentos | Usar el `.sig` de la constancia A en la B | La firma liga al digest del documento concreto |
| T5 | **Colisión de hash** | Preparar dos PDF con el mismo hash, firmar uno inocuo | SHA-256: resistencia a colisiones ≈ 2¹²⁸; sin ataques prácticos conocidos (a diferencia de MD5/SHA-1) |
| T6 | **Recuperación de la llave privada por reutilización de nonce** | Observar firmas con `r` repetido (A3) | Ed25519 deriva el nonce de forma determinista desde el secreto y el mensaje: no hay RNG en tiempo de firma |
| T7 | **Fuga de información por mensajes de error** | Oráculo que distingue "hash distinto" de "firma inválida" o "formato" | Un único mensaje genérico `NO VÁLIDO`; excepciones sin causa encadenada |
| T8 | **Robo de la llave privada en disco/código** | Repositorio, backups, lectura del servidor | Sin llaves hardcodeadas; PKCS#8 cifrado con passphrase de entorno o `getpass`; permisos 0600 |
| T9 | **Aleatoriedad débil** | PRNG predecible (`random`, Mersenne Twister) | Solo CSPRNG del SO (`os.urandom`/`secrets`) |
| T10 | **Reutilización de la firma en otro contexto** | Hacer pasar una firma del sistema por otra cosa | Separación de dominio: se firma `CONTEXTO ‖ digest` |

### 3.5 Supuestos y riesgos residuales
- La llave pública se distribuye por un canal auténtico (sitio HTTPS oficial / PKI institucional).
- El equipo de firma no está comprometido en el momento de firmar.
- No se cubre revocación ni fecha cierta de emisión (ver §9).

---

## 4. Diseño (borrador)

### 4.1 Arquitectura y flujo
```
EMISIÓN (universidad)                         VERIFICACIÓN (cualquiera)
constancia.pdf ──SHA-256──► digest            constancia.pdf ──SHA-256──► digest'
                              │                                              │
     CONTEXTO ‖ digest ◄──────┘                   CONTEXTO ‖ digest' ◄───────┘
            │                                                │
   Ed25519.sign(priv) ──► firma (64 B)          Ed25519.verify(pub, firma)
            │                                                │
   constancia.pdf.sig (JSON) ───── se distribuye ──►  VÁLIDO / NO VÁLIDO
```
Formato `.sig` (JSON): `version`, `alg`, `hash`, `doc_sha256`, `key_id`, `signature` (base64). Los campos de metadatos no se confían: la decisión la toma exclusivamente `verify()` sobre el digest recalculado.

### 4.2 Justificación de SHA-256
- **Requisito del escenario** y estándar ampliamente auditado (FIPS 180-4).
- **Contra alteración (T1):** resistencia a segunda preimagen de 256 bits; modificar un solo bit del PDF produce un digest independiente (efecto avalancha).
- **Contra colisiones (T5):** 128 bits de seguridad; no existen colisiones prácticas, a diferencia de MD5 y SHA-1 (SHAttered, 2017, demostró precisamente el ataque de dos PDF con mismo hash).
- **Eficiencia:** permite firmar un resumen de 32 B independientemente del tamaño del PDF y procesarlo por bloques (streaming).
- **Nota técnica:** Ed25519 aplica internamente SHA-512 al mensaje; firmar `CONTEXTO ‖ SHA-256(doc)` es un esquema *hash-then-sign* cuya seguridad queda acotada por la resistencia a colisiones de SHA-256 (128 bits), consistente con el nivel de Ed25519.

### 4.3 Justificación de Ed25519 (frente a ECDSA y RSA)
| Criterio | Ed25519 | ECDSA P-256 | RSA-3072 PSS |
|---|---|---|---|
| Seguridad | ~128 bits | ~128 bits | ~128 bits |
| Nonce por firma | **Determinista** (derivado del secreto y del mensaje) | Aleatorio; reutilizarlo filtra la llave | No aplica |
| Dependencia de RNG al firmar | **Ninguna** | Crítica | PSS usa sal (no fatal) |
| Tamaño firma / llave pública | 64 B / 32 B | ~64–72 B / 33–65 B | 384 B / 384 B |
| Resistencia a canales laterales | Diseñado para tiempo constante; fórmulas completas | Depende de la implementación | Depende de la implementación |
| Maleabilidad | Verificación estricta (`S < L`) | Maleable (`s` ↔ `n−s`) | — |

**Contra falsificación (T2/T3):** Ed25519 es EUF-CMA bajo el problema del logaritmo discreto en Curve25519; sin la llave privada no es factible producir una firma que valide con la pública oficial.

**Contra recuperación de llave por nonce (T6), motivo central de la elección:** en Ed25519 (RFC 8032),
`h = SHA-512(semilla)` → `a` (escalar secreto) y `prefijo` (32 B);
`r = SHA-512(prefijo ‖ M) mod L`, `R = r·B`, `S = (r + SHA-512(R ‖ A ‖ M)·a) mod L`.
El nonce `r` es función pseudoaleatoria del secreto y del mensaje: mensajes distintos producen nonces distintos y un mismo mensaje produce la misma firma, que no revela nada nuevo. La API (`cryptography`) **no permite** inyectar el nonce. Así la clase de fallo demostrada en §7 queda eliminada estructuralmente, no por disciplina del programador.

### 4.4 Gestión de llaves y aleatoriedad
- Generación: `Ed25519PrivateKey.generate()` (semilla de 32 B desde el CSPRNG del SO).
- Almacenamiento: PKCS#8 cifrado (`BestAvailableEncryption`), passphrase vía `CONSTANCIAS_PASSPHRASE` o `getpass`, archivo creado con permisos 0600. En producción: HSM/KMS.
- Prohibido el módulo `random`; validado por prueba automática.

### 4.5 Manejo de errores
Toda falla de verificación (archivo alterado, otra llave, `.sig` corrupto, formato desconocido, archivo ausente) se colapsa en `VerificationError` sin mensaje ni causa encadenada; el usuario solo ve `NO VÁLIDO: la constancia no pudo ser verificada.` Igual para la firma (`SigningError`).

---

## 5. Implementación

### 5.1 Entorno y dependencias
| Componente | Versión probada | Rol |
|---|---|---|
| Python | 3.10+ (probado en 3.13) | Lenguaje |
| `cryptography` | 50.x | **Única** librería criptográfica de la solución: Ed25519, SHA-256 (vía `hashlib` para el resumen), cifrado PKCS#8 de la llave |
| `flask` | 3.1.x | Servidor web local; **no realiza criptografía**, solo invoca el núcleo |
| `ecdsa` | 0.19.x | Exclusivo de `attack/demo_attack.py` |
| `pytest` | 8.x | Pruebas automatizadas |

### 5.2 Estructura del proyecto
```
constancias/
├── src/
│   └── main_secure.py          ← NÚCLEO CRIPTOGRÁFICO (cryptography) + CLI
├── web/                        ← CAPA DE PRESENTACIÓN (Flask, solo 127.0.0.1)
│   ├── app.py                  ← API REST local; delega toda la cripto en main_secure
│   ├── templates/index.html    ← interfaz: Emitir · Firmar · Verificar · Llaves
│   └── static/
│       ├── app.js              ← cliente: envía archivos, muestra PDF y firma
│       ├── styles.css          ← identidad visual (azul y oro UdeG, serif institucional)
│       └── img/                ← logotipos UdeG y CUGDL (también se incrustan en el PDF)
├── attack/
│   └── demo_attack.py          ← sistema VULNERABLE (ecdsa, nonce fijo) + recuperación de d
├── tests/
│   ├── test_secure.py          ← 18 pruebas del núcleo (funcionales y de seguridad)
│   ├── test_attack.py          ← 9 pruebas del ataque
│   └── test_web.py             ← 18 pruebas de la API web y del panel de pruebas
├── docs_prueba/
│   ├── generar_pdfs.py         ← generador de constancias PDF con logotipos (sin dependencias)
│   ├── constancia_alumno_A.pdf
│   └── constancia_alumno_B.pdf
├── documentacion/              ← PUESTA EN MARCHA
│   ├── INSTALACION.md          ← requisitos, instalación, solución de problemas
│   ├── GUIA_USO.md             ← uso de la web y del CLI, guion de demostración
│   ├── instalar_windows.bat    ├── iniciar_web_windows.bat
│   └── instalar_linux_mac.sh   └── iniciar_web_linux_mac.sh
├── keys/                       ← vacía en el repositorio; llaves generadas en ejecución
├── reporte/REPORTE_TECNICO.md  ← este documento
├── requirements.txt
├── README.md
└── .gitignore                  ← excluye *.pem, *.sig, .venv/
```

**Principio de separación:** el núcleo (`src/`) es la única pieza que toca material criptográfico. La web y el CLI son dos interfaces sobre las mismas funciones, de modo que lo que se prueba en `test_secure.py` es exactamente lo que ejecuta la web. La demo vulnerable vive aislada en `attack/` y no es importada por la solución.

### 5.3 Arquitectura de la aplicación web
```
 Navegador (127.0.0.1:5000)                 Servidor Flask (web/app.py)            Núcleo (src/main_secure.py)
 ┌─────────────────────────┐   POST multipart  ┌─────────────────────────┐   llamada   ┌──────────────────────────┐
 │ index.html + app.js     │ ────────────────► │ valida entrada (%PDF-,   │ ──────────► │ sha256_bytes()           │
 │ · formularios           │                   │ tamaño, regex)          │             │ load_private_key()       │
 │ · visor PDF (blob: URL) │ ◄──────────────── │ respuestas genéricas    │ ◄────────── │ make_envelope()          │
 │ · tarjeta de firma      │   JSON            │ cabeceras CSP/no-store  │             │ verify_envelope()        │
 └─────────────────────────┘                   └─────────────────────────┘             └──────────────────────────┘
                                                            │ lee/escribe solo
                                                            ▼
                                               keys/universidad_priv.pem (cifrada, 0600)
                                               keys/universidad_pub.pem
```

| Endpoint | Método | Función | Respuesta ante error |
|---|---|---|---|
| `/` | GET | Interfaz | — |
| `/api/estado` | GET | ¿Hay llaves? huella `key_id` | — |
| `/api/llaves` | POST | Genera par Ed25519 (no sobrescribe) | 400 / 409 genérico |
| `/api/llave-publica` | GET | Descarga `universidad_pub.pem` | 404 |
| `/api/emitir` | POST | Genera constancia PDF desde formulario y la firma | `No fue posible firmar el documento.` |
| `/api/firmar` | POST | Firma un PDF subido | ídem |
| `/api/verificar` | POST | Verifica PDF + `.sig` | Siempre 200: `NO VÁLIDO: la constancia no pudo ser verificada.` |
| `/api/pruebas/estado` | GET | ¿Está habilitado el panel de pruebas? | — |
| `/api/pruebas/suite` | POST | Ejecuta la suite fija de pytest y devuelve resultados por prueba | 403 sin cabecera propia u otro origen · 404 desactivado · 429 ocupado |
| `/api/pruebas/demo` | POST | Ejecuta la demo de ataque en un proceso aparte | ídem |

Interfaz: encabezado con los logotipos de la UdeG y del CUGDL, visor de la constancia, tarjeta con los datos de la firma (con botones para copiar hash, huella y firma), zonas para arrastrar archivos y un sello visual de VÁLIDO / NO VÁLIDO. Es adaptable a celular y respeta la preferencia de movimiento reducido.

**Panel de pruebas (pestaña *Pruebas*).** Permite ejecutar desde la interfaz la suite completa y la demo de ataque y ver el resultado de cada prueba. Se diseñó para no abrir una superficie de ataque nueva:

| Riesgo | Control (`web/pruebas.py`) |
|---|---|
| Ejecución de comandos arbitrarios | Solo dos comandos fijos en una tupla; `shell=False`; se ignoran todos los parámetros enviados por el usuario |
| Exposición de la llave real o la passphrase | Las pruebas usan carpetas temporales propias; el proceso hijo recibe un entorno limpio que no incluye `CONSTANCIAS_PASSPHRASE` ni `CONSTANCIAS_KEYS_DIR` |
| Mezclar la librería débil con la solución | La demo corre en un proceso aparte (`python attack/demo_attack.py`) con entorno limpio; la app nunca importa `ecdsa` |
| Disparo desde otro sitio (CSRF) | Exige la cabecera `X-Constancias-Panel`, que un sitio externo no puede enviar sin un *preflight* CORS que la app no autoriza; además se rechaza un `Origin` distinto |
| Denegación de servicio | Una ejecución a la vez (candado), pausa mínima de 3 s y tiempo límite por proceso |
| Inyección en la página (XSS) | Los resultados se insertan con `textContent`, nunca como HTML |
| Uso en un despliegue real | Se desactiva con `CONSTANCIAS_PANEL_PRUEBAS=0` (la pestaña desaparece y los endpoints responden 404) |

Controles propios de la capa web: escucha solo en loopback; límite de 10 MB; validación de la cabecera `%PDF-`; validación de campos con expresiones regulares; ningún PDF ni passphrase se escribe en disco o en logs; la passphrase se borra del formulario tras cada envío; CSP `default-src 'self'` (sin scripts en línea ni CDNs), `nosniff`, `no-referrer`, `no-store`; el PDF se previsualiza desde una URL `blob:` local del navegador.

### 5.4 Módulos y funciones clave (`src/main_secure.py`)
| Función | Responsabilidad |
|---|---|
| `generate_keypair()` | `Ed25519PrivateKey.generate()`; guarda PKCS#8 cifrado (`BestAvailableEncryption`) con permisos 0600 |
| `load_private_key()` / `load_public_key()` | Carga y valida tipo; cualquier fallo → excepción genérica |
| `sha256_file()` / `sha256_bytes()` | Resumen SHA-256 por bloques o en memoria |
| `make_envelope()` | Firma `CONTEXTO ‖ digest`, construye el sobre JSON |
| `verify_envelope()` | Valida formato, recalcula y verifica; colapsa todo error en `VerificationError` |
| `sign_document()` / `verify_document()` | Versiones de archivo usadas por el CLI |

_[Agregar fragmentos de código comentados de `make_envelope` y `verify_envelope`.]_

### 5.5 Puesta en marcha
Resumen (detalle en `documentacion/INSTALACION.md`):
1. Instalar Python 3.10+.
2. Ejecutar `documentacion/instalar_windows.bat` o `instalar_linux_mac.sh` (crea `.venv`, instala dependencias, genera PDFs de prueba y corre las 45 pruebas).
3. Ejecutar `iniciar_web_*` → `http://127.0.0.1:5000`.
4. Pestaña **Llaves** → generar → **Emitir** → **Verificar**.

_[Insertar capturas: pestaña Llaves, constancia emitida con su firma, verificación VÁLIDA y NO VÁLIDA.]_

---

## 6. Pruebas
_[Completar con evidencia: salida de `pytest -v` y capturas]_
| # | Caso | Resultado esperado |
|---|---|---|
| P1 | Firma y verificación de PDF legítimo | VÁLIDO |
| P2 | Alterar 1 byte del PDF | NO VÁLIDO |
| P3 | Añadir bytes al final (incremental update) | NO VÁLIDO |
| P4 | Firma generada con otra llave | NO VÁLIDO |
| P5 | Firma alterada (1 bit) | NO VÁLIDO |
| P6 | Trasplante de firma A → B | NO VÁLIDO |
| P7 | `.sig` vacío / corrupto / algoritmo distinto / ausente | NO VÁLIDO |
| P8 | Passphrase incorrecta | Error genérico |
| P9 | Llave privada cifrada y con permisos 0600 (0600 omitida en Windows) | Cumple |
| P10 | Mensajes de error sin detalle de causa | Cumple |
| P11 | Determinismo de Ed25519 | Firmas idénticas |
| P12 | Código sin `random` ni llaves embebidas | Cumple |
| A1–A5 | Demo de ataque (ver §7) | Llave recuperada; falsificación aceptada; sin reutilización el ataque falla |
| W1 | Web: cabeceras CSP, nosniff, no-store | Presentes |
| W2 | Web: passphrase corta / distinta / sobrescribir llaves | Rechazado (400/409) |
| W3 | Web: emitir y verificar constancia | VÁLIDO, hash coincide |
| W4 | Web: passphrase incorrecta | Mensaje genérico |
| W5 | Web: entradas maliciosas (`<script>`, texto largo, promedio no numérico) | Rechazado |
| W6 | Web: PDF alterado / `.sig` corrupto / firma de otra universidad | NO VÁLIDO sin detalles |
| W7 | Web: subir archivo que no es PDF | Rechazado |
| W8 | Panel de pruebas: petición sin cabecera propia o desde otro origen | 403, no se ejecuta nada |
| W9 | Panel de pruebas: desactivado por configuración | 404 |
| W10 | Panel de pruebas: dos ejecuciones simultáneas | 429 |
| W11 | Panel de pruebas: parámetros del usuario ignorados, sin shell, sin heredar la passphrase | Comando fijo |
| W12 | Panel de pruebas: demo de ataque desde la web | Llave recuperada y reportada |

**Total: 45 pruebas automatizadas** (`python -m pytest -v`, o desde la pestaña **Pruebas** de la app). Adicionalmente se realizó una prueba de extremo a extremo en navegador: generar llaves → emitir → descargar PDF y `.sig` → verificar (VÁLIDO) → alterar 1 byte → verificar (NO VÁLIDO).

---

## 7. Demo de ataque
_[Completar con la salida de `python attack/demo_attack.py`]_
- 7.1 Sistema débil: ECDSA P-256/SHA-256 con nonce `k` fijo (librería `ecdsa`).
- 7.2 Derivación matemática:
  - `r = (k·G).x mod n` (igual en ambas firmas)
  - `s₁ = k⁻¹(z₁ + r·d)`, `s₂ = k⁻¹(z₂ + r·d)` (mod n)
  - `k = (z₁ − z₂)(s₁ − s₂)⁻¹ mod n`
  - `d = (s₁·k − z₁)·r⁻¹ mod n`
- 7.3 Evidencia: `r₁ = r₂`, `d` recuperada = `d` real, constancia apócrifa aceptada por la llave pública legítima.
- 7.4 Casos reales: Sony PS3 (2010), monederos Bitcoin en Android (2013).
- 7.5 Por qué Ed25519 lo previene (resumen de §4.3) y prueba de que sin reutilización el ataque falla.

---

## 8. Respuesta a auditoría
_[Completar con las observaciones del auditor/docente]_
| Hallazgo | Severidad | Respuesta / corrección | Evidencia |
|---|---|---|---|
| | | | |

---

## 9. Limitaciones
_[Ampliar]_
- No hay revocación de llaves ni de constancias (CRL/OCSP o lista pública).
- No hay sellado de tiempo (RFC 3161): no se prueba la fecha de firma ante una llave comprometida posteriormente.
- La firma es externa (`.sig`), no embebida en el PDF (PAdES); los visores no la muestran.
- La distribución auténtica de la llave pública se asume, no se implementa (PKI).
- Ed25519 y ECDSA no son resistentes a computación cuántica (alternativa futura: ML-DSA, FIPS 204).
- La passphrase en variable de entorno es aceptable para el prototipo; en producción, HSM/KMS.
- La app web es de uso local: no tiene autenticación de usuarios, protección CSRF ni HTTPS; para desplegarla en red se requerirían login para emisores, TLS y un servidor WSGI de producción.
- El generador de PDF es mínimo (fuentes estándar Helvetica, sin código QR de verificación).

---

## 10. Referencias
- Josefsson, S. & Liusvaara, I. (2017). *RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)*. IETF.
- Bernstein, D. J. et al. (2012). High-speed high-security signatures. *Journal of Cryptographic Engineering*, 2(2).
- NIST (2015). *FIPS 180-4: Secure Hash Standard*.
- NIST (2023). *FIPS 186-5: Digital Signature Standard*.
- Pornin, T. (2013). *RFC 6979: Deterministic Usage of DSA and ECDSA*. IETF.
- Stevens, M. et al. (2017). The first collision for full SHA-1 (SHAttered). *CRYPTO 2017*.
- bushing, marcan, segher & sven (2010). *Console Hacking 2010: PS3 Epic Fail*. 27C3.
- Documentación de `cryptography`: https://cryptography.io
- Documentación de `python-ecdsa`: https://github.com/tlsfuzzer/python-ecdsa
