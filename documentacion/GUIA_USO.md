# Guía de uso

## A. Aplicación web (`python web/app.py --abrir`)

La app corre solo en su equipo (`127.0.0.1`). No guarda PDFs en el servidor: los procesa en memoria y se los devuelve para descargar.

| Pestaña | Quién la usa | Qué hace |
|---|---|---|
| **Llaves** | Universidad (una vez) | Genera el par Ed25519, muestra la huella (`key_id`) y permite descargar la llave pública |
| **Emitir constancia** | Universidad | Llena nombre, código, programa y promedio → genera el PDF, calcula SHA-256, lo firma con Ed25519 y muestra el PDF junto a la firma |
| **Firmar PDF existente** | Universidad | Sube un PDF propio y descarga su `.sig` |
| **Verificar** | Cualquier persona | Sube PDF + `.sig` → **VÁLIDO** o **NO VÁLIDO** |
| **Pruebas** | Equipo / profesor | Ejecuta las 45 pruebas o la demo de ataque y muestra el resultado de cada una |

### Flujo de demostración sugerido (para la presentación)
1. **Llaves** → generar con una passphrase.
2. **Emitir** → crear una constancia → **Descargar PDF** y **Descargar firma (.sig)**.
3. **Verificar** → subir ambos → verde: *VÁLIDO*, con SHA-256, huella y firma visibles.
4. **Alteración**: modifique el PDF (p. ej. ábralo con un editor hexadecimal y cambie un carácter del promedio, o agregue texto al final) → **Verificar** → rojo: *NO VÁLIDO*.
5. **Trasplante**: verifique la constancia A con el `.sig` de la B → *NO VÁLIDO*.
6. **Otra llave**: firme con otro par de llaves (otra carpeta `CONSTANCIAS_KEYS_DIR`) → *NO VÁLIDO* en la app original.
7. **Ataque**: ejecute `python attack/demo_attack.py` y explique por qué Ed25519 lo evita.

Altere un PDF desde la terminal (alternativa al editor hexadecimal):
```bash
python -c "import sys;p=sys.argv[1];d=bytearray(open(p,'rb').read());d[400]^=1;open(p,'wb').write(d)" constancia.pdf
```

### Pestaña Pruebas
- **Ejecutar todas las pruebas**: corre `pytest` sobre `tests/` y muestra un resumen y la lista por componente (núcleo, ataque, web).
- **Ejecutar demo de ataque**: corre `attack/demo_attack.py` y muestra `r1 = r2`, el nonce `k` y la llave `d` recuperados (de una llave desechable), y la salida completa.
- No usa ni modifica las llaves de la universidad. Para ocultarla: `CONSTANCIAS_PANEL_PRUEBAS=0 python web/app.py`.

## B. Línea de comandos (`src/main_secure.py`)
```bash
python src/main_secure.py keygen                          # genera llaves en keys/
python src/main_secure.py sign   ruta/constancia.pdf      # crea ruta/constancia.pdf.sig
python src/main_secure.py verify ruta/constancia.pdf      # VÁLIDO / NO VÁLIDO
python src/main_secure.py verify doc.pdf --sig otra.sig --pub otra_pub.pem
```
Códigos de salida: `0` válido, `1` no válido, `2` error al firmar.

## C. Formato del archivo `.sig`
```json
{
  "version": 1,
  "alg": "Ed25519",
  "hash": "SHA-256",
  "doc_sha256": "<64 hex>",
  "key_id": "<SHA-256 de la llave pública, 64 hex>",
  "signature": "<64 bytes en base64>"
}
```
`doc_sha256` y `key_id` son informativos; la decisión se toma solo con la firma verificada sobre el hash **recalculado** del PDF.

## D. Demo de ataque
```bash
python attack/demo_attack.py
```
Muestra `r1 == r2`, recupera `k` y `d`, y falsifica una constancia que la llave pública vulnerable acepta.
