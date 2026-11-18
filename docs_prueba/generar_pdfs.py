#!/usr/bin/env python3
"""
Generador de constancias PDF sin dependencias externas.

- make_pdf(lines)      : PDF simple de una página (texto plano), para pruebas.
- make_constancia(...) : constancia con formato institucional y logotipos
                         (usada por la app web).
Los logotipos se incrustan como JPEG (filtro DCTDecode), sin librerías extra.
Al ejecutarse directamente crea las dos constancias de prueba A y B.
"""
from __future__ import annotations

import struct
from datetime import date
from pathlib import Path

MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio",
         "agosto", "septiembre", "octubre", "noviembre", "diciembre"]

IMG_DIR = Path(__file__).resolve().parent.parent / "web" / "static" / "img"
LOGO_UDG = IMG_DIR / "udg_logo.jpg"
LOGO_CUGDL = IMG_DIR / "cugdl_logo.jpg"

# Colores institucionales (RGB 0-1)
AZUL = "0.106 0.227 0.42"
ORO = "0.722 0.569 0.227"


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _jpeg_size(data: bytes) -> tuple[int, int]:
    """Lee ancho y alto del marcador SOF de un JPEG."""
    i = 2
    while i < len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2):
            h, w = struct.unpack(">HH", data[i + 5:i + 9])
            return w, h
        i += 2 + struct.unpack(">H", data[i + 2:i + 4])[0]
    raise ValueError("JPEG sin marcador SOF")


def _load_image(path: Path) -> tuple[bytes, int, int] | None:
    try:
        data = path.read_bytes()
        return (data, *_jpeg_size(data))
    except (OSError, ValueError):
        return None  # si falta el logo, la constancia se genera sin él


def _build(stream: bytes, images: list[tuple[bytes, int, int]] | None = None) -> bytes:
    """Ensambla un PDF 1.4 de una página con Helvetica, Helvetica-Bold e imágenes."""
    images = images or []
    font = b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>"
    xobj = b" ".join(b"/Im%d %d 0 R" % (n, 7 + n - 1) for n in range(1, len(images) + 1))
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R /F2 6 0 R >> /XObject << " + xobj + b" >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        font % b"Helvetica",
        font % b"Helvetica-Bold",
    ]
    for data, w, h in images:
        objs.append(b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB "
                    b"/BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n" % (w, h, len(data))
                    + data + b"\nendstream")
    out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % off for off in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def _text(x: float, y: float, s: str, size: int = 12, bold: bool = False, center: bool = False) -> str:
    if center:  # aproximación del ancho medio de Helvetica
        x = 306 - len(s) * size * (0.225 if not bold else 0.31)
    return f"BT /{'F2' if bold else 'F1'} {size} Tf {x:.1f} {y:.1f} Td ({_esc(s)}) Tj ET\n"


def make_pdf(lines: list[str]) -> bytes:
    body = "".join(_text(72, 720 - 18 * i, l, 14) for i, l in enumerate(lines))
    return _build(body.encode("cp1252", errors="replace"))


def make_constancia(nombre: str, codigo: str, carrera: str, promedio: str,
                    folio: str, key_id: str, fecha: date | None = None) -> bytes:
    fecha = fecha or date.today()
    f = f"{fecha.day} de {MESES[fecha.month - 1]} de {fecha.year}"
    images, s = [], ""

    # Marco: línea azul exterior y filete dorado interior
    s += f"{AZUL} RG 1.6 w 36 36 540 720 re S\n{ORO} RG 0.6 w 42 42 528 708 re S\n"

    # Encabezado con logotipos
    udg, cugdl = _load_image(LOGO_UDG), _load_image(LOGO_CUGDL)
    if udg:
        images.append(udg)
        w = 210
        h = w * udg[2] / udg[1]
        s += f"q {w:.1f} 0 0 {h:.1f} 62 {742 - h:.1f} cm /Im{len(images)} Do Q\n"
    if cugdl:
        images.append(cugdl)
        s += f"q 64 0 0 64 488 674 cm /Im{len(images)} Do Q\n"
    s += f"{ORO} RG 1.2 w 62 660 m 550 660 l S\n"

    s += f"{AZUL} rg\n" + _text(0, 618, "CONSTANCIA ACADÉMICA", 19, True, True) + "0 0 0 rg\n"
    s += _text(0, 598, "Centro Universitario de Guadalajara", 11, False, True)
    s += "0.35 0.35 0.35 rg\n"
    s += _text(72, 566, f"Folio: {folio}", 10)
    lugar = f"Guadalajara, Jalisco, {f}"
    s += _text(548 - len(lugar) * 10 * 0.47, 566, lugar, 10)
    s += "0 0 0 rg\n"
    s += _text(72, 524, "A quien corresponda:", 12)
    s += _text(72, 492, "Se hace constar que el (la) C.", 12)
    s += f"{AZUL} rg\n" + _text(0, 462, nombre.upper(), 17, True, True) + "0 0 0 rg\n"
    s += f"{ORO} RG 0.5 w 150 452 m 462 452 l S\n"
    s += _text(72, 424, f"con código de alumno {codigo}, se encuentra inscrito(a) en el programa", 12)
    s += _text(72, 406, f"de {carrera}, con un promedio general de {promedio}.", 12)
    s += _text(72, 370, "Se extiende la presente para los fines que al interesado convengan.", 12)

    # Firma autógrafa (espacio) y área de verificación
    s += "0.3 0.3 0.3 RG 0.8 w 206 250 m 406 250 l S\n"
    s += _text(0, 235, "Coordinación de Control Escolar", 11, False, True)
    s += "0.95 0.96 0.98 rg 60 70 492 82 re f\n"
    s += f"{AZUL} RG 0.6 w 60 70 492 82 re S\n{ORO} rg 60 70 4 82 re f\n0 0 0 rg\n"
    s += f"{AZUL} rg\n" + _text(76, 134, "Verificación de autenticidad", 10, True) + "0.2 0.2 0.2 rg\n"
    s += _text(76, 118, "Este documento se acompaña de una firma digital Ed25519 sobre su hash SHA-256.", 9)
    s += _text(76, 104, f"Huella de la llave de la universidad: {key_id[:32]}", 9)
    s += _text(76, 90, f"                                                       {key_id[32:]}", 9)
    s += "0.6 0 0 rg\n" + _text(0, 50, "DOCUMENTO DE PRUEBA - PROYECTO ACADÉMICO - SIN VALIDEZ OFICIAL", 8, True, True)
    return _build(s.encode("cp1252", errors="replace"), images)


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    for tag, nombre, prom in [("A", "Alumno de Prueba A", "9.1"), ("B", "Alumno de Prueba B", "8.4")]:
        (here / f"constancia_alumno_{tag}.pdf").write_bytes(make_pdf([
            "UNIVERSIDAD DE GUADALAJARA - CONSTANCIA ACADEMICA",
            "", f"Se hace constar que {nombre}", "esta inscrito en la Lic. en Ciberseguridad",
            f"con promedio general de {prom}.", "", "Documento de PRUEBA - sin validez oficial.",
        ]))
    print("PDFs de prueba generados.")
