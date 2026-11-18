"use strict";
// Lógica del cliente. No realiza criptografía: envía archivos a la API local
// y muestra resultados. Los PDFs se previsualizan con URLs blob: locales.

const $ = (sel, el = document) => el.querySelector(sel);
const blobUrls = [];

// ------------------------------------------------------------- pestañas ---
document.querySelectorAll(".tab").forEach(btn => btn.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach(b => {
    b.classList.toggle("active", b === btn);
    b.setAttribute("aria-selected", b === btn);
  });
  document.querySelectorAll(".panel").forEach(p => p.classList.toggle("active", p.id === "tab-" + btn.dataset.tab));
}));

// ----------------------------------------------------- zonas de archivo ---
document.querySelectorAll(".drop").forEach(zone => {
  const input = $("input", zone), name = $(".drop-file", zone);
  const show = () => {
    const f = input.files[0];
    name.textContent = f ? f.name : "";
    zone.classList.toggle("filled", !!f);
  };
  input.addEventListener("change", show);
  ["dragenter", "dragover"].forEach(ev => zone.addEventListener(ev, e => { e.preventDefault(); zone.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => zone.addEventListener(ev, () => zone.classList.remove("over")));
  zone.addEventListener("drop", e => {
    e.preventDefault();
    if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; show(); }
  });
});

// ------------------------------------------------------------ utilidades ---
async function api(url, form) {
  try {
    const r = await fetch(url, { method: "POST", body: form });
    return await r.json();
  } catch {
    return { ok: false, mensaje: "No hay conexión con el servidor local. Revisa que la ventana de la app siga abierta." };
  }
}

function b64ToBlob(b64, type) {
  const bin = atob(b64), bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Blob([bytes], { type });
}

function makeUrl(blob) { const u = URL.createObjectURL(blob); blobUrls.push(u); return u; }
function sigBlob(env) { return new Blob([JSON.stringify(env, null, 2)], { type: "application/json" }); }

const ICON_DL = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></svg>';

function downloadBtn(label, blob, filename) {
  const a = document.createElement("a");
  a.className = "btn"; a.href = makeUrl(blob); a.download = filename;
  a.innerHTML = ICON_DL; a.append(label);
  return a;
}

function field(dl, label, value, { plain = false, copy = false } = {}) {
  const dt = document.createElement("dt"); dt.textContent = label;
  if (copy) {
    const b = document.createElement("button");
    b.type = "button"; b.className = "copy"; b.textContent = "Copiar";
    b.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(value); b.textContent = "Copiado"; }
      catch { b.textContent = "No se pudo copiar"; }
      setTimeout(() => (b.textContent = "Copiar"), 1600);
    });
    dt.append(b);
  }
  const dd = document.createElement("dd"); dd.textContent = value; if (plain) dd.className = "plain";
  dl.append(dt, dd);
}

function setBusy(form, busy, msg = "") {
  const btn = form.querySelector("button[type=submit]");
  btn.disabled = busy; btn.classList.toggle("busy", busy);
  $(".msg", form).textContent = msg;
}

/** Pinta el visor PDF y la tarjeta de firma en el escenario indicado. */
function renderResult(stage, { pdfBlob, title, env, verdict, badge, downloads }) {
  stage.replaceChildren($("#tpl-result").content.cloneNode(true));
  $(".viewer-title", stage).textContent = title;
  // Visor sin panel de miniaturas y ajustado al ancho
  $(".pdf", stage).src = makeUrl(pdfBlob) + "#navpanes=0&pagemode=none&view=FitH";
  const b = $(".badge", stage);
  b.textContent = badge.text; b.className = "badge " + (badge.cls || "");

  if (verdict) {
    const v = $(".verdict", stage);
    v.hidden = false; v.className = "verdict stamp " + verdict.cls;
    $(".verdict-text strong", v).textContent = verdict.text;
    $(".verdict-text span", v).textContent = verdict.sub;
  }
  const dl = $(".sigfields", stage);
  if (env) {
    field(dl, "Algoritmo", `${env.alg} sobre ${env.hash}`, { plain: true });
    field(dl, "Hash SHA-256 del documento", env.doc_sha256, { copy: true });
    field(dl, "Huella de la llave", env.key_id, { copy: true });
    field(dl, "Firma (64 bytes, base64)", env.signature, { copy: true });
  } else {
    const p = document.createElement("p"); p.className = "empty-note";
    p.textContent = "Por seguridad no se muestran detalles cuando la verificación falla.";
    dl.replaceWith(p);
  }
  const acts = $(".actions", stage);
  (downloads || []).forEach(d => acts.append(downloadBtn(d.label, d.blob, d.name)));
  if (window.matchMedia("(max-width: 960px)").matches) stage.scrollIntoView({ behavior: "smooth" });
}

// --------------------------------------------------------------- estado ---
function groups(hex) { return hex.match(/.{1,4}/g) || []; }

async function refreshStatus() {
  let s = { llaves: false };
  try { s = await (await fetch("/api/estado")).json(); } catch { /* sin servidor */ }
  const ks = $("#key-status"), info = $("#llaves-info"), form = $("#form-llaves");
  info.replaceChildren();
  if (s.llaves) {
    ks.className = "key-status ok"; ks.textContent = "Llaves listas";
    ks.title = "Huella: " + s.key_id;

    const meta = document.createElement("dl"); meta.className = "key-meta";
    [["Algoritmo de firma", s.alg], ["Función hash", s.hash]].forEach(([k, v]) => {
      const dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = k; dd.textContent = v; meta.append(dt, dd);
    });
    const lbl = document.createElement("p"); lbl.className = "lede"; lbl.style.margin = "0 0 8px";
    lbl.textContent = "Huella SHA-256 de la llave pública. Es la misma que aparece impresa en cada constancia.";
    const fp = document.createElement("div"); fp.className = "fingerprint";
    groups(s.key_id).forEach(g => { const sp = document.createElement("span"); sp.textContent = g; fp.append(sp); });

    const acts = document.createElement("div"); acts.className = "key-actions";
    const a = document.createElement("a"); a.className = "btn"; a.href = "/api/llave-publica";
    a.innerHTML = ICON_DL; a.append("Descargar llave pública (.pem)");
    acts.append(a);
    info.append(meta, lbl, fp, acts);
    form.hidden = true;
  } else {
    ks.className = "key-status no"; ks.textContent = "Sin llaves"; ks.title = "";
    const p = document.createElement("p"); p.className = "empty-note"; p.style.margin = "0 0 18px";
    p.textContent = "Aún no hay llaves. Créalas para poder emitir y firmar constancias.";
    info.append(p);
    form.hidden = false;
  }
}

// --------------------------------------------------------------- emitir ---
$("#form-emitir").addEventListener("submit", async e => {
  e.preventDefault();
  const f = e.target; setBusy(f, true);
  const d = await api("/api/emitir", new FormData(f));
  f.passphrase.value = "";
  if (!d.ok) return setBusy(f, false, d.mensaje);
  setBusy(f, false);
  const pdf = b64ToBlob(d.pdf_b64, "application/pdf");
  renderResult($("#res-emitir"), {
    pdfBlob: pdf, title: d.archivo, env: d.firma, badge: { text: "Firmada", cls: "ok" },
    downloads: [
      { label: "Descargar PDF", blob: pdf, name: d.archivo },
      { label: "Descargar firma (.sig)", blob: sigBlob(d.firma), name: d.archivo + ".sig" },
    ],
  });
});

// --------------------------------------------------------------- firmar ---
$("#form-firmar").addEventListener("submit", async e => {
  e.preventDefault();
  const f = e.target, file = f.pdf.files[0]; setBusy(f, true);
  const d = await api("/api/firmar", new FormData(f));
  f.passphrase.value = "";
  if (!d.ok) return setBusy(f, false, d.mensaje);
  setBusy(f, false);
  renderResult($("#res-firmar"), {
    pdfBlob: file, title: file.name, env: d.firma, badge: { text: "Firmado", cls: "ok" },
    downloads: [{ label: "Descargar firma (.sig)", blob: sigBlob(d.firma), name: file.name + ".sig" }],
  });
});

// ------------------------------------------------------------- verificar ---
$("#form-verificar").addEventListener("submit", async e => {
  e.preventDefault();
  const f = e.target, file = f.pdf.files[0]; setBusy(f, true);
  const d = await api("/api/verificar", new FormData(f));
  setBusy(f, false);
  renderResult($("#res-verificar"), {
    pdfBlob: file, title: file.name, env: d.valido ? d.firma : null,
    badge: d.valido ? { text: "Auténtica", cls: "ok" } : { text: "No válida", cls: "bad" },
    verdict: d.valido
      ? { cls: "ok", text: "Constancia auténtica",
          sub: "VÁLIDO: el hash SHA-256 coincide y la firma Ed25519 corresponde a la llave de la universidad." }
      : { cls: "bad", text: "Constancia no válida",
          sub: "NO VÁLIDO: la constancia no pudo ser verificada. No confíes en su contenido." },
  });
});

// ---------------------------------------------------------------- llaves ---
$("#form-llaves").addEventListener("submit", async e => {
  e.preventDefault();
  const f = e.target; setBusy(f, true);
  const d = await api("/api/llaves", new FormData(f));
  f.reset();
  if (d.ok === false) return setBusy(f, false, d.mensaje);
  setBusy(f, false);
  refreshStatus();
});

refreshStatus();

// =============================================================== PRUEBAS ===
// Todo el contenido se inserta con textContent (nunca innerHTML con datos).
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
};
const SEAL_SVG = $("#tpl-result").content.querySelector(".seal").cloneNode(true);
const ESTADO_SIMBOLO = { aprobada: "✓", fallida: "✕", omitida: "–" };

async function panelPost(url) {
  try {
    const r = await fetch(url, { method: "POST", headers: { "X-Constancias-Panel": "1" } });
    return await r.json();
  } catch {
    return { ok: false, mensaje: "No hay conexión con el servidor local. Revisa que la ventana de la app siga abierta." };
  }
}

function sealHead(cls, title, metaItems) {
  const head = el("div", "report-head " + cls);
  const wrap = el("div", "verdict stamp " + cls);
  wrap.style.cssText = "background:none;padding:0;margin:0;display:block";
  wrap.append(SEAL_SVG.cloneNode(true));
  const txt = el("div");
  txt.append(el("strong", null, title));
  const meta = el("div", "meta");
  metaItems.forEach(m => meta.append(el("span", null, m)));
  txt.append(meta);
  head.append(wrap, txt);
  return { head, txt };
}

function renderSuite(d) {
  const box = el("div", "report");
  const ok = d.fallidas === 0;
  const { head, txt } = sealHead(ok ? "ok" : "bad",
    ok ? `${d.aprobadas} de ${d.total} pruebas aprobadas` : `${d.fallidas} de ${d.total} pruebas fallaron`,
    [`${d.segundos} s`, `Python ${d.python}`, `${d.omitidas} omitidas`]);
  const meter = el("div", "meter");
  [["m-ok", d.aprobadas], ["m-bad", d.fallidas], ["m-skip", d.omitidas]].forEach(([c, n]) => {
    if (n) { const s = el("span", c); s.style.width = (100 * n / d.total) + "%"; meter.append(s); }
  });
  txt.append(meter);
  box.append(head);

  d.grupos.forEach((g, gi) => {
    const det = el("details", "suite-group");
    if (gi === 0 || g.pruebas.some(p => p.estado === "fallida")) det.open = true;
    const sum = el("summary");
    const aprob = g.pruebas.filter(p => p.estado === "aprobada").length;
    const fall = g.pruebas.filter(p => p.estado === "fallida").length;
    sum.append(el("h4", null, g.titulo), el("span", "sub", g.archivo),
      el("span", "count" + (fall ? " bad" : ""), `${aprob}/${g.pruebas.length}`));
    const ul = el("ul", "test-list");
    g.pruebas.forEach(p => {
      const li = el("li", "test-row " + p.estado);
      li.append(el("span", "dot " + p.estado, ESTADO_SIMBOLO[p.estado]));
      const body = el("div");
      const caso = p.parametro === null || p.parametro === undefined ? "" : ` · caso ${p.parametro === "" ? "vacío" : p.parametro}`;
      body.append(document.createTextNode(p.descripcion + caso));
      body.append(el("span", "test-name", p.nombre));
      if (p.detalle) body.append(el("span", "test-detail", p.detalle));
      li.append(body, el("span", "test-time", `${p.segundos.toFixed(3)} s`));
      ul.append(li);
    });
    det.append(sum, ul);
    box.append(det);
  });
  $("#res-pruebas").replaceChildren(box);
}

function renderDemo(d) {
  const box = el("div", "report");
  const roto = d.llave_recuperada && d.falsificacion_aceptada;
  const { head } = sealHead(roto ? "bad" : "ok",
    roto ? "Ataque exitoso contra la versión débil (ECDSA)" : (d.error ? "La demo no pudo ejecutarse" : "El ataque no se completó"),
    [`${d.segundos} s`, "Llave desechable creada para la demo", "No usa las llaves de la universidad"]);
  box.append(head);
  if (d.error) {
    const err = el("p", "attack-note");
    err.style.cssText = "background:var(--bad-tinte);color:var(--bad)";
    err.append(el("b", null, "Motivo: "), document.createTextNode(d.error),
      document.createTextNode(" · Revisa que las dependencias estén instaladas: pip install -r requirements.txt"));
    box.append(err);
  }

  const tiles = el("div", "attack-tiles");
  [[d.nonce_repetido, "r1 = r2", "el nonce k se repitió"],
   [d.llave_recuperada, "Llave recuperada", "d calculada = d real"],
   [d.falsificacion_aceptada, "Falsificación aceptada", "por la llave pública vulnerable"]].forEach(([v, t, s]) => {
    const tile = el("div", "tile");
    tile.append(el("strong", null, (v ? "Sí · " : "No · ") + t), el("span", null, s));
    tiles.append(tile);
  });
  box.append(tiles);

  const dl = el("dl", "attack-values");
  [["r de la firma 1", d.r1, true], ["r de la firma 2", d.r2, true],
   ["Nonce k recuperado", d.k, false], ["Llave privada d recuperada (desechable)", d.d, false]]
    .forEach(([k, v, same]) => { if (v) dl.append(el("dt", null, k), el("dd", same && d.r1 === d.r2 ? "same" : "", v)); });
  box.append(dl);

  const note = el("p", "attack-note");
  note.append(el("b", null, "Por qué la solución no es vulnerable: "),
    document.createTextNode("Ed25519 calcula el nonce como SHA-512(secreto ‖ mensaje), así que nunca se repite entre documentos distintos y la librería no permite fijarlo."));
  box.append(note);

  const term = el("details", "terminal");
  term.append(el("summary", null, "Ver salida completa del script"), el("pre", null, (d.salida || []).join("\n")));
  box.append(term);
  $("#res-pruebas").replaceChildren(box);
}

async function runPanel(btn, url, render) {
  const panel = $("#panel-pruebas"), msg = $(".msg", panel);
  const btns = panel.querySelectorAll("button");
  btns.forEach(b => (b.disabled = true)); btn.classList.add("busy"); msg.textContent = "";
  const d = await panelPost(url);
  btns.forEach(b => (b.disabled = false)); btn.classList.remove("busy");
  if (d.ok === false && d.mensaje) { msg.textContent = d.mensaje; return; }
  render(d);
  if (window.matchMedia("(max-width: 960px)").matches) $("#res-pruebas").scrollIntoView({ behavior: "smooth" });
}

$("#btn-suite").addEventListener("click", e => runPanel(e.currentTarget, "/api/pruebas/suite", renderSuite));
$("#btn-demo").addEventListener("click", e => runPanel(e.currentTarget, "/api/pruebas/demo", renderDemo));

(async () => {
  try {
    const s = await (await fetch("/api/pruebas/estado")).json();
    $("#tab-btn-pruebas").hidden = !s.disponible;
  } catch { /* sin servidor: la pestaña queda oculta */ }
})();
