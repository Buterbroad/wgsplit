"use strict";
// В Windows окно вызывает функции напрямую, в macOS — через помощника с правами
// администратора; выбор файлов и окна остаются за самим приложением.
const remote = window.go.remote?.App;
const api = window.go.gui?.App ?? new Proxy({}, { get: (_, m) => remote[m]
  ? (...a) => remote[m](...a)
  : async (...a) => JSON.parse(await remote.Call(m, JSON.stringify(a))) });
const $ = (id) => document.getElementById(id);
let state = null, busy = "", logText = "", tab = "";
const open = new Set();
const results = new Map(); // домен -> результат проверки или null, пока идёт

let lang = "ru", words = {};
// t переводит текст; ключ — русская строка, {0}, {1} — подстановки.
const t = (s, ...a) => (words[s] ?? s).replace(/\{(\d)\}/g, (_, i) => a[i]);

// Надписи из index.html запоминаются один раз и переводятся на месте.
const labels = [];
const russian = /[а-яё]/i;
for (const n of document.querySelectorAll("body *")) {
  for (const a of ["placeholder", "aria-label"]) {
    const s = n.getAttribute(a);
    if (s && russian.test(s)) labels.push(() => n.setAttribute(a, t(s)));
  }
  for (const c of n.childNodes) {
    if (c.nodeType !== Node.TEXT_NODE || !russian.test(c.data)) continue;
    const s = c.data.trim(), lead = c.data.startsWith(" ") ? " " : "";
    labels.push(() => { c.data = lead + t(s); });
  }
}

async function setLanguage(code) {
  words = await (await fetch(`locales/${code}.json`)).json();
  lang = code;
  document.documentElement.lang = $("lang").value = code;
  for (const f of labels) f();
  results.clear(); // вердикты пришли на прежнем языке
  renderResults();
  $("ip-direct").textContent = $("ip-tunnel").textContent = "—";
  if (tab === "check") exits();
}

// syncLanguage подхватывает язык, выбранный в другом окне или командой.
async function syncLanguage() {
  if (!state.languageSaved && !state.checker) {
    await api.SetLanguage(lang);
    state = await api.State();
  }
  if (state.language === lang) return;
  await setLanguage(state.language);
  if (state.checker) window.runtime.WindowSetTitle(t("wgsplit — проверка"));
  remote?.UseLanguage(lang);
}

// el создаёт элемент; текст всегда вставляется как текст, не как HTML.
function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k in n && k !== "list") n[k] = v; // list доступно только для чтения
    else n.setAttribute(k, v);
  }
  n.append(...kids.filter((x) => x != null));
  return n;
}

// fill перерисовывает блок, только если его данные изменились: иначе
// ежесекундный опрос сбивал бы фокус и выделение.
function fill(box, key, build) {
  const sig = JSON.stringify([lang, key]);
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  const at = [...box.querySelectorAll("[data-key]")].find((x) => x === document.activeElement)?.dataset.key;
  box.replaceChildren(...build());
  if (at) [...box.querySelectorAll("[data-key]")].find((x) => x.dataset.key === at)?.focus();
}

function size(n) {
  const u = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let i = 0;
  for (; n >= 1024 && i < u.length - 1; i++) n /= 1024;
  return `${n.toLocaleString(lang, { maximumFractionDigits: i ? 1 : 0 })} ${t(u[i])}`;
}
function since(at) {
  const s = Math.max(0, Math.round((Date.now() - new Date(at)) / 1000));
  if (s > 1e9) return null;
  if (s < 60) return t("{0} с", s);
  if (s < 3600) return t("{0} мин", Math.floor(s / 60));
  return t("{0} ч {1} мин", Math.floor(s / 3600), Math.floor((s % 3600) / 60));
}
const ago = (at) => { const s = since(at); return s ? t("{0} назад", s) : t("ещё нет"); };

function notice(text, error = true) {
  const n = el("div", { class: "notice" + (error ? " error" : " done"), role: error ? "alert" : "status" }, el("span", {}, text));
  n.append(el("button", { class: "link", onclick: () => n.remove() }, t("Закрыть")));
  $("notices").append(n);
  while ($("notices").children.length > 4) $("notices").firstChild.remove();
  if (!error) setTimeout(() => n.remove(), 8000);
}

// act выполняет одно изменение за раз и показывает ошибку, если она была.
async function act(label, f) {
  if (busy) return;
  busy = t(label);
  for (const n of document.querySelectorAll("#notices > .error")) n.remove();
  render();
  try { await f(); } catch (e) { notice(String(e?.message ?? e)); }
  busy = "";
  await refresh();
}

const toggle = (on, label, key, f) => el("button", {
  class: "switch", role: "switch", "aria-checked": String(on), "aria-label": label, "data-key": key,
  onclick: (e) => { e.preventDefault(); e.stopPropagation(); f(!on); },
});

const modeName = (m) => m === "all" ? t("Весь трафик через туннель") : m === "russian" ? t("Только российские ресурсы")
  : m === "western" ? t("Только западные ресурсы") : t("Только выбранные сервисы");
const modeHint = (m) => m === "russian" ? t("Сайты и адреса России идут в туннель, остальное напрямую. Для тех, кто сейчас за границей.")
  : m === "western" ? t("В туннель идёт всё, кроме российских и белорусских ресурсов.")
  : t("Сервисы и домены из списков ниже идут в туннель, остальное напрямую.");

let catalog = [], asked = 0;
async function search() {
  const n = ++asked;
  try {
    const found = await api.Catalog($("find").value);
    if (n === asked) catalog = found; // ответ на прежний запрос мог прийти позже
  } catch (e) { notice(String(e?.message ?? e)); }
  render();
}

let adding = ""; // профиль, которому сейчас выбирают назначение
let hints = [], hintsFor = null, picked = -1, hintAsked = 0, hintTimer = 0; // подсказки, их запрос и выбранная строка

// loadHints ищет страны и сервисы по набранному тексту.
async function loadHints() {
  clearTimeout(hintTimer);
  const q = $("target")?.value.trim() ?? "", n = ++hintAsked;
  let found = [];
  try { found = await api.Targets(q); } catch (e) { notice(String(e?.message ?? e)); }
  if (n !== hintAsked) return; // ответ на прежний запрос мог прийти позже
  const taken = new Set(state.profiles.find((p) => p.name === adding)?.targets.map((x) => x.id));
  hints = found.filter((x) => !taken.has(x.id));
  hintsFor = q;
  // Домен или подсеть отправляются как набраны, а из названий сразу выбрано лучшее.
  picked = q && hints.length && !/[.:/]/.test(q) ? 0 : -1;
  drawHints();
}

function drawHints() {
  const box = $("hints"), input = $("target");
  if (!box) return;
  box.replaceChildren(...hints.map((x, i) => el("div", { id: "hint-" + i, class: "hint", role: "option", "aria-selected": String(i === picked),
    onmousedown: (e) => e.preventDefault(), // фокус остаётся в поле
    onclick: () => give(x.id) },
    el("span", { class: "grow" }, x.title), el("span", { class: "dim" }, `${x.kind === "country" ? t("страна") : t("сервис")} · ${x.id}`))));
  box.hidden = !hints.length;
  $("no-hints").hidden = !hintsFor || hints.length > 0;
  input.setAttribute("aria-expanded", String(hints.length > 0));
  if (picked < 0) return input.removeAttribute("aria-activedescendant");
  input.setAttribute("aria-activedescendant", "hint-" + picked);
  $("hint-" + picked).scrollIntoView({ block: "nearest" });
}

function hintKey(e) {
  const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (step && hints.length) {
    e.preventDefault();
    picked = picked < 0 ? (step > 0 ? 0 : hints.length - 1) : (picked + step + hints.length) % hints.length;
    drawHints();
  } else if (e.key === "Escape") {
    e.preventDefault();
    const at = "g:" + adding;
    openTargets("");
    [...document.querySelectorAll("[data-key]")].find((x) => x.dataset.key === at)?.focus();
  }
}

function openTargets(name) {
  adding = name;
  hints = []; hintsFor = null; picked = -1; hintAsked++;
  if ($("target")) $("target").value = "";
  render();
  if (adding) { $("target").focus(); loadHints(); }
}

const give = (id) => act("Применяю…", async () => { await api.Assign(adding, id); adding = ""; });

async function submitTarget(e) {
  e.preventDefault();
  const v = $("target").value.trim();
  if (hintsFor !== v) await loadHints(); // Enter нажат раньше, чем пришли подсказки
  if (!adding || $("target").value.trim() !== v) return;
  const id = hints[picked]?.id ?? v;
  if (id) give(id);
}

// tunnelInfo — состояние туннеля профиля: он главный, дополнительный или не нужен.
function tunnelInfo(p, s) {
  if (!s.running) return null;
  const x = p.name === s.status.profile ? s.status : (s.status.extras ?? []).find((e) => e.profile === p.name);
  if (!x) return null;
  if (x.error) return el("div", { class: "fail" }, t("не поднят: {0}", x.error));
  const peer = x.peers?.[0], shook = peer && since(peer.last_handshake);
  return el("div", { class: shook ? "ok" : "off-verdict" }, shook
    ? t("работает, рукопожатие {0} назад", shook) + ` · ↓ ${size(peer.rx_bytes)}  ↑ ${size(peer.tx_bytes)}` : t("сервер не отвечает"));
}

// targets — что идёт через туннель профиля и чем это дополнить.
function targets(p, s) {
  const main = p.name === s.active;
  const box = [el("div", { class: "chips" },
    main ? el("span", { class: "chip" }, s.allTraffic ? t("Весь трафик через туннель") : modeName(s.mode)) : null,
    ...p.targets.map((x) => el("span", { class: "chip" }, x.title,
      el("button", { class: "link", disabled: !!busy, "aria-label": t("Убрать {0}", x.title), title: t("Убрать {0}", x.title), "data-key": `u:${p.name}:${x.id}`,
        onclick: () => act("Применяю…", () => api.Unassign(x.id)) }, "×"))),
    !main && !p.targets.length ? el("span", { class: "dim" }, t("не используется")) : null,
    el("button", { disabled: !!busy, "aria-expanded": String(adding === p.name), "data-key": "g:" + p.name,
      onclick: () => openTargets(adding === p.name ? "" : p.name) }, adding === p.name ? t("Отмена") : t("+ Направить сюда")))];
  if (adding === p.name) box.push(el("form", { class: "assign", onsubmit: submitTarget },
    el("div", { class: "row" },
      el("input", { id: "target", "data-key": "target", class: "grow", role: "combobox", "aria-expanded": "false", "aria-controls": "hints", "aria-autocomplete": "list",
        placeholder: t("Страна, сервис, домен или подсеть"), "aria-label": t("Страна, сервис, домен или подсеть"), autocomplete: "off", spellcheck: false,
        onkeydown: hintKey, oninput: () => { clearTimeout(hintTimer); hintTimer = setTimeout(loadHints, 120); } }),
      el("button", { class: "primary", disabled: !!busy }, t("Добавить"))),
    el("div", { id: "hints", role: "listbox", "aria-label": t("Страны и сервисы"), hidden: true }),
    el("div", { id: "no-hints", class: "dim", hidden: true }, t("Не найдено. Можно вписать домен или подсеть целиком."))));
  return box;
}

let polling = false;
async function refresh() {
  if (polling) return;
  polling = true;
  try { state = await api.State(); await syncLanguage(); render(); } catch (e) { $("state").textContent = t("Нет данных: {0}", e); }
  polling = false;
}

function render() {
  if (!state) return;
  const s = state, st = s.status, peer = st?.peers?.[0];
  document.body.classList.toggle("checker", s.checker);
  $("power").setAttribute("aria-checked", String(s.running));
  $("power").disabled = !!busy || (!s.running && !s.profiles.length);
  const shook = peer && since(peer.last_handshake);
  $("state").textContent = busy || (!s.running ? t("Туннель выключен") : shook ? t("Туннель работает") : t("Включён, но сервер не отвечает"));
  $("substate").textContent = s.running
    ? `${st.profile} · ${peer?.endpoint ?? ""} · ${modeName(st.mode)} · ${t("включён {0}. Окно можно закрыть: туннель продолжит работать.", since(st.started))}`
    : s.profiles.length ? t("Весь трафик идёт через провайдера") : t("Импортируйте конфиг, чтобы начать");

  fill($("notices-fixed") ?? $("notices").insertBefore(el("div", { id: "notices-fixed" }), $("notices").firstChild), [s.outdated, s.problem, busy], () => [
    s.outdated && !s.checker ? el("div", { class: "notice" }, el("span", {}, t("Служба установлена из другой версии wgsplit.")),
      el("button", { disabled: !!busy, onclick: () => act("Обновление службы…", () => api.Update()) }, t("Обновить службу"))) : null,
    s.problem ? el("div", { class: "notice error" }, el("span", {}, s.problem)) : null,
  ].filter(Boolean));

  $("many").hidden = !s.profiles.length;
  $("many").textContent = s.profiles.length > 1
    ? t("Отмеченный конфиг главный: он работает по режиму с вкладки «Что заворачивать». Остальные включаются вместе с ним, если им что-то направлено.")
    : t("Добавьте ещё один конфиг, чтобы работать через несколько туннелей сразу.");
  // Набранный текст переживает перерисовку; пока выбирают назначение, счётчики стоят.
  const typed = $("target")?.value ?? "";
  const many = s.profiles.length > 1 || s.profiles.some((p) => p.targets.length);
  const live = (x) => x && [x.error, since(x.peers?.[0]?.last_handshake ?? 0), x.peers?.[0]?.rx_bytes, x.peers?.[0]?.tx_bytes];
  fill($("profiles"), [s.profiles, s.active, busy, adding, s.running, s.allTraffic, s.mode, adding || [many && live(st), st?.extras?.map(live)]], () => s.profiles.length ? s.profiles.map((p) => el("div", { class: "item" },
    el("input", { type: "radio", name: "profile", checked: p.name === s.active, disabled: !!busy || !!p.error, "aria-label": p.name, "data-key": "p:" + p.name,
      onchange: () => act("Смена конфига…", () => api.Use(p.name)) }),
    el("div", { class: "grow" }, el("div", { class: "name" }, p.name),
      el("div", { class: p.error ? "fail" : "dim" }, p.error || `${p.protocol} · ${p.endpoint || t("без адреса сервера")} · ${p.ipv6 ? t("IPv4 и IPv6") : t("без IPv6")}`),
      many ? tunnelInfo(p, s) : null, ...(many && !p.error ? targets(p, s) : [])),
    remover(t("Удалить конфиг {0}", p.name), "d:" + p.name, () => act("Удаление…", () => api.DeleteProfile(p.name))),
  )) : [el("div", { class: "empty" }, t("Конфигов пока нет. Подойдёт файл .conf от WireGuard или AmneziaWG либо .vpn из приложения Amnezia."))]);

  if (typed && $("target")) $("target").value = typed;
  if ($("target") && !$("hints").children.length) drawHints();
  $("import").disabled = !!busy;
  $("stats").hidden = !s.running;
  if (s.running) {
    $("handshake").textContent = peer ? ago(peer.last_handshake) : t("ещё нет");
    $("rx").textContent = size(peer?.rx_bytes ?? 0);
    $("tx").textContent = size(peer?.tx_bytes ?? 0);
    $("v6").textContent = st.ipv6 ? t("есть") : t("нет, AAAA скрыты");
  }

  const changeMode = (f) => act("Применяю…", async () => {
    await f();
    if (s.running) notice(t("Режим изменён. Перезапустите браузер, чтобы он забыл старые адреса."), false);
  });
  fill($("modes"), [s.allTraffic, s.mode, busy], () => [
    el("div", { class: "item" }, el("div", { class: "grow" }, el("div", { class: "name" }, t("Весь трафик через туннель")),
      el("div", { class: "dim" }, t("Локальная сеть остаётся доступна напрямую."))),
      toggle(s.allTraffic, t("Весь трафик через туннель"), "all", (v) => changeMode(() => api.SetAllTraffic(v)))),
    ...["selected", "russian", "western"].map((m) => el("label", { class: "item" + (s.allTraffic ? " muted" : "") },
      el("input", { type: "radio", name: "mode", checked: s.mode === m, disabled: !!busy || s.allTraffic, "data-key": "m:" + m,
        onchange: () => changeMode(() => api.SetMode(m)) }),
      el("div", { class: "grow" }, el("div", { class: "name" }, modeName(m)), el("div", { class: "dim" }, modeHint(m))))),
  ]);
  const selected = !s.allTraffic && s.mode === "selected";
  $("services-box").hidden = !selected;
  $("custom-box").hidden = s.allTraffic;
  $("base-date").hidden = s.allTraffic;
  $("base-date").textContent = new Date(s.baseDate) > new Date(0)
    ? t("База сервисов и стран от {0}, обновляется раз в сутки.", new Date(s.baseDate).toLocaleDateString(lang))
    : t("База сервисов и стран встроенная, обновится после включения туннеля.");

  // Без запроса показано то, чего ещё нет в списке, а поиск находит и добавленное.
  const added = (x) => s.services.some((y) => y.id === x.id);
  const query = $("find").value.trim(), fresh = catalog.filter((x) => query || !added(x)).map((x) => ({ ...x, added: added(x) }));
  fill($("catalog"), [fresh, busy], () => fresh.length ? fresh.map((x) => x.added
    ? el("button", { class: "added", disabled: !!busy, "data-key": "a:" + x.id, title: t("Удалить {0}", x.title), "aria-label": t("Удалить {0}", x.title),
      onclick: () => act("Применяю…", () => api.RemoveService(x.id)) }, x.title + " ×")
    : el("button", { disabled: !!busy, "data-key": "a:" + x.id, title: x.site,
      onclick: () => act("Применяю…", async () => { await api.AddService(x.id); if ($("find").value) { $("find").value = ""; search(); } }) }, "+ " + x.title))
    : [el("span", { class: "dim" }, t("Ничего не найдено. Добавьте сайт в свои домены."))]);

  fill($("presets"), [s.presets, s.services, busy], () => s.presets.map((p) => {
    const on = p.rules.filter((r) => r.enabled).length;
    return el("details", { open: open.has(p.id), ontoggle: (e) => open[e.target.open ? "add" : "delete"](p.id) },
      el("summary", { "data-key": "s:" + p.id }, el("div", { class: "grow" }, el("div", { class: "name" }, p.title),
        el("div", { class: "dim" }, p.enabled ? t("правил включено: {0} из {1}", on, p.rules.length) : t("идёт напрямую"))),
        toggle(p.enabled, p.title, "t:" + p.id, (v) => act("Применяю…", () => api.SetPreset(p.id, v)))),
      ...p.rules.map((r) => el("div", { class: "sub" + (p.enabled && r.enabled ? "" : " off") }, el("span", { class: "grow" }, r.name),
        p.enabled ? toggle(r.enabled, r.name, `r:${p.id}:${r.name}`, (v) => act("Применяю…", () => api.SetRule(r.name, v))) : null)));
  }).concat(s.services.map((x) => el("div", { class: "item" },
    el("div", { class: "grow" }, el("div", { class: "name" }, x.title),
      el("div", { class: x.rules ? "dim" : "fail" }, x.rules ? t("правил в базе: {0}", x.rules) : t("нет в базе"))),
    remover(t("Удалить {0}", x.title), "v:" + x.id, () => act("Применяю…", () => api.RemoveService(x.id)))))).concat(s.presets.length || s.services.length ? [] : [el("div", { class: "empty" }, t("Сервисов пока нет. Добавьте их из поиска ниже."))]));
  fill($("custom"), [s.custom, busy], () => s.custom.length ? s.custom.map((r) => el("div", { class: "item" },
    el("span", { class: "grow name" }, r.name),
    remover(t("Удалить {0}", r.name), "x:" + r.name, () => act("Применяю…", () => api.RemoveDomain(r.name))),
    toggle(r.enabled, r.name, "c:" + r.name, (v) => act("Применяю…", () => api.SetRule(r.name, v))),
  )) : [el("div", { class: "empty" }, t("Здесь появятся сайты, которые вы добавите сами."))]);

  const tag = (r) => st?.extras?.length ? ` · ${r.tunnel}` : "";
  const seen = (st?.routes ?? []).filter((r) => r.domains?.length && r.tx_bytes + r.rx_bytes > 0)
    .sort((a, b) => new Date(b.last_seen) - new Date(a.last_seen)).slice(0, 50);
  fill($("live"), [s.running, seen.map((r) => [r, ago(r.last_seen)])], () => seen.length ? seen.map((r) => el("div", { class: "item" },
    el("div", { class: "grow" }, el("div", { class: "name" }, r.domains.slice(0, 3).join(", ") + (r.domains.length > 3 ? t(" и ещё {0}", r.domains.length - 3) : "")),
      el("div", { class: "dim" }, r.prefix.replace(/\/\d+$/, "") + tag(r))),
    el("div", { class: "side" }, el("div", {}, `↓ ${size(r.rx_bytes)}  ↑ ${size(r.tx_bytes)}`), el("div", { class: "dim" }, ago(r.last_seen))),
  )) : [el("div", { class: "empty" }, s.running ? t("Трафика к выбранным сайтам ещё не было.") : t("Туннель выключен."))]);
}

// remover удаляет со второго нажатия, чтобы не терять данные случайно.
function remover(label, key, f) {
  let sure = false;
  const b = el("button", { class: "link", "aria-label": label, "data-key": key, disabled: !!busy, onclick: () => {
    if (sure) return f();
    sure = true;
    b.textContent = t("Точно удалить?");
    b.classList.add("fail");
    setTimeout(() => { sure = false; b.textContent = t("Удалить"); b.classList.remove("fail"); }, 3000);
  } }, t("Удалить"));
  return b;
}

function renderResults() {
  $("results").hidden = !results.size;
  $("results").replaceChildren(...[...results].map(([host, r]) => el("div", { class: "item" },
    el("div", { class: "grow" }, el("div", { class: "name" }, host),
      el("div", { class: "dim" }, r?.routes?.map((x) => `${x.ip}: ${x.error || (x.tunnel && state.status?.extras?.length ? t("туннель {1}, {0} мс", x.ms, x.via) : t(x.tunnel ? "туннель, {0} мс" : "напрямую, {0} мс", x.ms))}`).join(" · ") ?? "")),
    el("div", { class: "side" }, el("div", { class: r ? (r.verdict === "off" ? "off-verdict" : r.verdict) : "dim" }, r ? r.text : t("проверяю…")),
      r?.http ? el("div", { class: "dim" }, t("ответ сайта: HTTP {0}", r.http)) : null))));
}

async function check(host) {
  results.set(host, null);
  renderResults();
  let r;
  try { r = await api.Check(host); } catch (e) { r = { verdict: "fail", text: String(e?.message ?? e), routes: [] }; }
  if (!results.has(host)) return;
  results.set(host, r);
  renderResults();
}

async function exits() {
  for (const id of ["ip-direct", "ip-tunnel"]) $(id).textContent = "…";
  const show = (x) => x.error || (x.country ? `${x.ip} (${x.country})` : x.ip);
  try {
    const x = await api.ExitIPs();
    $("ip-direct").textContent = show(x.direct);
    $("ip-tunnel").textContent = show(x.tunnel);
  } catch (e) { $("ip-direct").textContent = $("ip-tunnel").textContent = t("нет данных"); }
}

async function checkAll() {
  $("all").disabled = true;
  results.clear();
  const base = (r) => r.name.replace(/^\*\./, "");
  const own = state.custom.filter((r) => r.enabled && !r.name.startsWith("*."));
  // В режимах по странам сравниваются российский, белорусский и зарубежный сайты.
  const hosts = state.allTraffic || state.mode !== "selected" ? own.map(base).concat("ya.ru", "onliner.by", "www.youtube.com") : state.presets.filter((p) => p.enabled).map((p) => p.rules.find((r) => r.enabled && !r.name.startsWith("*.")))
    .concat(own).filter(Boolean).map(base).concat(state.services.map((x) => x.site).filter(Boolean));
  // По сайту на каждое назначение: видно, в тот ли туннель оно попало.
  hosts.push(...state.profiles.flatMap((p) => p.targets).map((x) => x.kind === "domain" ? x.id.replace(/^\*\./, "") : x.site).filter(Boolean));
  // Обычный сайт для сравнения: он должен идти напрямую.
  await Promise.all([exits(), ...[...new Set([...hosts, "example.org"])].map(check)]);
  $("all").disabled = false;
  refresh();
}

function renderLog() {
  const lines = logText.trimEnd().split("\n").filter((l) => !$("problems").checked || / level=(WARN|ERROR) /.test(l));
  const box = $("log"), bottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  fill(box, lines, () => lines.map((l) => {
    const m = l.match(/^time=(\S+) level=(\w+) msg=("(?:[^"\\]|\\.)*"|\S+) ?(.*)$/);
    if (!m) return el("div", {}, l);
    const msg = m[3].startsWith('"') ? m[3].slice(1, -1).replaceAll('\\"', '"') : m[3];
    return el("div", { class: m[2] }, `${new Date(m[1]).toLocaleString(lang)}  ${msg}${m[4] ? "  " + m[4] : ""}`);
  }));
  if (bottom) box.scrollTop = box.scrollHeight;
}
async function logs() {
  try { logText = await api.Logs(500); } catch (e) { logText = String(e?.message ?? e); }
  renderLog();
}

function show(name) {
  tab = name;
  for (const b of document.querySelectorAll("[role=tab]")) {
    const on = b.dataset.tab === name;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
    $(b.dataset.tab).hidden = !on;
  }
  if (name === "logs") logs();
  if (name === "check" && $("ip-direct").textContent === "—") exits();
}

for (const b of document.querySelectorAll("[role=tab]")) {
  b.addEventListener("click", () => show(b.dataset.tab));
  b.addEventListener("keydown", (e) => {
    const to = e.key === "ArrowRight" ? b.nextElementSibling : e.key === "ArrowLeft" ? b.previousElementSibling : null;
    if (to) { show(to.dataset.tab); to.focus(); }
  });
}
$("power").addEventListener("click", () => state.running
  ? act("Выключаю…", () => api.Stop())
  : act("Включаю…", async () => { await api.Start(); notice(t("Туннель включён. Перезапустите браузер, чтобы он забыл старые адреса."), false); }));
$("import").addEventListener("click", () => act("Импорт…", async () => {
  const r = await api.Import();
  if (r.added.length) notice(t("Добавлено: {0}", r.added.join(", ")) + (r.warnings.length ? "\n" + r.warnings.join("\n") : ""), false);
}));
let typing;
$("find").addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(search, 200); });
$("add").addEventListener("submit", (e) => {
  e.preventDefault();
  const v = $("domain").value.trim();
  if (v) act("Применяю…", async () => { await api.AddDomain(v, $("subs").checked); $("domain").value = ""; });
});
$("probe").addEventListener("submit", (e) => { e.preventDefault(); const v = $("host").value.trim(); if (v) check(v); });
$("all").addEventListener("click", checkAll);
$("detach").addEventListener("click", () => api.OpenCheckWindow().catch((e) => notice(String(e))));
$("ontop").addEventListener("change", (e) => api.SetOnTop(e.target.checked));
$("problems").addEventListener("change", renderLog);
$("copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(logText); notice(t("Журнал скопирован"), false); } catch (e) { notice(t("Не удалось скопировать: {0}", e)); }
});

let about = null;
async function loadAbout() {
  about = await api.About();
  $("version").textContent = $("about-version").textContent = about.version;
  $("about-commit").textContent = about.commit;
  $("about-commit-box").hidden = !about.commit;
  $("about-platform").textContent = about.platform;
  $("about-go").textContent = about.go;
}
$("repo").addEventListener("click", () => window.runtime.BrowserOpenURL(about.repo));
$("copy-about").addEventListener("click", async () => {
  const s = `wgsplit ${about.version}${about.commit ? ` (${about.commit})` : ""}, ${about.platform}, Go ${about.go}`;
  try { await navigator.clipboard.writeText(s); notice(t("Сведения скопированы"), false); } catch (e) { notice(t("Не удалось скопировать: {0}", e)); }
});

$("lang").addEventListener("change", (e) => act("…", () => api.SetLanguage(e.target.value)));

(async () => {
  const l = await (remote ?? api).Language();
  $("lang").append(...l.list.map((x) => el("option", { value: x.code }, x.name)));
  await setLanguage(l.current);
  await refresh();
  loadAbout().catch((e) => notice(String(e?.message ?? e)));
  search();
  show(state?.checker ? "check" : "tunnel");
})();
setInterval(() => { if (!document.hidden && !busy) { refresh(); if (tab === "logs") logs(); } }, 1000);
