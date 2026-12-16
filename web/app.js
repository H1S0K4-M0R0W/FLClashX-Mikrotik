"use strict";
const $ = (s) => document.querySelector(s),
  root = $("article"),
  side = $("aside"),
  err = $("#error");
let en = localStorage.lang === "en",
  t = (ru, eng) => (en ? eng : ru);
const pages = t(
  "Обзор|Профили|Прокси|Соединения|Правила|Провайдеры|DNS|Конфигурация|Журнал|Диагностика|Настройки|О системе|Сервисы",
  "Overview|Profiles|Proxies|Connections|Rules|Providers|DNS|Configuration|Logs|Diagnostics|Settings|About|Services",
).split("|");
let page = 0,
  statusData = {},
  profile,
  paused = false,
  previous,
  historyData = [],
  busy = false,
  logged = false,
  filter = "",
  sortKey = "download",
  latency = {};
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const btn = (a, l, n = "", v = "", cl = "") =>
  '<button type="button" class="' +
  cl +
  '" data-a="' +
  a +
  '" data-n="' +
  esc(n) +
  '" data-v="' +
  esc(v) +
  '">' +
  esc(l) +
  "</button>";
const box = (h, s) => "<section><h2>" + esc(h) + "</h2>" + s + "</section>",
  row = (s) => '<div class="row">' + s + "</div>",
  pre = (v) =>
    "<pre>" +
    esc(typeof v === "string" ? v : JSON.stringify(v, null, 2)) +
    "</pre>";
const field = (id, l, v = "", type = "text") =>
    "<label>" +
    esc(l) +
    '<input id="' +
    id +
    '" type="' +
    type +
    '" value="' +
    esc(v) +
    '"></label>',
  area = (id, l, v = "", lines = 4) =>
    "<label>" +
    esc(l) +
    '<textarea spellcheck="false" id="' +
    id +
    '" rows="' +
    lines +
    '">' +
    esc(v) +
    "</textarea></label>";
const bytes = (n) => {
    if (n == null) return "—";
    let i = 0;
    while (n >= 1024 && i < 4) {
      n /= 1024;
      i++;
    }
    return n.toFixed(1) + " " + ["B", "KiB", "MiB", "GiB", "TiB"][i];
  },
  date = (n) => (+n ? new Date(n * 1000).toLocaleString() : "—");
async function api(Action, Name = "", Value = "", extra = {}) {
  const res = await fetch("/api", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Router": "1" },
    body: JSON.stringify({ Action, Name, Value, ...extra }),
  });
  if (res.status === 401) location.reload();
  const v = await res.json();
  if (!res.ok) throw Error(v.error);
  return v;
}
function error(e) {
  err.textContent = e.message;
}
function theme() {
  document.documentElement.className = localStorage.theme || "auto";
  $("#theme").textContent = "◐ " + document.documentElement.className;
}
theme();
$("#lang").textContent = en ? "RU" : "EN";
$("#lang").onclick = () => {
  localStorage.lang = en ? "ru" : "en";
  location.reload();
};
$("#theme").onclick = () => {
  localStorage.theme = { auto: "dark", dark: "light", light: "auto" }[
    localStorage.theme || "auto"
  ];
  theme();
};
$("#menu").onclick = () => {
  if (logged) side.hidden = !side.hidden;
};
async function init() {
  const s = await api("session");
  if (!localStorage.lang && s.language === "en") {
    localStorage.lang = "en";
    location.reload();
    return;
  }
  if (!s.ok) {
    root.innerHTML =
      '<section class="login"><h2>' +
      t("Администратор", "Administrator") +
      "</h2><form>" +
      (s.setup ? field("token", "/data/setup-token", "", "password") : "") +
      field(
        "password",
        s.setup
          ? t("Новый пароль, от 12 символов", "New password, 12+ characters")
          : t("Пароль", "Password"),
        "",
        "password",
      ) +
      '<button class="primary">' +
      t("Войти", "Sign in") +
      "</button></form></section>";
    $("form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        await api("login", "", "", {
          Token: $("#token")?.value,
          Password: $("#password").value,
        });
        location.reload();
      } catch (e) {
        error(e);
      }
    };
    return;
  }
  logged = true;
  side.hidden = innerWidth < 761;
  await show(0);
}
function summary(p) {
  if (!p) return "";
  const m = p.Meta || {},
    used = +m.upload || 0,
    total = +m.total,
    spent = used + (+m.download || 0);
  return (
    "<p>" +
    esc(m["flclashx-servicename"] || m["profile-title"] || p.Name) +
    " · " +
    esc(m.announce) +
    "</p>" +
    (total
      ? bytes(spent) +
        " / " +
        bytes(total) +
        " · " +
        t("Осталось ", "Remaining ") +
        bytes(Math.max(0, total - spent))
      : "") +
    "<p>" +
    t("Срок действия", "Expires") +
    " " +
    date(m.expire) +
    (+m.expire > 0 && m.expire * 1000 < Date.now() + 604800000 ? " ⚠" : "") +
    "</p><small>" +
    t("Обновление", "Updated") +
    " " +
    date(p.Last) +
    " → " +
    date(p.Next) +
    "</small>"
  );
}
function overview() {
  const s = statusData,
    now = Date.now(),
    delta = previous ? (now - previous.now) / 1000 : 0,
    speed = (k) =>
      delta && s[k] >= previous[k] ? (s[k] - previous[k]) / delta : null;
  let up = speed("up"),
    down = speed("down");
  previous = { ...s, now };
  if (up != null && down != null) historyData.push([up, down]);
  else historyData = [];
  if (historyData.length > 60) historyData.shift();
  const cards = [
    ["Mihomo", s.running ? "● Online" : "○ Offline"],
    [t("Профиль", "Profile"), s.active || "—"],
    [t("Режим", "Mode"), s.mode || "—"],
    [pages[3], s.count ?? "—"],
    ["↓ " + bytes(s.down), bytes(down) + "/s"],
    ["↑ " + bytes(s.up), bytes(up) + "/s"],
    ["RAM · Go", s.diagnostics.RSS],
    ["RAM · Mihomo", bytes(s.memory?.inuse)],
    ["Uptime", s.uptime + " s"],
    ["Mixed", s.mixed || "—"],
    [pages[2], s.selected || "—"],
    ["Latency", s.delay ? s.delay + " ms" : "—"],
  ];
  const order =
    JSON.parse(localStorage.cards || "null") || cards.map((_, i) => i);
  root.innerHTML =
    box(
      "Mihomo " + (s.version?.version || ""),
      row(
        btn("start", t("Запуск", "Start"), "", "", "primary") +
          btn("stop", t("Стоп", "Stop")) +
          btn("restart", t("Перезапуск", "Restart")) +
          ["rule", "global", "direct"]
            .map((x) => btn("mode", x, "", x, s.mode===x?"picked":""))
            .join(""),
      ),
    ) +
    '<div class="grid">' +
    order
      .filter((i) => cards[i])
      .map(
        (i) =>
          "<section><small>" +
          esc(cards[i][0]) +
          "</small><output>" +
          esc(cards[i][1]) +
          "</output></section>",
      )
      .join("") +
    "</div>" +
    box(
      t("Скорость · ↓ синий / ↑ зелёный", "Speed · ↓ blue / ↑ green"),
      '<canvas width="1000" height="180"></canvas>',
    ) +
    box(
      s.active || t("Нет активного профиля", "No active profile"),
      summary(s.profiles[s.active]) + btn("nav", pages[1], 1),
    ) +
    "<small>FlClashX Router " +
    s.app +
    " · " + esc(s.diagnostics.gateway) + "</small>";
  const c = $("canvas").getContext("2d"),
    max = Math.max(1, ...historyData.flat());
  ["#18ad90", "#3979ff"].forEach((color, i) => {
    c.strokeStyle = color;
    c.lineWidth = 3;
    c.beginPath();
    historyData.forEach((p, j) => c.lineTo(j * 16.8, 176 - (p[i] * 170) / max));
    c.stroke();
  });
}
function editor(p = {}) {
  profile = p;
  root.innerHTML = box(
    p.Name || pages[1],
    field("name", t("Название", "Name"), p.Name) +
      '<label>'+t("Маршрутизация","Routing")+'<select id="strategy">'+strategyOptions(p.Strategy||"")+'</select></label>'+
      field("url", "HTTPS URL", p.URL, "password") +
      field(
        "hours",
        t(
          "Интервал, ч · 0 провайдер · −1 выкл.",
          "Hours · 0 provider · −1 off",
        ),
        p.Hours ?? 0,
        "number",
      ) +
      field("ua", "User-Agent", p.UA) +
      area(
        "headers",
        "HTTP headers · JSON",
        JSON.stringify(p.Headers || {}),
        2,
      ) +
      field("file", "YAML", "", "file") +
      area(
        "raw",
        t(
          "Исходный YAML · пустое поле загружает URL",
          "Source YAML · blank fetches URL",
        ),
        p.Raw,
        12,
      ) +
      area(
        "override",
        t("Переопределения YAML", "YAML overrides"),
        p.Override,
      ) +
      area(
        "rules",
        t("Правила · # отключает строку", "Rules · # disables a line"),
        p.Rules?.join("\n"),
      ) +
      row(
        btn("save", t("Сохранить", "Save"), "", "", "primary") +
          btn("validate", t("Проверить", "Validate")) +
          btn("clear", t("Сбросить настройки", "Reset overrides")) +
          btn("export", "YAML") +
          btn("nav", pages[1], 1),
      ),
  );
  root.insertAdjacentHTML(
    "beforeend",
    '<details><summary>YAML</summary><pre id="preview"></pre></details>',
  );
  const preview = () => {
    $("#preview").innerHTML = highlight($("#raw").value.slice(0, 64000));
  };
  $("#raw").oninput = preview;
  preview();
  $("#file").onchange = async (e) => {
    $("#raw").value = await e.target.files[0].text();
    preview();
  };
}
function strategyOptions(current) {
  return [["",t("По умолчанию","Default")],["auto",t("FASTEST · этот профиль","FASTEST · this profile")],["pool",t("FASTEST · общий пул","FASTEST · shared pool")],["original",t("Правила подписки","Subscription rules")]].map(([key,title])=>'<option value="'+key+'" '+(current===key?'selected':'')+'>'+title+'</option>').join("")
}
function profiles() {
  const members=Object.values(statusData.profiles).filter(p=>p.Strategy==='pool')
  root.innerHTML=box(pages[1],
    row(btn("new",t("+ Добавить","+ Add"),"","","primary")+(statusData.canImport?btn("import-legacy",t("Импорт подписок из ENV","Import subscriptions from ENV")):""))+
    '<p class="hint">'+t("В общем пуле FASTEST сравнивает узлы всех включённых в него профилей. Для пула активируйте любой его профиль.","FASTEST compares all nodes in the shared pool. Activate any member to use it.")+'</p>'+
    (members.length?'<small>'+esc(members.map(p=>p.Name).join(" · "))+'</small>':""))+
    Object.values(statusData.profiles).sort((a,b)=>Number(b.Name===statusData.active)-Number(a.Name===statusData.active)).map(p=>{
      const active=p.Name===statusData.active
      return '<section class="'+(active?'active-profile':'')+'">'+row('<h2>'+esc(p.Name)+'</h2>'+(active?'<span class="badge">'+t('Активен','Active')+'</span>':''))+
      summary(p)+'<div class="policy"><label>'+t("Маршрутизация","Routing")+'<select data-name="'+esc(p.Name)+'">'+strategyOptions(p.Strategy)+'</select></label>'+btn('strategy',t("Применить","Apply"),p.Name)+'</div>'+
      row(btn("edit",t("Изменить","Edit"),p.Name)+(active?'':btn('activate',t('Включить','Activate'),p.Name,'','primary'))+(p.URL?btn('refresh',t('Обновить','Update'),p.Name):'')+(active?'':btn('delete',t('Удалить','Delete'),p.Name)))+
      (p.History?.length?'<details class="history"><summary>'+t('История обновлений','Update history')+'</summary>'+pre(p.History.join('\n'))+'</details>':'')+'</section>'
    }).join("")
}
function link(v) {
  return /^https:\/\//i.test(v)
    ? '<a rel="noreferrer" target="_blank" href="' +
        esc(v) +
        '">' +
        esc(v) +
        "</a>"
    : esc(v);
}
async function proxies() {
  const {data,descriptions,global}=await api("proxies")
  const nodes=data.proxies, mode=statusData.mode
  const isManaged=nodes.FCX?.all?.includes("FASTEST") && nodes.FASTEST?.all
  const managed=isManaged&&mode==="rule"
  const group=managed?nodes.FCX:mode==="global"?nodes.GLOBAL:null
  const automatic=!!group&&group.now==="FASTEST"
  const current=automatic?nodes.FASTEST?.now:group?.now
  const delay=n=>latency[n]??nodes[n]?.history?.at(-1)?.delay??null
  const format=n=>delay(n)>0?delay(n)+" ms":delay(n)===null?"—":t("Нет ответа","Timeout")
  const controls=box(pages[2],field("search",t("Поиск","Search"),filter)+row(btn("batch",t("Измерить все","Test all"))+btn("refresh-nodes",t("Обновить","Refresh"))))
  let banner=""
  if(managed){
    banner='<section class="choice"><small>'+t("Маршрут по умолчанию · правило MATCH","Default route · MATCH rule")+'</small>'+
      row('<h2>'+esc(current||"—")+'</h2><span class="badge">'+esc(format(current))+'</span>')+
      row(btn("select",automatic?"✓ FASTEST":"FASTEST","FCX","FASTEST",automatic?"picked":"primary")+
      '<span>'+ (automatic?t("Автовыбор каждые 5 минут","Automatic selection every 5 minutes"):t("Выбран вручную","Manual selection"))+'</span>')+'</section>'
  }else if(mode!=="rule"||isManaged){
    banner=box(t("Режим","Mode")+" · "+mode,(isManaged?btn("mode",t("Вернуться к FASTEST в режиме rule","Use FASTEST in rule mode"),"","rule","primary"):""))
  }else{
    banner=box(t("Правила профиля","Profile rules"),t("Выбор в GLOBAL действует в режиме global. Включите FASTEST в профиле для автоматической маршрутизации.","GLOBAL applies in global mode. Enable FASTEST in Profiles for automatic routing.")+row(btn("nav",pages[1],1)))
  }
  const groups=managed?[nodes.FCX]:mode==="global"?[nodes.GLOBAL].filter(Boolean):mode==="direct"?[]:Object.values(nodes).filter(g=>g.all&&(!global||g.name!=="GLOBAL"))
  root.innerHTML=banner+controls+groups.map(g=>{
    const names=g.all.filter(n=>!managed||n!=="FASTEST")
    const label=managed?t("Серверы","Servers")+" · "+names.length:g.name+" · "+g.type+" → "+g.now
    return '<details open><summary>'+esc(label)+" "+esc(descriptions[g.name])+'</summary>'+names.sort((a,b)=>(Number(delay(a))||Infinity)-(Number(delay(b))||Infinity)).map(n=>{
      const v=nodes[n]||{},selected=managed?current===n:g.now===n
      return '<div class="row item '+(selected?'chosen':'')+'"><i aria-hidden="true"></i><span>'+esc(n)+'<small>'+esc(v.type)+' '+esc(descriptions[n])+' '+esc((v.history||[]).slice(-5).map(h=>h.delay).join(" · "))+'</small></span>'+
        btn("delay",format(n),n)+
        (g.type==="Selector"?btn("select",selected?(managed&&automatic?t("Авто · закрепить","Auto · pin"):t("✓ Выбран","✓ Selected")):t("Выбрать","Select"),g.name,n,selected?"picked":""):"")+'</div>'
    }).join("")+'</details>'
  }).join("")
  search()
}
async function diagnostics(){
 const s=statusData,r=await api("diagnostics")
 const expiry=s.diagnosticExpiry
 root.innerHTML=box("TPROXY · "+t("Перехват пакетов","Packet interception"),
 '<p>'+esc(r.gateway)+'</p><div class="grid">'+["tcp","udp"].map(k=>'<section><small>'+k.toUpperCase()+'</small><output>'+esc(r.packets?.[k]??"—")+'</output></section>').join("")+'</div>'+
 '<small>'+t("Счётчики перехвата с запуска контейнера. Рост не подтверждает получение ответа.","Intercepted packets since startup. Counts do not confirm a reply.")+'</small>'+pre(r.flows||{})+row(btn("nav",t("Обновить","Refresh"),9)+btn("report",t("Скачать отчёт","Download report"))))+
 box("API · read-only",pre("GET /api/v1/diagnostics")+
 '<p>'+t("Токен действует 30 минут. Новый токен заменяет старый. При HTTP используйте только доверенную сеть.","Valid for 30 minutes. Creating another token revokes the old one. Use HTTP only on a trusted network.")+'</p>'+
 (expiry?'<small>'+t("Действует до ","Expires ")+esc(date(expiry))+'</small>':'')+
 row(btn("issue-diagnostics",t("Создать токен","Create token"),"","","primary")+btn("issue-routes",t("Токен с именами прокси","Token with proxy names"))+btn("revoke-diagnostics",t("Отозвать","Revoke")))+
 '<div id="issued"></div>')+box("Linux",pre(s.diagnostics))
}
function search() {
  const el = $("#search");
  if (!el) return;
  el.oninput = () => {
    filter = el.value;
    document
      .querySelectorAll(".item")
      .forEach(
        (e) =>
          (e.hidden = !e.textContent
            .toLowerCase()
            .includes(filter.toLowerCase())),
      );
  };
  el.oninput();
}
async function connections() {
  const v = await api("connections");
  if (page !== 3) return;
  const list = (v.connections || [])
    .filter((x) =>
      JSON.stringify(x).toLowerCase().includes(filter.toLowerCase()),
    )
    .sort((a, b) => b[sortKey] - a[sortKey]);
  if (!$("#table")) {
    root.innerHTML =
      box(
        pages[3],
        field("search", t("Поиск", "Search"), filter) +
          row(
            btn("pause", "Ⅱ / ▶") +
              btn("close", t("Закрыть все", "Close all")) +
              btn("sort", "↑", "", "upload") +
              btn("sort", "↓", "", "download"),
          ),
      ) + '<section id="table"></section>';
    $("#search").oninput = (e) => {
      filter = e.target.value;
    };
  }
  $("#table").innerHTML =
    "<small>" +
    Math.min(300, list.length) +
    " / " +
    list.length +
    "</small><table><tr><th>Host</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Rule</th><th>Chain</th><th>↑</th><th>↓</th><th>s</th><th></th></tr>" +
    list
      .slice(0, 300)
      .map((x) => {
        const m = x.metadata;
        return (
          "<tr>" +
          [
            m.sniffHost || m.host,
            m.sourceIP + ":" + m.sourcePort,
            m.destinationIP + ":" + m.destinationPort,
            m.network + " " + m.type,
            x.rule + " " + x.rulePayload,
            [...(x.chains||[])].reverse().join(" → "),
            bytes(x.upload),
            bytes(x.download),
            Math.floor((Date.now() - Date.parse(x.start)) / 1000),
          ]
            .map((y) => "<td>" + esc(y) + "</td>")
            .join("") +
          "<td>" +
          btn("close", "×", x.id) +
          "</td></tr>"
        );
      })
      .join("") +
    "</table>";
}
async function show(i) {
  page = +i;
  paused = false;
  filter = "";
  err.textContent = "";
  root.textContent = "…";
  $("h1").textContent = pages[page];
  $("nav").innerHTML = pages
    .map((p, j) =>
      btn(
        "nav",
        String(j + 1).padStart(2, "0") + "　" + p,
        j,
        "",
        j === page ? "active" : "",
      ),
    )
    .join("");
  statusData = await api("status");
  const s = statusData,
    p = s.profiles[s.active];
  switch (page) {
    case 0:
      overview();
      break;
    case 1:
      profiles();
      break;
    case 2:
      await proxies();
      break;
    case 3:
      await connections();
      break;
    case 4:
    case 7:
      if (!p) {
        profiles();
        break;
      }
      profile = await api("get", s.active);
      if (page === 4) {
        root.innerHTML =
          box(
            pages[4],
            area(
              "rules",
              t(
                "По строке на правило · # отключает",
                "One per line · # disables",
              ),
              profile.Rules?.join("\n"),
              9,
            ) + btn("saveRules", t("Сохранить", "Save")),
          ) + box("Mihomo", pre(await api("rules")));
      } else {
        const live = await api("runtime", p.Name);
        root.innerHTML =
          box(
            p.Name,
            row(
              btn("edit", t("Редактор", "Editor"), p.Name) +
                btn("runtimeExport", t("Экспорт", "Export"), p.Name),
            ),
          ) +
          '<div class="pair">' +
          box("Source", pre(profile.Raw)) +
          box("Runtime", pre(live)) +
          "</div>" +
          box(
            t(
              "Различия строк без учёта порядка",
              "Line differences ignoring order",
            ),
            pre(yamlDiff(profile.Raw, live)),
          );
      }
      break;
    case 5:
      root.innerHTML = box(
        p?.Name || "—",
        Object.entries(p?.Meta || {})
          .map(([k, v]) => "<p>" + esc(k) + " · " + link(v) + "</p>")
          .join(""),
      );
      if (s.running)
        for (const k of ["proxies", "rules"]) {
          const a = await api("providers/" + k);
          root.innerHTML += box(
            k,
            Object.values(a.providers || {})
              .map((x) =>
                row(
                  esc(x.name) +
                    " " +
                    esc(x.updatedAt) +
                    btn("provider", "↻", x.name, k),
                ),
              )
              .join(""),
          );
        }
      break;
    case 6:
      root.innerHTML = box(
        "DNS · redir-host",
        field("domain", "Domain") +
          btn("dns", "Lookup") +
          btn("edit", pages[7], s.active) +
          '<div id="result"></div>',
      );
      break;
    case 8:
      root.innerHTML = box(
        pages[8],
        pre(((await api("logs")) || []).join("\n")),
      );
      break;
    case 9:
      await diagnostics()
      break;
    case 10:
      root.innerHTML = box(
        pages[10],
        field(
          "cards",
          t("Карточки 0–11 в порядке показа", "Card IDs 0–11 in display order"),
          (
            JSON.parse(localStorage.cards || "null") || [
              0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
            ]
          ).join(","),
        ) +
          row(
            btn("cards", t("Сохранить", "Save")) +
              btn("backup", t("Копия профилей", "Backup profiles")) +
              btn("reset-hwid", t("Сброс HWID", "Reset HWID")) +
              btn("logout", t("Выход", "Logout")),
          ) +
          field(
            "restore",
            t("Восстановить профили", "Restore profiles"),
            "",
            "file",
          ),
      );
      $("#restore").onchange = async (e) => {
        try {
          if (confirm("Restore?")) {
            await api("restore", "", "", {
              Backup: JSON.parse(await e.target.files[0].text()),
            });
            await show(1);
          }
        } catch (e) {
          error(e);
        }
      };
      break;
    case 12: return await services();
    case 11:
      root.innerHTML = box(
        "FlClashX Router " + s.app,
        pre(s.version || "Mihomo offline") + "GPL-3.0 · RouterOS UNVERIFIED",
      );
  }
}
function download(text, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text]));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-a]");
  if (!el || busy) return;
  const { a, n, v } = el.dataset;
  busy = true;
  err.textContent = "";
  el.disabled = true;
  try {
    switch (a) {
      case "nav":
        if (innerWidth < 761) side.hidden = true;
        return await show(n);
      case "strategy":
        await api(a,n,el.parentElement.querySelector("select").value)
        return await show(1)
      case "probe":return void runTests(n);
      case "issue-routes":
      case "issue-diagnostics":{
        const result=await api(a)
        statusData.diagnosticExpiry=result.expires
        await diagnostics()
        $("#issued").innerHTML=field("temporary",t("Скопируйте сейчас. Повторный показ невозможен.","Copy now. Shown once."),result.token,"password")+btn("copy-key",t("Выделить токен","Select token"))
        $("#temporary").readOnly=true
        return
      }
      case "copy-key":$("#temporary").type="text";$("#temporary").select();return
      case "report":return download(JSON.stringify(await api("diagnostics"),null,2),"fcx-diagnostics.json")
      case "refresh-nodes":return await proxies()
      case "import-legacy":
        if (!confirm(t("Загрузить подписки SUB из ENV с HWID этого экземпляра? Провайдер может зарегистрировать новое устройство.", "Fetch SUB subscriptions using this instance’s HWID? The provider may register a new device."))) return;
        await api(a);
        return await show(1);
      case "new":
        return editor();
      case "edit":
        return editor(await api("get", n));
      case "clear":
        $("#override").value = "";
        return;
      case "export":
        return download($("#raw").value, "profile.yaml");
      case "runtimeExport":
        return download(await api("runtime", n), "runtime.yaml");
      case "backup":
        return download(JSON.stringify(await api(a)), "profiles.json");
      case "validate":
        await api(a, "", "", { Profile: readProfile() });
        el.textContent = "✓ OK";
        return;
      case "save":
        await api("save", "", "", { Profile: readProfile() });
        return await show(1);
      case "saveRules":
        profile.Rules = $("#rules").value.split("\n");
        await api("save", "", "", { Profile: profile });
        break;
      case "dns":
        $("#result").innerHTML = pre(await api(a, $("#domain").value));
        return;
      case "cards":
        localStorage.cards = JSON.stringify(
          $("#cards")
            .value.split(",")
            .map(Number)
            .filter((x) => Number.isInteger(x) && x >= 0 && x < 12),
        );
        return await show(0);
      case "pause":
        paused = !paused;
        el.textContent = paused ? "▶" : "Ⅱ";
        return;
      case "sort":
        sortKey = v;
        return await connections();
      case "batch":
      case "delay":
        for (const name of a === "batch"
          ? new Set(
              [...document.querySelectorAll("[data-a=delay]")].map(
                (b) => b.dataset.n,
              ),
            )
          : [n]) {
          try {
            latency[name] = (await api("delay", name)).delay;
          } catch {
            latency[name] = "×";
          }
        }
        return await proxies();
      default:
        if (
          (["delete", "reset-hwid"].includes(a) || (a === "close" && !n)) &&
          !confirm(el.textContent + "?")
        )
          return;
        await api(a, n, v);
        if (a === "logout") return location.reload();
    }
    await show(page);
  } catch (e) {
    error(e);
  } finally {
    busy = false;
    el.disabled = false;
  }
});
setInterval(async () => {
  if (logged && page===12 && !document.hidden && !busy && !testing && !refreshing) {refreshing=true;try{await updateServices()}catch(e){error(e)}finally{refreshing=false}return}
  if (!logged || document.hidden || busy || paused || ![0, 2, 3].includes(page))
    return;
  busy = true;
  try {
    if(page===2){
      if(!root.querySelector(".choice")||document.activeElement?.id==="search")return
      const next=await api("status")
      if(next.selected!==statusData.selected||next.mode!==statusData.mode){statusData=next;await proxies()}
    } else if (page === 3) await connections();
    else {
      statusData = await api("status");
      overview();
    }
  } catch (e) {
    error(e);
  } finally {
    busy = false;
  }
}, 3000);
init().catch(error);

let refreshing = false, testing = false, serviceState, serviceEpoch = 0;
const icons = {OpenAI:"✳", YouTube:"▶", Telegram:"➤", Gemini:"✦", Discord:"◉", Instagram:"◎", WhatsApp:"✆", TikTok:"♪", X:"𝕏"};
async function services() {
  serviceEpoch++;
  const data = await api("services");
  if (page !== 12) return;
  root.innerHTML = '<section class="service-head"><div class="row"><h2>'+esc(data.source)+'</h2><small>'+
    t("Снимок RouterOS","RouterOS snapshot")+' · '+Object.values(data.catalog).flat().length+' '+t("доменов","domains")+'</small></div>'+
    '<div id="route-summary"></div><div class="row"><select id="test-route" aria-label="'+t("Маршрут теста","Test route")+'"><option value="">'+
    t("Выбранный узел","Selected node")+'</option><option value="DIRECT">DIRECT</option></select>'+
    btn("probe",t("Проверить все","Test all"),"","","primary")+'<small id="progress" role="status"></small></div>'+
    '<small>'+t("HTTPS через выбранный узел. Проверка не определяет доступность контента в регионе. В строках показаны маршруты и трафик открытых соединений.","HTTPS via selected node. This does not test regional availability. Rows show live routes and bytes of open connections.")+'</small></section>'+
    '<section class="service-list"></section>';
  paintServices(data);
}
function paintServices(data) {
  if (page!==12 || !$("#route-summary")) return;
  serviceState=data;
  const stats=data.services||{}, names=[...data.order];
  if (stats.other) names.push("other");
  $("#route-summary").innerHTML=
    '<small>FASTEST</small><h2>'+esc(data.fastest||"—")+'</h2><small>'+t("Выбран","Selected")+' · '+esc(data.selected||"—")+
    '　 TCP + UDP · '+esc(data.connections??"—")+'　 Sniffer · '+(data.sniffing==null?"—":data.sniffing?"ON":"OFF")+'</small>';
  const list=$(".service-list");
  const open=new Set([...list.querySelectorAll("details[open]")].map(e=>e.dataset.key));
  const focus=document.activeElement?.closest(".svc")?.querySelector("button")?.dataset.n;
  list.innerHTML=names.map(name=>{
    const v=stats[name], test=data.tests[name], domains=data.catalog[name]||[];
    const title=name==="other"?t("Прочие","Other"):name==="OpenAI"?"ChatGPT · OpenAI":name;
    const routes=Object.entries(v?.routes||{}).map(([label,n])=>esc(label)+" × "+n).join(" · ");
    const state=test?.pending?"pending":test?.error?"failed":test?.ms?"passed":"idle";
    const caption=test?.pending?"…":test?.error?t("Ошибка","Failed"):test?.ms?test.ms+t(" мс"," ms"):t("Проверить","Test");
    return '<div class="svc '+state+'"><span class="svc-icon" aria-hidden="true">'+esc(icons[name]||name[0].toUpperCase())+'</span>'+
      '<details data-key="'+esc(name)+'" '+(open.has(name)?"open":"")+'><summary>'+esc(title)+'<small>'+(routes||t("Нет соединений","No connections"))+'</small></summary>'+
      '<small>'+esc(domains.join(" · "))+'</small>'+
      (test?'<small>'+esc(test.host)+' → '+esc(test.route)+' · '+esc(date(test.time))+'</small>':"")+'</details>'+
      '<small class="volume">'+(v?'TCP '+v.tcp+' · UDP '+v.udp+'<br>↓ '+bytes(v.download)+' ↑ '+bytes(v.upload):"")+'</small>'+
      (domains.length?btn("probe",caption,name,"","measure"):"")+'</div>';
  }).join("");
  for(const button of root.querySelectorAll("[data-a=probe]")){
    button.disabled=testing||!data.running||!!data.tests[button.dataset.n]?.pending;
    if(button.dataset.n===focus && !button.disabled)button.focus({preventScroll:true});
  }
}
async function updateServices(){
  const epoch=serviceEpoch, data=await api("services");
  if(epoch===serviceEpoch && !testing)paintServices(data);
}
async function runTests(name){
  if(testing)return;
  const epoch=serviceEpoch, route=$("#test-route").value;
  if(!route && !serviceState.selected){error(Error(t("Нет выбранного узла. Включите FASTEST или явно выберите DIRECT.","Enable FASTEST or explicitly select DIRECT.")));return}
  testing=true;
  const queue=name?[name]:[...serviceState.order], total=queue.length;
  const alive=()=>page===12 && epoch===serviceEpoch;
  try {
    paintServices(serviceState);
    while(queue.length && alive()){
      const batch=queue.splice(0,3);
      $("#progress").textContent=(total-queue.length-batch.length)+" / "+total;
      for(const key of batch){
        if(!alive())return;
        await api("probe-service",key,route);
      }
      let data;
      do {
        if(!alive())return;
        data=await api("services");
        if(!alive())return;
        paintServices(data);
        if(!batch.some(key=>data.tests[key]?.pending))break;
        await new Promise(resolve=>setTimeout(resolve,700));
      } while(alive());
    }
    if(alive())$("#progress").textContent=total+" / "+total;
  } catch(e){if(alive())error(e)}
  finally{testing=false;if(alive())paintServices(serviceState)}
}
