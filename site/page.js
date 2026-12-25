// Finds in a text the packages and the models that have a last day. It runs in the browser and sends nothing.

const plain = (name) => name.toLowerCase().replace(/[-_.]+/g, "-");
const get = (of, name) => (Object.hasOwn(of, name) ? of[name] : undefined); // "constructor" is a word of many programs

// Versions, in the order of Python: 1.0.dev1, 1.0a1, 1.0rc1, 1.0, 1.0.post1.
const VERSION = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+.*)?$/i;
function parts(version) {
  const [, epoch, numbers, pre, preNumber, dash, post, postNumber, dev, devNumber] = version.trim().match(VERSION) || [, 0, "0"];
  const after = dash !== undefined || post !== undefined;
  const stage = pre ? { a: 1, b: 2 }[pre[0].toLowerCase()] || 3 : dev && !after ? 0 : 4;
  return [+(epoch || 0), numbers.split(".").map(Number), stage, +(preNumber || 0), after ? +(dash || postNumber || 0) : -1, dev ? +(devNumber || 0) : Infinity];
}
function compare(one, other) {
  const a = parts(one);
  const b = parts(other);
  for (let i = 0; i < Math.max(a[1].length, b[1].length); i++) if (a[0] === b[0] && (a[1][i] || 0) !== (b[1][i] || 0)) return (a[1][i] || 0) - (b[1][i] || 0);
  for (const i of [0, 2, 3, 4, 5]) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return 0;
}

// What a line says of the version: { at } is one, { under } is the first that it does not take, and nothing is the newest.
function wants(text) {
  const inner = text.match(/\bversion\s*=\s*["']([^"']*)["']/);
  const said = (inner ? inner[1] : text).split(/;|\s--?\w/)[0].replace(/^\s*=\s*(?=["'])/, "").replace(/["'()\s\\]/g, "");
  let out;
  for (const one of said.split(",")) {
    const m = one.match(/^(===?|~=|<=|<|\^|~|=|>=|>|!=)?v?(\d+(?:\.\d+)*)([\w!+-]*(?:\.(?:post|dev)\d*)?)(\.\*)?$/i);
    if (!m) continue;
    const [, sign = "", numbers, more, any] = m;
    const n = numbers.split(".").map(Number);
    const next = (i) => ({ under: [...n.slice(0, i), n[i] + 1].join(".") });
    if (any && sign !== "!=") out = next(n.length - 1);
    else if (["", "==", "===", "<="].includes(sign)) out = { at: numbers + more };
    else if (sign === "<") out = { under: numbers + more };
    else if (sign === "~=") out = next(Math.max(n.length - 2, 0));
    else if (sign === "^") out = next(Math.max(n.findIndex((x) => x), 0));
    else if (sign === "~") out = next(Math.min(1, n.length - 1));
    else if (sign === "=") out = n.length > 2 ? { at: numbers + more } : next(n.length - 1); // conda
  }
  return out;
}

// Which of the states of a package it is: "since" has the first version of each one, the oldest first.
function state(since, want) {
  let i = since.length - 1;
  if (want) while (i >= 0 && (want.at ? compare(since[i][0], want.at) > 0 : compare(since[i][0], want.under) >= 0)) i--;
  return i;
}

const NAME = "([A-Za-z0-9](?:[\\w.-]*[A-Za-z0-9])?)\\s*(?:\\[([^\\]]*)\\])?";
const INSTALLS = /\b(?:pip3?|pipx|uvx?|poetry|pdm|conda|mamba)\b.*?\b(?:install|add|with|uvx)\b(.*)/;
const INSTALLED = new RegExp(`^${NAME}($|[=<>~!@;].*$)`);
const IMPORTS = /^\s*(?:from\s+([\w.]+)\s+import\s+(.*)|import\s+(.*))$/;
const NEEDS = new RegExp(`^\\s*(?:-\\s+)?${NAME}\\s*($|\\\\$|(?:[<>~!@;(]|==|=\\s*["'{\\d]).*$)`);
const LISTED = new RegExp(`^[\\s│├└─]*${NAME}\\s+v?(\\d+\\.[\\w.!+]+)\\s*$`); // pip list, uv tree
const LOCKED = new RegExp(`^\\s*name\\s*=\\s*["']${NAME}["']\\s*$`);
const QUOTED = new RegExp(`["']${NAME}\\s*([=<>~!@;(][^"']*)?["']`, "g");

// The names that a line has where a project says what it needs, each with what it says of the version: requirements.txt,
// pip freeze, pyproject.toml, a lock file, or a command that installs. An import gives a module.
function wanted(line, inList) {
  const found = [];
  const add = (name, extras, version) => {
    const want = wants(version || "");
    found.push({ name: plain(name), want });
    for (const extra of (extras || "").split(",")) if (extra.trim()) found.push({ name: `${plain(name)}[${plain(extra.trim())}]`, want });
  };
  let m;
  if ((m = line.match(INSTALLS)))
    for (const word of m[1].split(/\s+/)) {
      const one = word.replace(/^["']|["']$/g, "").match(INSTALLED);
      if (one) add(one[1], one[2], one[3]);
    }
  else if ((m = line.match(IMPORTS))) {
    if (m[1]) for (const x of m[2].replace(/[()]/g, "").split(",")) found.push({ module: `${m[1]}.${x.trim().split(/\s/)[0]}` });
    else for (const x of m[3].split(",")) found.push({ module: x.trim().split(/\s/)[0] });
  } else if ((m = line.match(LOCKED))) add(m[1], m[2]);
  else if ((m = line.match(LISTED) || line.match(NEEDS))) add(m[1], m[2], m[3]);
  if (inList || /^\s*["'][^"']*["']\s*,?\s*$/.test(line)) for (const one of line.matchAll(QUOTED)) add(one[1], one[2], one[3]);
  return found;
}

function look(text, data) {
  const packages = new Map();
  const models = new Map();
  let list = false;
  let section = "";
  let locked;
  const found = (name, line, want, by) => {
    const had = packages.get(name);
    if (get(data.packages, name) && (!had || (had.by && !by) || (want && !had.want && !by))) packages.set(name, { line, want, by });
    for (const other of get(data.brings, name) || []) if (!packages.has(other)) packages.set(other, { line, by: by || name });
  };
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.replace(/^\s*(?:#|\/\/|\*|<!--|--\s).*$/, "").replace(/\s(?:#|\/\/)\s.*$/, "").replace(/\s#.*$/, "");
    if (!line.trim()) return;
    const head = line.match(/^\s*\[+([^\]"']+)\]+\s*$/);
    if (head) section = head[1];
    if (/^(project|tool\.poetry)$/.test(section) && /^\s*(?:name|version)\s*=/.test(line)) return; // of the project itself
    const version = section === "package" && line.match(/^\s*version\s*=\s*["']([^"']+)["']\s*$/);
    if (version) {
      if (locked && packages.has(locked)) packages.get(locked).want = { at: version[1] };
      return;
    }
    list = list || /\b(?:dependencies|requires|install_requires|extras?_require)\b.*\[/.test(line) || (/dependenc|requires|extras/.test(section) && /=\s*\[/.test(line));
    for (const { name, module, want } of wanted(line, list)) {
      if (module) {
        const of = Object.keys(data.modules).filter((x) => module === x || module.startsWith(x + ".")).sort((a, b) => b.length - a.length)[0];
        if (of) found(data.modules[of], i + 1);
      } else {
        found(name, i + 1, want);
        locked = name;
      }
    }
    if (list && /\]/.test(line.replace(/\[[^\]]*\]/g, ""))) list = false;
    for (const m of line.matchAll(/[A-Za-z][\w.:@/-]*\w/g)) {
      const word = m[0].toLowerCase();
      const name = [word, word.replace(/^.*\//, ""), word.replace(/^.*:/, "")].find((x) => get(data.models, x));
      if (!name || models.has(name)) continue;
      const before = line.slice(0, m.index).trimEnd().slice(-1);
      // "o1" and "o3" are also names of variables.
      if (name.length < 4 && !/["'`=:]/.test(before)) continue;
      models.set(name, i + 1);
    }
  });
  return { packages, models };
}

if (typeof module !== "undefined") module.exports = { look, compare, wants, state };
else {
  const $ = (id) => document.getElementById(id);
  const data = JSON.parse($("data").textContent);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  const now = new Date();
  const today = Date.UTC(now.getFullYear(), now.getMonth(), now.getDate());
  const at = (day) => Date.UTC(+day.slice(0, 4), day.slice(5, 7) - 1, +day.slice(8));
  const left = (day) => Math.round((at(day) - today) / 864e5); // on its last day it is gone
  const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  const long = (day) => `${+day.slice(8)} ${MONTHS[day.slice(5, 7) - 1]} ${day.slice(0, 4)}`;
  const stamp = (day) => `<span class="stamp${left(day) <= 0 ? " gone" : ""}">${+day.slice(8)} ${MONTHS[day.slice(5, 7) - 1].slice(0, 3)} ${day.slice(0, 4)}</span>`;
  const many = (n, one, more) => `${n} ${n === 1 ? one : more || one + "s"}`;
  const days = (day) => {
    const n = left(day);
    return `<span class="days${n <= 0 ? " gone" : ""}">${n < 0 ? `gone for ${many(-n, "day")}` : n ? `${many(n, "day")} left` : "gone today"}</span>`;
  };
  const dayOf = (model) => data.models[model][0];
  const first = (asks) => asks.map((a) => dayOf(a[1])).sort()[0];
  // What a package asks for since one of its versions, the newest one if none is said. A day that is far is left out.
  const asksOf = (name, i = data.packages[name].since.length - 1) => (data.packages[name].since[i] || [0, []])[1].map((k) => data.packages[name].asks[k]).filter((ask) => left(dayOf(ask[1])) <= 180);
  // How the same place goes on in the versions that came later.
  const later = (name, i, [where, model]) => {
    const { since, version } = data.packages[name];
    const shares = (ask) => ask[0].split(" ").some((x) => x && x !== "..." && where.split(" ").includes(x));
    // A class can choose several models, one for each of its uses.
    const same = asksOf(name, i).filter(shares).length === 1 ? shares : (ask) => ask[1] === model;
    let last = i;
    for (let j = i + 1; j < since.length; j++) if (asksOf(name, j).some(same)) last = j;
    if (last < since.length - 1) return `Not any more since ${since[last + 1][0]}.`;
    const now = asksOf(name).filter(same).map((ask) => ask[1]);
    return now.includes(model) ? "" : `In ${version}, the newest, it is ${now[0]}, which ${left(dayOf(now[0])) <= 0 ? "is gone too" : `goes on ${long(dayOf(now[0]))}`}.`;
  };
  const suggests = (model, more = "") => `<span class="quiet">${more && `<b>${esc(more)}</b> `}${data.models[model][1] ? `${data.models[model][2]} suggests <code>${esc(data.models[model][1])}</code>` : `${data.models[model][2]} suggests no other`}</span>`;
  const who = (where, code = esc) => {
    const some = where.split(" ").filter((x) => x && x !== "...").map(code);
    if (!some.length) return "A part inside it asks for";
    if (where.endsWith("...")) return `${some.join(", ")} and others ask for`;
    return some.length > 1 ? `${some.slice(0, -1).join(", ")} and ${some.at(-1)} ask for` : `${some[0]} asks for`;
  };
  const code = (s) => `<code>${esc(s)}</code>`;
  const few = (rows) => (rows.length > 4 ? `${rows.slice(0, 3).join("")}<details><summary>${rows.length - 3} more</summary>${rows.slice(3).join("")}</details>` : rows.join(""));

  const every = Object.keys(data.packages);
  const names = every.filter((n) => asksOf(n).length);
  const gone = names.filter((n) => left(first(asksOf(n))) <= 0).length;
  const soon = names.filter((n) => left(first(asksOf(n))) > 0 && first(asksOf(n)) <= data.until).length;
  const has = (asks) => asks.some((a) => dayOf(a[1]) <= data.until);
  const before = every.filter((n) => !has(asksOf(n)) && data.packages[n].since.some((_, i) => has(asksOf(n, i)))).length;
  $("count").textContent = `Of the 15,000 most downloaded ones, ${gone} have a model that is gone already${soon ? `, and ${soon} more have one that goes by ${long(data.until)}` : ""}. Another ${before} had one in an older version.`;
  $("shelfsum").textContent = `These ${names.length} packages have an AI model with a last day as the default of something, in their newest version. The most downloaded are first, and each one shows its first date.`;
  $("checked").textContent = long(data.checked);
  $("surveyed").textContent = long(data.surveyed);
  if (data.read > data.surveyed) $("again").textContent = `I looked for new versions of them on ${long(data.read)}${data.missed ? `, and could not read ${data.missed}` : ""}.`;

  // What was found
  let lines = "";
  function show() {
    const text = $("text").value;
    const { packages, models } = look(text, data);
    const cards = [];
    const fine = [];
    for (const [name, { line, want, by }] of packages) {
      const { version, since } = data.packages[name];
      const i = state(since, want);
      const asks = asksOf(name, Math.max(i, 0));
      if (!want && !asks.length) fine.push(`<b>${esc(name)}</b> before ${esc(since.at(-1)[0])}`);
      if (!asks.length) continue;
      const said = !want ? `Version ${version}, the newest` : want.under ? `Below ${want.under}` : `Version ${want.at}`;
      const read = i < 0 ? `, is older than the ones that I read. In ${since[0][0]}` : want?.at && compare(want.at, version) > 0 ? `. In ${version}, the newest that I read` : "";
      cards.push({
        day: dayOf(asks[0][1]),
        html: `<article class="label"><header><h3>${esc(name)}</h3><span class="quiet">${by ? `Comes with ${esc(by)}, line ${line}` : `Line ${line}`}. ${esc(said + read)}, when you do not choose a model:</span></header>${few(asks.map((ask) => `<div class="row"><div>${who(ask[0], code)} <b>${esc(ask[1])}</b></div>${stamp(dayOf(ask[1]))}${suggests(ask[1], later(name, Math.max(i, 0), ask))}${days(dayOf(ask[1]))}</div>`))}</article>`,
        text: asks.map((ask) => [`${name}${want?.at ? ` ${want.at}` : ""}: ${who(ask[0], String)} ${ask[1]} when you do not choose, last day ${long(dayOf(ask[1]))}.`, later(name, Math.max(i, 0), ask)].join(" ").trim()),
      });
    }
    if (models.size)
      cards.push({
        day: [...models.keys()].map(dayOf).sort()[0],
        html: `<article class="label"><header><h3>In your text</h3><span class="quiet">The models that you name yourself:</span></header>${[...models]
          .map(([model, line]) => `<div class="row"><div>Line ${line}: <b>${esc(model)}</b></div>${stamp(dayOf(model))}${suggests(model)}${days(dayOf(model))}</div>`)
          .join("")}</article>`,
        text: [...models].map(([model, line]) => `line ${line}: ${model}, last day ${long(dayOf(model))}`),
      });
    cards.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));
    lines = cards.flatMap((c) => c.text).join("\n");
    const n = cards.length - (models.size ? 1 : 0);
    $("sum").textContent = !text.trim()
      ? "Paste something, and the labels come out here."
      : cards.length
        ? [n && `${many(n, "package")} with a date to look at`, models.size && `${many(models.size, "model")} in your own text`].filter(Boolean).join(", and ") + "."
        : `Nothing here has a date that I know. I know ${every.length} packages and ${Object.keys(data.models).length} models.`;
    $("found").innerHTML =
      cards.map((c) => c.html).join("") +
      (fine.length ? `<p>Fine in the newest version, but not in the older ones: ${fine.join(", ")}. Paste the output of <code>pip freeze</code> and I will look at yours.</p>` : "") +
      (cards.length ? `<p>Choose the model yourself and the default does not matter.</p><div><button id="copy" type="button">Copy the list</button></div>` : "");
  }
  $("found").addEventListener("click", (e) => {
    if (e.target.id !== "copy") return;
    navigator.clipboard.writeText(lines).then(() => (e.target.textContent = "Copied"), () => (e.target.textContent = "Your browser did not let me copy"));
  });

  const examples = [
    "# An example. Paste yours over it.\nfastapi\nlangchain-openai\nllama-index\nmem0ai\npsycopg",
    "# With the versions of pip freeze\ncrewai==1.10.0\nhaystack-ai==2.18.0\nmem0ai==0.1.118\nopenai-agents==0.9.0",
    '# Your code works too\nfrom google.adk.models.anthropic_llm import AnthropicLlm\nfrom smolagents import LiteLLMModel\n\nGUARD = {"model": "gpt-4.1-mini", "confidence_threshold": 0.7}',
  ];
  let example = 0;
  // An address that ends in "#mem0ai" is for that package.
  const asked = () => { const name = plain(location.hash.slice(1)); return get(data.packages, name) ? name : ""; };
  $("text").value = asked() || examples[0];
  addEventListener("hashchange", () => { if (asked()) { $("text").value = asked(); show(); $("tool").scrollIntoView(); } });
  $("text").addEventListener("input", show);
  $("clear").addEventListener("click", () => { $("text").value = ""; show(); $("text").focus(); });
  $("next").addEventListener("click", () => { example = (example + 1) % examples.length; $("text").value = examples[example]; show(); });
  $("file").addEventListener("change", async (e) => {
    const texts = await Promise.all([...e.target.files].map((f) => f.text()));
    e.target.value = "";
    if (texts.length) { $("text").value = texts.join("\n"); show(); }
  });
  show();

  $("guards").innerHTML = [...Array(20)].map((_, i) => `<i${i < 14 ? "" : ' class="let"'}></i>`).join("") + "<span>14 still stop it</span><span>6 let it through</span>";

  // What goes next
  const byDay = {};
  for (const [model, [day, use, maker]] of Object.entries(data.models)) if (left(day) > 0) ((byDay[day] ||= {})[maker] ||= []).push(model);
  const counts = {};
  for (const name of names) for (const day of new Set(asksOf(name).map((a) => dayOf(a[1])))) counts[day] = (counts[day] || 0) + 1;
  const most = Math.max(1, ...Object.keys(byDay).map((day) => counts[day] || 0));
  const next = Object.keys(byDay).sort();
  // The day that is printed on top: the one to come that touches more packages.
  const big = [...next].sort((a, b) => (counts[b] || 0) - (counts[a] || 0))[0];
  if (big) {
    const wide = '<br class="wide">';
    $("print").innerHTML = `BEST ${wide}BEFORE<br>${+big.slice(8)} ${MONTHS[big.slice(5, 7) - 1].slice(0, 3).toUpperCase()} ${wide}${big.slice(0, 4)}`;
    $("print").setAttribute("aria-label", `Best before ${long(big)}`);
  }
  const rows = (some) => some.map((day) => `<div>${stamp(day)}<div class="names">${Object.entries(byDay[day]).map(([maker, models]) => `${maker}: ${models.sort().map((m) => `<code>${esc(m)}</code>`).join(", ")}`).join("<br>")}</div>${counts[day] ? `<div class="bar"><i style="width:${(62 * counts[day]) / most}%"></i>${many(counts[day], "package")}</div>` : ""}</div>`).join("");
  const near = next.filter((day) => left(day) <= 40);
  $("dates").innerHTML = rows(near.length ? near : next.slice(0, 3));
  $("later").innerHTML = rows(near.length ? next.slice(near.length) : next.slice(3));

  // The whole shelf
  let all = false;
  function shelf() {
    const bare = (s) => s.toLowerCase().replace(/[-_.\s]/g, "");
    const q = bare($("find").value);
    const hits = q ? every.filter((n) => bare(n).includes(q) || asksOf(n).some((a) => bare(a[1]).includes(q))) : names;
    const shown = q || all ? hits : hits.slice(0, 12);
    const card = (n) => {
      const asks = asksOf(n);
      const { since } = data.packages[n];
      const what = (some) => some.map(([where, model]) => `${where ? where.split(" ").map((x) => (x === "..." ? "and others" : code(x))).join(", ").replace(", and", " and") + ": " : "Inside it: "}<span>${esc(model)}</span>`).join("<br>");
      return asks.length ? `${stamp(first(asks))}<div class="quiet">${what(asks)}</div>` : `<b>Not any more since ${esc(since.at(-1)[0])}</b><div class="quiet">Before:<br>${what(asksOf(n, since.length - 2))}</div>`;
    };
    $("shelf").innerHTML = shown.map((n) => `<article><h3><a href="#${esc(n)}">${esc(n)}</a></h3>${card(n)}</article>`).join("") || `<p>No package or model with that name is on the shelf.</p>`;
    $("more").hidden = !!q || all;
    $("more").textContent = `Show all ${names.length}`;
  }
  $("find").addEventListener("input", shelf);
  $("more").addEventListener("click", () => { all = true; shelf(); });
  shelf();
}
