// Finds in a text the packages and the models that have a last day. It runs in the browser and sends nothing.

const plain = (name) => name.toLowerCase().replace(/[-_.]+/g, "-");
const get = (of, name) => (Object.hasOwn(of, name) ? of[name] : undefined); // "constructor" is a word of many programs

const NAME = "([A-Za-z0-9](?:[\\w.-]*[A-Za-z0-9])?)\\s*(?:\\[([^\\]]*)\\])?";
const INSTALLS = /\b(?:pip3?|pipx|uvx?|poetry|pdm|conda|mamba)\b.*?\b(?:install|add|with|uvx)\b(.*)/;
const INSTALLED = new RegExp(`^${NAME}(?:$|[=<>~!@;])`);
const IMPORTS = /^\s*(?:from\s+([\w.]+)\s+import\s+(.*)|import\s+(.*))$/;
const NEEDS = new RegExp(`^\\s*(?:-\\s+)?${NAME}\\s*(?:$|[=<>~!@;\\\\].*$|#.*$)`);
const LOCKED = new RegExp(`^\\s*name\\s*=\\s*["']${NAME}["']\\s*$`);
const QUOTED = new RegExp(`["']${NAME}\\s*(?:[=<>~!@;][^"']*)?["']`, "g");

// The names that a line has where a project says what it needs: requirements.txt, pyproject.toml, a lock file,
// an import, or a command that installs.
function wanted(line, inList) {
  const names = [];
  const add = (name, extras) => {
    names.push(plain(name));
    for (const extra of (extras || "").split(",")) if (extra.trim()) names.push(`${plain(name)}[${plain(extra.trim())}]`);
  };
  let m;
  if ((m = line.match(INSTALLS)))
    for (const word of m[1].split(/\s+/)) {
      const one = word.replace(/^["']|["']$/g, "").match(INSTALLED);
      if (one) add(one[1], one[2]);
    }
  else if ((m = line.match(IMPORTS))) {
    if (m[1]) names.push(...m[2].replace(/[()]/g, "").split(",").map((x) => `import ${m[1]}.${x.trim().split(/\s/)[0]}`));
    else names.push(...m[3].split(",").map((x) => `import ${x.trim().split(/\s/)[0]}`));
  } else if ((m = line.match(NEEDS))) {
    add(m[1], m[2]);
    const lock = line.match(LOCKED);
    if (lock) add(lock[1], lock[2]);
  }
  if (inList || /^\s*["'][^"']*["']\s*,?\s*(?:#.*)?$/.test(line))
    for (const one of line.matchAll(QUOTED)) add(one[1], one[2]);
  return names;
}

function look(text, data) {
  const packages = new Map();
  const models = new Map();
  let list = false;
  let section = false;
  let own = false;
  const found = (name, line, by) => {
    if (get(data.packages, name) && !(packages.has(name) && !packages.get(name).by)) packages.set(name, { line, by });
    for (const other of get(data.brings, name) || []) if (!packages.has(other)) packages.set(other, { line, by: by || name });
  };
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.replace(/^\s*(?:#|\/\/|\*|<!--|--\s).*$/, "").replace(/\s(?:#|\/\/)\s.*$/, "");
    if (!line.trim()) return;
    const head = line.match(/^\s*\[+([^\]"']+)\]+\s*$/);
    if (head) section = /dependenc|requires|extras/.test(head[1]);
    if (head) own = /^(project|tool\.poetry)$/.test(head[1]);
    if (own && /^\s*name\s*=/.test(line)) return; // the name of the project itself
    list = list || /\b(?:dependencies|requires|install_requires|extras?_require)\b.*\[/.test(line) || (section && /=\s*\[/.test(line));
    for (const name of wanted(line, list)) {
      if (name.startsWith("import ")) {
        const path = name.slice(7);
        const module = Object.keys(data.modules).filter((x) => path === x || path.startsWith(x + ".")).sort((a, b) => b.length - a.length)[0];
        if (module) found(data.modules[module], i + 1);
      } else found(name, i + 1);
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

if (typeof module !== "undefined") module.exports = { look };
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
  const suggests = (model) => `<span class="quiet">${data.models[model][1] ? `${data.models[model][2]} suggests <code>${esc(data.models[model][1])}</code>` : `${data.models[model][2]} suggests no other`}</span>`;
  const who = (where) => (where ? `<code>${esc(where)}</code>` : "A part inside it");

  const names = Object.keys(data.packages);
  const gone = names.filter((n) => left(first(data.packages[n].asks)) <= 0).length;
  $("count").textContent = `Of the 15,000 most downloaded ones, ${gone} have a model that is gone already${gone < names.length ? `, and ${names.length - gone} more have one that goes soon` : ""}.`;
  $("shelfsum").textContent = `These ${names.length} packages have an AI model with a last day as the default of something. The most downloaded are first, and each one shows its first date.`;
  $("checked").textContent = long(data.checked);
  $("surveyed").textContent = long(data.surveyed);
  $("until").textContent = long(data.until);
  if (data.read > data.surveyed) $("again").textContent = `I read the newest version of these again on ${long(data.read)}${data.missed ? `, but for ${data.missed}` : ""}.`;

  // What was found
  let lines = "";
  function show() {
    const text = $("text").value;
    const { packages, models } = look(text, data);
    const cards = [...packages].map(([name, { line, by }]) => {
      const { version, asks } = data.packages[name];
      return {
        day: dayOf(asks[0][1]),
        html: `<article class="label"><header><h3>${esc(name)}</h3><span class="quiet">${by ? `Comes with ${esc(by)}, line ${line}` : `Line ${line}`}. Version ${esc(version)}, when you do not choose a model:</span></header>${asks
          .map(([where, model]) => `<div class="row"><div>${who(where)} asks for <b>${esc(model)}</b></div>${stamp(dayOf(model))}${suggests(model)}${days(dayOf(model))}</div>`)
          .join("")}</article>`,
        text: asks.map(([where, model]) => `${name}: ${where || "a part inside it"} asks for ${model} when you do not choose, last day ${long(dayOf(model))}`),
      };
    });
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
    const n = packages.size;
    $("sum").textContent = !text.trim()
      ? "Paste something, and the labels come out here."
      : cards.length
        ? [n && `${many(n, "package")} with a date to look at`, models.size && `${many(models.size, "model")} in your own text`].filter(Boolean).join(", and ") + "."
        : `Nothing here has a date that I know. I know ${names.length} packages and ${Object.keys(data.models).length} models.`;
    $("found").innerHTML =
      cards.map((c) => c.html).join("") +
      (cards.length ? `<p>Choose the model yourself and the default does not matter.</p><div><button id="copy" type="button">Copy the list</button></div>` : "");
  }
  $("found").addEventListener("click", (e) => {
    if (e.target.id !== "copy") return;
    navigator.clipboard.writeText(lines).then(() => (e.target.textContent = "Copied"), () => (e.target.textContent = "Your browser did not let me copy"));
  });

  const examples = [
    "# An example. Paste yours over it.\nfastapi\nlangchain-openai\nllama-index\nmem0ai\npsycopg",
    "# A voice agent\nlivekit-agents\nlivekit-plugins-openai\npipecat-ai\ndeep-translator",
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
  for (const name of names) for (const day of new Set(data.packages[name].asks.map((a) => dayOf(a[1])))) counts[day] = (counts[day] || 0) + 1;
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
    const hits = names.filter((n) => bare(n).includes(q) || data.packages[n].asks.some((a) => bare(a[1]).includes(q)));
    const shown = q || all ? hits : hits.slice(0, 12);
    $("shelf").innerHTML = shown.map((n) => `<article><h3><a href="#${esc(n)}">${esc(n)}</a></h3>${stamp(first(data.packages[n].asks))}<div class="quiet">${data.packages[n].asks.map(([where, model]) => `${where ? `<code>${esc(where)}</code>: ` : "Inside it: "}<span>${esc(model)}</span>`).join("<br>")}</div></article>`).join("") || `<p>No package or model with that name is on the shelf.</p>`;
    $("more").hidden = !!q || all;
    $("more").textContent = `Show all ${names.length}`;
  }
  $("find").addEventListener("input", shelf);
  $("more").addEventListener("click", () => { all = true; shelf(); });
  shelf();
}
