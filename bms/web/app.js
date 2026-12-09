"use strict";

const app = document.querySelector("#app");
const notice = document.querySelector("#notice");
let portal, account, data, section, tab, noticeTimer;
const sections = {
  user: {"Dashboard": ["Overview", "Widgets"], "Equipment": ["All equipment", "By space"]},
  admin: {"System": ["Overview", "Command log"], "Properties": ["Entities", "Assign assets"],
          "Equipment": ["Assets", "Device tokens"], "Accounts": ["Users", "Permissions"]}
};
const kinds = ["organization", "location", "building", "apartment", "room", "zone"];
const parents = {location: ["organization"], building: ["location"], apartment: ["building"],
                 room: ["building", "apartment"], zone: ["location", "building", "apartment"]};

function h(tag, attrs = {}, ...children) {
  const element = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key.startsWith("on")) element.addEventListener(key.slice(2), value);
    else if (value !== undefined && value !== false) element.setAttribute(key, value === true ? "" : value);
  }
  element.append(...children.flat().filter(child => child !== null && child !== undefined));
  return element;
}

function message(text) {
  clearTimeout(noticeTimer);
  notice.textContent = text;
  if (text) noticeTimer = setTimeout(() => { notice.textContent = ""; }, 6000);
}

async function api(path, body) {
  const response = await fetch("/api/" + path, body === undefined ? {} : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)
  });
  const result = await response.json();
  if (!response.ok) {
    if (response.status === 401 && path !== "login") signIn();
    throw new Error(result.error);
  }
  return result;
}

function button(text, onclick, cls = "button") {
  return h("button", {type: "button", class: cls, onclick}, text);
}

function field(label, input) {
  return h("label", {}, h("span", {}, label), input);
}

function input(name, type = "text", attrs = {}) {
  return h("input", {name, type, required: true, ...attrs});
}

function select(name, options, placeholder = "Select…") {
  return h("select", {name, required: true}, h("option", {value: ""}, placeholder),
           options.map(([key, value]) => h("option", {value: key}, value)));
}

function panel(title, ...children) {
  return h("section", {class: "panel"}, h("h2", {}, title), ...children);
}

function form(fields, caption, callback) {
  return h("form", {onsubmit: async event => {
    event.preventDefault();
    const target = event.currentTarget;
    const submit = target.querySelector("[type=submit]");
    submit.disabled = true;
    try { await callback(Object.fromEntries(new FormData(target)), target); }
    catch (error) { message(error.message); }
    finally { submit.disabled = false; }
  }}, ...fields, h("button", {type: "submit", class: "button primary"}, caption));
}

function signIn() {
  account = null;
  app.replaceChildren(h("main", {class: "sign-in"}, panel(
    portal === "admin" ? "System administration" : "Building Management",
    form([field("Email", input("email", "email", {autocomplete: "username"})),
          field("Password", input("password", "password", {autocomplete: "current-password"}))], "Sign in",
    async values => {
      await api("login", values);
      await enter();
      message("");
    })
  )));
}

async function enter() {
  account = await api("account");
  section = Object.keys(sections[portal])[0];
  tab = sections[portal][section][0];
  await reload();
}

async function reload() {
  data = await api("data");
  render();
}

function navigate(next, nextTab) {
  section = next;
  tab = nextTab || sections[portal][section][0];
  render();
}

function render() {
  const sidebar = Object.keys(sections[portal]).map(name =>
    h("button", {class: name === section ? "active" : "", "aria-current": name === section ? "page" : undefined,
                 onclick: () => navigate(name)}, name));
  const tabs = sections[portal][section].map(name =>
    h("button", {class: name === tab ? "active" : "", "aria-current": name === tab ? "page" : undefined,
                 onclick: () => navigate(section, name)}, name));
  app.replaceChildren(h("div", {class: "shell"},
    h("aside", {}, h("div", {class: "brand"}, "Building", h("br"), "Management"),
      h("nav", {"aria-label": "Main navigation"}, sidebar),
      h("div", {class: "account"}, h("span", {}, account.email),
        button("Sign out", async () => {
          try { await api("logout", {}); signIn(); } catch (error) { message(error.message); }
        }, "sign-out"))),
    h("div", {class: "workspace"}, h("header", {}, h("nav", {"aria-label": "Section navigation"}, tabs),
      button("Refresh", () => reload().catch(error => message(error.message)))),
      h("main", {}, h("h1", {}, tab === "Overview" ? section : tab), portal === "admin" ? adminPage() : userPage()))));
}

function pathFor(id) {
  const parts = [];
  let entity = data.entities.find(item => item.id === id);
  while (entity) {
    parts.unshift(entity.name);
    const parent = entity.parent_id;
    entity = data.entities.find(item => item.id === parent);
  }
  return parts.join(" / ");
}

function options(items, formatter) {
  return items.map(item => [item.id, formatter(item)]);
}

function table(headers, rows, empty) {
  if (!rows.length) return h("p", {class: "muted"}, empty);
  return h("div", {class: "table"}, h("table", {},
    h("thead", {}, h("tr", {}, headers.map(title => h("th", {scope: "col"}, title)))),
    h("tbody", {}, rows.map(row => h("tr", {}, row.map(value => h("td", {}, value)))))));
}

function mutate(action, values, reloadAfter = true) {
  return api("admin/" + action, values).then(async result => {
    if (reloadAfter) await reload();
    message("Saved.");
    return result;
  });
}

function adminPage() {
  const assets = options(data.assets, item => item.name);
  const entities = options(data.entities, item => pathFor(item.id));
  const spaces = options(data.entities.filter(item => item.kind !== "organization"), item => pathFor(item.id));
  const users = options(data.users, item => item.email);
  if (tab === "Overview") {
    return h("div", {class: "grid"}, ...[
      ["Properties", data.entities.length, "Entities"], ["Equipment", data.assets.length, "Assets"],
      ["Accounts", data.users.length, "Users"]
    ].map(([title, count, page]) => panel(title, h("strong", {class: "reading"}, count),
      button("Manage " + page.toLowerCase(), () => navigate(title, page)))));
  }
  if (tab === "Command log") {
    return panel("Recent commands", table(["Time", "Account", "Asset", "Command"], data.audit.map(item =>
      [new Date(item.created * 1000).toLocaleString(), item.actor,
       data.assets.find(asset => asset.id === item.asset)?.name || item.asset, item.action]), "No commands recorded."));
  }
  if (tab === "Entities") {
    const kind = select("kind", kinds.map(item => [item, item]));
    const parent = select("parent", [], "No parent");
    parent.required = false;
    kind.addEventListener("change", () => {
      const valid = data.entities.filter(item => parents[kind.value]?.includes(item.kind));
      parent.replaceChildren(...select("parent", options(valid, item => pathFor(item.id)), "Select a parent").children);
      parent.disabled = kind.value === "organization";
      parent.required = !parent.disabled;
    });
    return h("div", {class: "stack"}, panel("Add an entity", form([
      field("Type", kind), field("Name", input("name")), field("Parent", parent)], "Add entity", values => mutate("entity", values))),
      panel("Property hierarchy", table(["Path", "Type"], data.entities.map(item => [pathFor(item.id), item.kind])
        .sort((a,b) => a[0].localeCompare(b[0])), "No entities registered.")));
  }
  if (tab === "Assign assets") {
    return panel("Move an asset", form([field("Asset", select("asset", assets)),
      field("New location or space", select("entity", spaces))], "Move asset", values => mutate("move", values)));
  }
  if (tab === "Assets") {
    return h("div", {class: "stack"}, panel("Register an asset", form([
      field("Name", input("name")), field("Equipment type", select("kind", Object.entries(data.kinds))),
      field("Location or space", select("entity", spaces))], "Register asset", values => mutate("asset", values))),
      panel("Registered assets", table(["Asset", "Type", "Location"], data.assets.map(asset =>
        [asset.name, data.kinds[asset.kind] || asset.kind, pathFor(asset.entity_id)]), "No assets registered.")));
  }
  if (tab === "Device tokens") {
    const output = h("pre", {class: "token", hidden: true});
    return h("div", {class: "stack"}, panel("Pair a device",
      h("p", {class: "muted"}, "Issuing a token replaces any existing token for the selected asset."),
      form([field("Asset", select("asset", assets))], "Issue token", async values => {
        const result = await mutate("issue", values, false);
        output.hidden = false;
        output.textContent = "Device token\n" + result.token;
      }), output),
      panel("Registered devices", table(["Asset", "Credential", "Action"], data.devices.map(device => [
        data.assets.find(asset => asset.id === device.asset_id)?.name,
        device.active ? "Active" : "Revoked",
        device.active ? button("Revoke", async () => {
          try { await mutate("revoke-device", {asset: device.asset_id}); } catch (error) { message(error.message); }
        }) : "—"
      ]), "No devices registered.")));
  }
  if (tab === "Users") {
    return h("div", {class: "stack"}, panel("Add an account", form([
      field("Email", input("email", "email")), field("Initial password", input("password", "password", {minlength: "12"})),
      field("System administrator", input("admin", "checkbox", {required: false}))], "Create account",
      values => mutate("user", {...values, admin: values.admin === "on"}))),
      panel("Reset a password", form([field("Account", select("user", users)),
        field("New password", input("password", "password", {minlength: "12"}))], "Reset password",
        values => mutate("password", values))),
      panel("Accounts", table(["Email", "System access"], data.users.map(user =>
        [user.email, user.admin ? "Administrator" : "User"]), "No accounts.")));
  }
  const scope = select("scope", [["entity", "Property or space"], ["asset", "Asset"]]);
  const target = select("target", []);
  scope.addEventListener("change", () => {
    target.replaceChildren(...select("target", scope.value === "entity" ? entities : assets).children);
  });
  return h("div", {class: "stack"}, panel("Grant access", form([
    field("Account", select("user", users)), field("Scope", scope), field("Target", target),
    field("Access level", select("role", [["view", "View readings"], ["control", "View and control"]]))],
    "Save permission", values => mutate("grant", values))),
    panel("Permissions", table(["Account", "Scope", "Access", "Action"], data.grants.map(grant => [
      data.users.find(item => item.id === grant.user_id)?.email,
      grant.scope === "entity" ? pathFor(grant.scope_id) : data.assets.find(item => item.id === grant.scope_id)?.name,
      grant.role,
      button("Revoke", async () => {
        try { await mutate("revoke-grant", {user: grant.user_id, scope: grant.scope, target: grant.scope_id}); }
        catch (error) { message(error.message); }
      })
    ]), "No permissions granted.")));
}

async function saveLayout(layout) {
  await api("dashboard", {layout});
  await reload();
}

function widgetCard(item, index) {
  const widget = data.widgets.find(entry => entry.id === item.widget);
  const asset = data.assets.find(entry => entry.id === item.asset);
  const amount = asset?.status[widget?.metric];
  const edit = tab === "Widgets";
  const change = async delta => {
    const layout = data.layout.slice();
    const [moved] = layout.splice(index, 1);
    if (delta !== null) layout.splice(index + delta, 0, moved);
    try { await saveLayout(layout); } catch (error) { message(error.message); }
  };
  return panel(widget?.label || "Widget unavailable", h("p", {class: "muted"}, asset?.name || "Asset unavailable"),
    h("div", {class: "reading"}, typeof amount === "number" ? amount.toFixed(widget.decimals) + " " + widget.unit : "—"),
    edit ? h("div", {class: "actions"},
      index > 0 ? button("Move earlier", () => change(-1)) : null,
      index < data.layout.length - 1 ? button("Move later", () => change(1)) : null,
      button("Remove", () => change(null))) : null);
}

function equipment(asset) {
  const controls = asset.control && asset.status.writable ? asset.controls.map(control => {
    const fieldInput = control.options ? select("value", Object.entries(control.options)) :
      input("value", "number", {min: control.min, max: control.max, step: control.step});
    return form([field(control.label, fieldInput)], "Apply", async values => {
      await api("command", {asset: asset.id, key: control.key, value: Number(values.value)});
      await reload();
      message("Command queued.");
    });
  }) : [];
  const readings = data.widgets.filter(widget => typeof asset.status[widget.metric] === "number");
  return panel(asset.name, h("p", {class: "muted"}, pathFor(asset.entity_id)),
    h("p", {class: asset.status.online ? "online" : "muted"}, asset.status.online ? "Online" : "Offline"),
    ...readings.map(widget => h("p", {}, widget.label + " · " + asset.status[widget.metric].toFixed(widget.decimals) + " " + widget.unit)),
    asset.status.command ? h("p", {}, "Last command · " + asset.status.command.result) : null, ...controls);
}

function userPage() {
  if (section === "Equipment") {
    if (!data.assets.length) return panel("No equipment available", h("p", {}, "Equipment appears here when access is granted."));
    if (tab === "By space") {
      const groups = Map.groupBy ? Map.groupBy(data.assets, asset => asset.entity_id) : new Map(
        [...new Set(data.assets.map(asset => asset.entity_id))].map(id => [id, data.assets.filter(asset => asset.entity_id === id)]));
      return h("div", {class: "stack"}, [...groups].map(([id, assets]) =>
        h("section", {}, h("h2", {}, pathFor(id)), h("div", {class: "grid"}, assets.map(equipment)))));
    }
    return h("div", {class: "grid"}, data.assets.map(equipment));
  }
  const layout = data.layout.filter(item => tab === "Widgets" ||
    (data.widgets.some(widget => widget.id === item.widget) && data.assets.some(asset => asset.id === item.asset)));
  const cards = h("div", {class: "grid"}, layout.map(item => widgetCard(item, data.layout.indexOf(item))));
  if (tab === "Overview") {
    return layout.length ? cards : panel("Your dashboard is empty", button("Configure widgets", () => navigate("Dashboard", "Widgets")));
  }
  const widget = select("widget", options(data.widgets, item => item.label));
  const asset = select("asset", []);
  widget.addEventListener("change", () => {
    const metric = data.widgets.find(item => item.id === widget.value)?.metric;
    asset.replaceChildren(...select("asset", options(data.assets.filter(item => item.metrics.includes(metric)), item => item.name)).children);
  });
  return h("div", {class: "stack"}, panel("Add a widget", form([field("Widget", widget), field("Asset", asset)],
    "Add widget", values => saveLayout([...data.layout, {...values, id: crypto.randomUUID()}]))), cards);
}

(async () => {
  try {
    ({portal} = await api("portal"));
    await enter();
  } catch (error) {
    if (!portal || account) message(error.message);
  }
})();

setInterval(async () => {
  if (!account || portal !== "user" || tab !== "Overview" || document.hidden) return;
  try {
    const next = await api("data");
    if (tab === "Overview" && account) {
      data = next;
      const main = app.querySelector("main");
      main.replaceChildren(h("h1", {}, section), userPage());
    }
  } catch (error) { message(error.message); }
}, 10000);
