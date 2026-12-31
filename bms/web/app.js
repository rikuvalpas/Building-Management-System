"use strict";

const app = document.querySelector("#app");
const notice = document.querySelector("#notice");
let portal, account, data, section, tab, noticeTimer, editingEntity, layoutSaving = false;
const sections = {
  user: {"Dashboard": ["Overview", "Widgets"], "Equipment": ["All equipment", "By space"],
         "Scheduling": ["Heat pump heating schedules"], "Alerts": ["Temperature alerts"]},
  admin: {"System": ["Overview", "Command log"], "Properties": ["Entities", "Assign assets"],
          "Equipment": ["Assets", "Device tokens", "District heating"], "Accounts": ["Users", "Permissions"],
          "System Settings": ["System Settings", "Multi-Factor Authentication"], "Local Certificates": ["Local Certificates"]}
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
    const feedback = target.closest("dialog")?.querySelector("[role=alert]");
    if (feedback) feedback.textContent = "";
    submit.disabled = true;
    try { await callback(Object.fromEntries(new FormData(target)), target); }
    catch (error) {
      if (feedback) feedback.textContent = error.message;
      else message(error.message);
    }
    finally { submit.disabled = false; }
  }}, ...fields, h("button", {type: "submit", class: "button primary"}, caption));
}

function signIn() {
  account = null;
  location.replace("/login");
}

async function enter() {
  account = await api("account");
  if (portal === "user" && account.certificate_access) sections.user["Local Certificates"] = ["Local Certificates"];
  const requestedSection = Object.keys(sections[portal]).find(name =>
    "#" + name.toLowerCase() === location.hash);
  section = portal === "admin" && location.pathname === "/system-settings"
    ? "System Settings" : requestedSection || Object.keys(sections[portal])[0];
  tab = section === "System Settings" && location.hash === "#mfa" ? "Multi-Factor Authentication" : sections[portal][section][0];
  await reload();
}

async function reload() {
  data = await api("data");
  render();
}

function navigate(next, nextTab) {
  if (next === "System Settings" && location.pathname !== "/system-settings") {
    location.assign("/system-settings" + (nextTab === "Multi-Factor Authentication" ? "#mfa" : ""));
    return;
  }
  if (next !== "System Settings" && location.pathname === "/system-settings") {
    history.replaceState(null, "", "/");
  }
  editingEntity = null;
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
      h("div", {class: "account"}, h("span", {}, account.username),
        portal === "user" ? h("a", {href: "/account"}, "Account security") : null,
        button("Sign out", async () => {
          try { const response = await fetch("/access/logout", {
            method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"
          });
          if (!response.ok) throw new Error("Sign-out failed");
          signIn(); } catch (error) { message(error.message); }
        }, "sign-out"),
        portal === "admin" && account.version ? h("small", {class: "portal-version"}, "BMS " + account.version) : null)),
    h("div", {class: "workspace"}, h("header", {}, h("nav", {"aria-label": "Section navigation"}, tabs),
      button("Refresh", () => reload().catch(error => message(error.message)))),
      h("main", {}, h("h1", {}, tab === "Overview" ? section : tab), section === "Local Certificates" ? localCertificatesPage() : portal === "admin" ? adminPage() : userPage()))));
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

function hierarchy(items, root = null) {
  const children = new Map();
  for (const item of items) {
    const siblings = children.get(item.parent_id) || [];
    siblings.push(item);
    children.set(item.parent_id, siblings);
  }
  for (const siblings of children.values()) {
    siblings.sort((a, b) => a.name.localeCompare(b.name, undefined, {sensitivity: "base"})
      || a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  }
  function branch(parentId) {
    return (children.get(parentId) || []).flatMap(item => [item, ...branch(item.id)]);
  }
  return branch(root);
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
  const orderedEntities = hierarchy(data.entities);
  const entities = options(orderedEntities, item => pathFor(item.id));
  const spaces = options(orderedEntities.filter(item => item.kind !== "organization"), item => pathFor(item.id));
  const users = options(data.users, item => item.username);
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
    const selected = data.entities.find(item => item.id === editingEntity);
    const kind = select("kind", kinds.map(item => [item, item]));
    const parent = select("parent", []);
    const name = input("name", "text", {maxlength: 120, value: selected?.name});
    const descendants = new Set(selected ? hierarchy(data.entities, selected.id).map(item => item.id) : []);
    if (selected) descendants.add(selected.id);

    function updateParents(preferred) {
      const valid = orderedEntities.filter(item => !descendants.has(item.id) && parents[kind.value]?.includes(item.kind));
      parent.disabled = !kind.value || kind.value === "organization";
      parent.required = !parent.disabled;
      parent.replaceChildren(...select("parent", options(valid, item => pathFor(item.id)),
        parent.disabled ? "No parent" : "Select a parent").children);
      parent.value = valid.some(item => item.id === preferred) ? preferred : "";
    }

    kind.value = selected?.kind || "";
    updateParents(selected?.parent_id);
    kind.addEventListener("change", () => updateParents(parent.value));
    return h("div", {class: "stack"}, panel(selected ? "Edit entity" : "Add an entity", form([
      field("Type", kind), field("Name", name), field("Parent", parent)
    ], selected ? "Save changes" : "Add entity", async values => {
      if (selected) {
        await api("admin/update-entity", {...values, id: selected.id});
        editingEntity = null;
        await reload();
        message("Entity updated.");
      } else {
        await mutate("entity", values);
      }
    }), selected ? button("Cancel edit", () => { editingEntity = null; render(); }) : null),
    panel("Property hierarchy", table(["Path", "Type", "Actions"], orderedEntities.map(item => [
      pathFor(item.id), item.kind, h("div", {class: "row-actions"},
        button("Edit", () => {
          editingEntity = item.id;
          render();
          app.querySelector('input[name="name"]').focus();
        }),
        button("Delete", async () => {
          if (!window.confirm("Delete " + pathFor(item.id) + "? Direct permissions for it will also be removed.")) return;
          try {
            await api("admin/delete-entity", {id: item.id});
            if (editingEntity === item.id) editingEntity = null;
            await reload();
            message("Entity deleted.");
          } catch (error) { message(error.message); }
        }, "button danger"))
    ]), "No entities registered.")));
  }
  if (tab === "Assign assets") {
    return panel("Move an asset", form([field("Asset", select("asset", assets)),
      field("New location or space", select("entity", spaces))], "Move asset", values => mutate("move", values)));
  }
  if (tab === "Assets") {
    const invitation = h("div", {class: "stack", hidden: true});
    let invitationTimer, invitationRequest = 0;
    const clearInvitation = () => {
      clearTimeout(invitationTimer);
      invitation.replaceChildren();
      invitation.hidden = true;
    };
    async function pairGateway(assetId) {
      clearInvitation();
      const request = ++invitationRequest;
      try {
        const pair = await api("admin/gateway-pair-invite", {asset_id: assetId});
        if (!invitation.isConnected || request !== invitationRequest) return;
        const name = data.assets.find(asset => asset.id === assetId)?.name || "District heating gateway";
        invitation.replaceChildren(h("h3", {}, "Pair " + name),
          h("p", {}, "On the gateway’s USB console, enter PAIR and choose Cloud relay."),
          field("Cloud exchange URL", input("exchange", "text", {value: pair.exchange_url, readonly: true})),
          field("Pairing code", input("code", "text", {value: pair.code, readonly: true})),
          h("p", {}, "The code expires in " + Math.round(pair.expires_in_s / 60) +
            " minutes. The current token stays active until the gateway commits pairing."),
          button("Hide invitation", clearInvitation));
        invitation.hidden = false;
        invitation.scrollIntoView({block: "nearest"});
        invitationTimer = setTimeout(clearInvitation, pair.expires_in_s * 1000);
      } catch (error) { message(error.message); }
    }
    const equipmentRows = data.assets.map(asset => {
      let action = null;
      if (asset.kind === "district") {
        action = data.devices.some(device => device.asset_id === asset.id)
          ? button("Pair gateway", () => pairGateway(asset.id))
          : button("Register gateway", async () => {
            try {
              await mutate("gateway-register", {asset_id: asset.id});
              message("Gateway registered. Select Pair gateway when ready.");
            } catch (error) { message(error.message); }
          });
      }
      return [asset.name, data.kinds[asset.kind] || asset.kind, pathFor(asset.entity_id), action];
    });
    return h("div", {class: "stack"}, panel("Register an asset", form([
      field("Name", input("name")), field("Equipment type", select("kind", Object.entries(data.kinds))),
      field("Location or space", select("entity", spaces))], "Register asset", values => mutate("asset", values))),
      panel("Registered assets", table(["Asset", "Type", "Location", "Actions"], equipmentRows,
        "No assets registered."), invitation));
  }
  if (tab === "District heating") return districtSettings();
  if (tab === "Device tokens") {
    const tokenText = h("pre", {class: "token"});
    const tokenDisplay = h("div", {id: "device-token-display", hidden: true}, tokenText,
      button("Hide token", () => {
        tokenText.textContent = "";
        tokenDisplay.hidden = true;
      }));
    function showToken(display, token) {
      if (!display?.isConnected) return;
      display.querySelector("pre").textContent = token;
      display.hidden = false;
      display.scrollIntoView({block: "nearest"});
    }
    return h("div", {class: "stack"}, panel("Pair a device",
      h("p", {class: "muted"}, "Issuing a token replaces any existing token for the selected asset."),
      form([field("Asset", select("asset", assets))], "Issue token", async values => {
        const result = await mutate("issue", values);
        showToken(document.getElementById("device-token-display"), result.token);
      })),
      panel("Registered devices", table(["Asset", "Credential", "Actions"], data.devices.map(device => [
        data.assets.find(asset => asset.id === device.asset_id)?.name,
        !device.active ? "Revoked" : device.revealable ? "Active" : "Active · stored as hash",
        device.active ? h("div", {class: "row-actions"},
          device.revealable ? button("View token", async () => {
            try {
              const result = await api("admin/reveal-device", {asset: device.asset_id});
              showToken(tokenDisplay, result.token);
            } catch (error) { message(error.message); }
          }) : null,
          button("Revoke", async () => {
            try { await mutate("revoke-device", {asset: device.asset_id}); }
            catch (error) { message(error.message); }
          })) : "—"
      ]), "No devices registered."), tokenDisplay));
  }
  if (tab === "Multi-Factor Authentication") return adminAuthenticatorPage();
  if (tab === "System Settings") {
    return h("div", {class: "grid"},
      panel("SMTP gateway", h("p", {class: "muted"}, "Configure outgoing mail for recovery and email verification."),
        h("a", {href: "/smtp"}, "Configure SMTP gateway")),
      panel("Multi-Factor Authentication",
        button("Manage authenticator", () => navigate("System Settings", "Multi-Factor Authentication"))),
      panel("Administrator sign-in access", h("p", {class: "muted"}, "Manage which IP addresses and networks can sign in."),
        h("a", {href: "/sign-in-access"}, "Manage sign-in access")));
  }
  if (tab === "Users") {
    return panel("Account administration", h("div", {class: "actions"},
      h("a", {href: "/users"}, "Manage users")),
      table(["Username"], data.users.map(user => [user.username]), "No accounts."));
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
      data.users.find(item => item.id === grant.user_id)?.username,
      grant.scope === "entity" ? pathFor(grant.scope_id) : data.assets.find(item => item.id === grant.scope_id)?.name,
      grant.role,
      button("Revoke", async () => {
        try { await mutate("revoke-grant", {user: grant.user_id, scope: grant.scope, target: grant.scope_id}); }
        catch (error) { message(error.message); }
      })
    ]), "No permissions granted.")));
}

const dashboardColumns = 12;
const dashboardRows = 120;
const priceDays = new Map();
const temperatureDrafts = new Map();

function boxFor(item, index) {
  return item.position || {x: index % 3 * 4, y: Math.floor(index / 3) * 2, w: 4, h: 2};
}

function boxesOverlap(a, b) {
  return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
}

function inDashboard(box) {
  const {x, y, w, h} = box;
  return x >= 0 && y >= 0 && w >= 2 && h >= 1 && h <= 12 && x + w <= dashboardColumns && y + h <= dashboardRows;
}

function fitsBox(box, ignoreId) {
  return inDashboard(box)
    && !data.layout.some((item, index) => item.id !== ignoreId && boxesOverlap(box, boxFor(item, index)));
}

function shiftWidgets(candidate, targets) {
  if (!inDashboard(candidate)) return null;
  const occupied = [candidate];
  const changes = new Map();
  for (const {card, position} of targets) {
    let box = position;
    while (!inDashboard(box) || occupied.some(other => boxesOverlap(box, other))) {
      if (box.x + box.w < dashboardColumns) box = {...box, x: box.x + 1};
      else box = {...box, x: 0, y: box.y + 1};
      if (box.y + box.h > dashboardRows) return null;
    }
    occupied.push(box);
    if (box !== position) changes.set(card, box);
  }
  return changes;
}

function nextPosition(widget) {
  const w = widget === "vertical-separator" ? 2 : 4;
  const h = widget === "horizontal-separator" ? 1 : 2;
  for (let y = 0; y <= dashboardRows - h; y++) {
    for (let x = 0; x <= dashboardColumns - w; x++) {
      const box = {x, y, w, h};
      if (fitsBox(box)) return box;
    }
  }
  throw new Error("There is no room for another widget. Move or resize an existing widget.");
}

async function saveLayout(layout) {
  if (layoutSaving) throw new Error("Wait for the current dashboard change to finish saving.");
  layoutSaving = true;
  try {
    const currentPositions = new Map(data.layout.map((item, index) => [item.id, boxFor(item, index)]));
    const positioned = layout.map(item => ({...item, position: item.position || currentPositions.get(item.id)}));
    await api("dashboard", {layout: positioned, revision: data.layout_revision});
    await reload();
  } finally {
    layoutSaving = false;
  }
}

function updateWidget(id, changes) {
  return saveLayout(data.layout.map(item => item.id === id ? {...item, ...changes} : item));
}

function configureWidget(item) {
  const definition = data.widgets.find(widget => widget.id === item.widget);
  const market = definition?.source === "market" || (!definition && Boolean(item.market));
  const separator = definition?.source === "separator";
  const key = market ? "market" : "asset";
  const choices = market
    ? Object.entries(data.markets).sort((a, b) => a[1].localeCompare(b[1]))
    : options(data.assets.filter(asset => asset.metrics.includes(definition?.metric)), asset => asset.name);
  if (item[key] && !choices.some(([id]) => id === item[key])) {
    choices.push([item[key], "Current source unavailable"]);
  }
  const source = select(key, choices, "Unconfigured");
  source.required = false;
  source.value = item[key] || "";

  const position = boxFor(item, data.layout.indexOf(item));
  const heading = h("h2", {id: "widget-settings-heading"}, "Configure widget");
  const dialog = h("dialog", {class: "widget-dialog", "aria-labelledby": heading.id}, heading);
  const number = (name, text, value, min, max) =>
    field(text, input(name, "number", {value, min, max, step: 1}));
  const positions = h("fieldset", {class: "widget-geometry"}, h("legend", {}, "Dashboard position and size"),
    number("column", "Column", position.x + 1, 1, dashboardColumns),
    number("row", "Row", position.y + 1, 1, dashboardRows),
    number("width", "Width in columns", position.w, 2, dashboardColumns),
    number("height", "Height in rows", position.h, 1, 12));
  const display = select("display", [["spot", "Current price"], ["chart", "Bar chart"],
    ["table", "Table"], ["both", "Bar chart and table"]]);
  display.value = item.display || "spot";
  const cheapestMode = select("cheapest_mode", [["off", "Off"], ["manual", "Manual hour count"],
    ["asset", "Use an asset’s schedule"]]);
  cheapestMode.value = item.cheapest?.asset ? "asset" : item.cheapest?.hours ? "manual" : "off";
  const scheduleChoices = options(data.assets.filter(asset => asset.kind === "panasonic" &&
    "cheapest_hours" in asset.status), asset => asset.name + " · " + pathFor(asset.entity_id));
  if (item.cheapest?.asset && !scheduleChoices.some(([id]) => id === item.cheapest.asset)) {
    scheduleChoices.push([item.cheapest.asset, "Current schedule asset unavailable"]);
  }
  const scheduleAsset = select("cheapest_asset", scheduleChoices);
  scheduleAsset.value = item.cheapest?.asset || "";
  const hourCount = input("cheapest_hours", "number", {min: 1, max: 25, step: 1, value: item.cheapest?.hours ?? 8});
  const manualHours = field("Hours per day", hourCount);
  const assetHours = field("Schedule asset", scheduleAsset);
  function showCheapestSource() {
    manualHours.hidden = hourCount.disabled = cheapestMode.value !== "manual";
    assetHours.hidden = scheduleAsset.disabled = cheapestMode.value !== "asset";
  }
  cheapestMode.addEventListener("change", showCheapestSource);
  showCheapestSource();
  function colorSetting(key, text, fallback) {
    const picker = input(key, "color", {value: item[key] || fallback, disabled: !item[key]});
    const custom = input(key + "_custom", "checkbox", {required: false, checked: Boolean(item[key])});
    custom.addEventListener("change", () => { picker.disabled = !custom.checked; });
    return h("div", {class: "widget-color"},
      h("label", {class: "check-label"}, custom, "Custom " + text.toLowerCase()), field(text, picker));
  }
  const appearance = h("fieldset", {class: "widget-geometry"}, h("legend", {}, "Appearance"),
    colorSetting("background_color", "Background color", "#ffffff"),
    colorSetting("text_color", separator ? "Line color" : "Text color", separator ? "#8e9daf" : "#172b48"));
  const config = form([
    field("Widget name", input("name", "text", {maxlength: 120, value: item.name || definition?.label || "Widget"})),
    definition && !separator ? field(market ? "Electricity market" : "Asset", source) : null,
    definition?.id === "electricity-price" && !choices.length
      ? h("p", {class: "muted widget-help"}, "No available assets report electricity prices. For published spot prices, create an Electricity market price widget and select a market.") : null,
    definition && market ? field("Price display", display) : null,
    definition && market ? h("label", {class: "check-label"},
      input("show_current", "checkbox", {required: false, checked: item.show_current !== false}),
      "Show current price as a number") : null,
    definition && market ? h("fieldset", {class: "widget-geometry"}, h("legend", {}, "Cheapest hours on bar chart"),
      field("Hour count source", cheapestMode), manualHours, assetHours) : null,
    appearance, positions, h("p", {role: "alert", class: "widget-error"})
  ], "Save widget", async values => {
    const {column, row, width, height, name} = values;
    const box = {x: Number(column) - 1, y: Number(row) - 1, w: Number(width), h: Number(height)};
    if (!fitsBox(box, item.id)) throw new Error("Choose a position and size that fit without covering another widget.");
    const changes = {name, position: box, background_color: values.background_color || "",
      text_color: values.text_color || ""};
    if (definition && !separator) changes[key] = values[key];
    if (definition && market) {
      changes.show_current = values.show_current === "on";
      changes.display = !changes.show_current && values.display === "spot" ? "both" : values.display;
      changes.cheapest = values.cheapest_mode === "manual" ? {hours: Number(values.cheapest_hours)}
        : values.cheapest_mode === "asset" ? {asset: values.cheapest_asset} : null;
    }
    await updateWidget(item.id, changes);
    dialog.remove();
  });
  config.append(button("Cancel", () => dialog.close()));
  dialog.append(config);
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
}

function placeWidget(card, {x, y, w, h}) {
  card.style.gridColumn = (x + 1) + " / span " + w;
  card.style.gridRow = (y + 1) + " / span " + h;
}

function widgetHandle(card, item, position, resize, title) {
  const handle = button(resize ? "◢" : title, () => {
    if (!handle.suppressClick) configureWidget(item);
    handle.suppressClick = false;
  }, resize ? "widget-handle resize-handle" : "widget-handle move-handle");
  handle.setAttribute("aria-label", (resize ? "Resize " : "Move ") + title);
  handle.title = resize ? "Drag this corner to resize" : "Drag this title to move or swap";
  handle.addEventListener("pointerdown", start => {
    if (start.button !== 0 || !start.isPrimary || layoutSaving) return;
    const grid = card.parentElement;
    const gap = parseFloat(getComputedStyle(grid).columnGap);
    const column = (grid.clientWidth + gap) / dashboardColumns;
    const row = parseFloat(getComputedStyle(grid).gridAutoRows) + gap;
    if (!Number.isFinite(row)) return;
    const origin = grid.getBoundingClientRect();
    const scrollY = window.scrollY;
    const targets = resize ? [] : [...grid.children]
      .filter(other => other !== card && other.dataset.widget)
      .map(other => {
        const index = data.layout.findIndex(entry => entry.id === other.dataset.widget);
        return {card: other, position: boxFor(data.layout[index], index)};
      }).sort((a, b) => a.position.y - b.position.y || a.position.x - b.position.x);
    let changes = new Map();
    let valid = true;
    let dragged = false;
    handle.setPointerCapture(start.pointerId);
    const move = event => {
      if (event.pointerId !== start.pointerId) return;
      const dx = Math.round((event.clientX - start.clientX) / column);
      const dy = Math.round((event.clientY - start.clientY + window.scrollY - scrollY) / row);
      if (!dragged && !dx && !dy) return;
      dragged = true;
      card.classList.add("widget-dragging");
      const candidate = resize ? {...position, w: position.w + dx, h: position.h + dy}
        : {...position, x: position.x + dx, y: position.y + dy};
      for (const target of targets) {
        if (changes.has(target.card)) placeWidget(target.card, target.position);
      }
      const pointer = {x: (event.clientX - origin.left) / column,
        y: (event.clientY - origin.top + window.scrollY - scrollY) / row};
      const target = targets.find(({position: box}) =>
        pointer.x >= box.x && pointer.x < box.x + box.w - gap / column &&
        pointer.y >= box.y && pointer.y < box.y + box.h - gap / row);
      const moves = target ? new Map([[target.card, position]])
        : resize ? (fitsBox(candidate, item.id) ? new Map() : null)
        : shiftWidgets(candidate, targets);
      valid = moves !== null;
      changes = moves ?? new Map();
      const destination = target?.position ?? candidate;
      if (valid && (dx || dy || target)) changes.set(card, destination);
      if (!changes.has(card)) placeWidget(card, position);
      for (const [other, box] of changes) placeWidget(other, box);
    };
    const finish = async event => {
      if (event.pointerId !== start.pointerId) return;
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", finish);
      handle.removeEventListener("lostpointercapture", finish);
      card.classList.remove("widget-dragging");
      handle.suppressClick = dragged;
      if (!dragged) return;
      try {
        if (event.type !== "pointerup") return;
        if (!valid) throw new Error("There is not enough room at that position on the dashboard.");
        if (changes.size) {
          const positions = new Map([...changes].map(([other, box]) => [other.dataset.widget, box]));
          await saveLayout(data.layout.map(entry => positions.has(entry.id)
            ? {...entry, position: positions.get(entry.id)} : entry));
        }
      } catch (error) {
        message(error.message);
      } finally {
        placeWidget(card, position);
        for (const target of targets) {
          if (changes.has(target.card)) placeWidget(target.card, target.position);
        }
        setTimeout(() => { handle.suppressClick = false; }, 0);
      }
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", finish);
    handle.addEventListener("lostpointercapture", finish);
  });
  return handle;
}

function cheapestPriceHours(rows, resolution, count) {
  const hours = new Map();
  for (const [stamp, price] of rows) {
    if (!Number.isFinite(price)) continue;
    const hour = Math.floor(stamp / 3600) * 3600;
    const samples = hours.get(hour) ?? [];
    samples.push(price);
    hours.set(hour, samples);
  }
  const ranked = [...hours]
    .filter(([, prices]) => prices.length === 60 / resolution)
    .map(([hour, prices]) => [hour, prices.reduce((sum, price) => sum + price, 0) / prices.length])
    .sort(([hourA, priceA], [hourB, priceB]) => priceA - priceB || hourA - hourB);
  return new Set(ranked.slice(0, count).map(([hour]) => hour));
}

function priceChart(rows, formatTime, resolution, timestamp, cheapest) {
  const amounts = rows.map(([, amount]) => amount).filter(Number.isFinite);
  const high = Math.max(1, ...amounts);
  const low = Math.min(0, ...amounts);
  const scale = high - low;
  const zero = -low / scale * 100;
  const bars = h("div", {class: "price-bars", role: "img",
    "aria-label": "Price bar chart, " + Math.min(...amounts).toFixed(2) + " to " + Math.max(...amounts).toFixed(2)
      + " euro cents per kilowatt-hour"});
  const levels = [...new Set([low, 0, (high + low) / 2, high])];
  const axis = h("div", {class: "price-axis"});
  for (const level of levels) {
    const line = h("div", {class: level === 0 ? "price-zero" : "price-gridline"});
    const text = h("span", {}, level.toFixed(2));
    line.style.bottom = text.style.bottom = (level - low) / scale * 100 + "%";
    axis.append(text);
    bars.append(line);
  }
  const ticks = h("div", {class: "price-times"});
  let currentLabel = null;
  rows.forEach(([stamp, amount], index) => {
    const column = h("div", {class: "price-column"});
    const current = stamp <= timestamp && timestamp < stamp + resolution * 60;
    if (Number.isFinite(amount)) {
      const cheap = cheapest.has(Math.floor(stamp / 3600) * 3600);
      const bar = h("span", {
        class: "price-bar" + (amount < 0 ? " negative" : "") + (current ? " current-price-bar" : "") +
          (cheap ? " cheapest-price-bar" : ""),
        title: (current ? "Current interval · " : "") + (cheap ? "Cheapest hour · " : "") +
          formatTime(stamp) + " · " + amount.toFixed(2) + " ¢/kWh"});
      bar.style.bottom = (amount < 0 ? zero + amount / scale * 100 : zero) + "%";
      bar.style.height = Math.abs(amount) / scale * 100 + "%";
      column.append(bar);
      if (current) currentLabel = h("p", {class: "price-legend"}, "Current interval · " + formatTime(stamp));
    }
    bars.append(column);
    if (index % (180 / resolution) === 0) {
      const tick = h("span", {class: index % (360 / resolution) ? "price-tick-extra" : ""}, formatTime(stamp));
      tick.style.left = index / rows.length * 100 + "%";
      ticks.append(tick);
    }
  });
  return h("div", {class: "price-chart-frame"}, h("div", {class: "price-chart"}, axis,
    h("div", {class: "price-chart-plot"}, bars, ticks)), currentLabel);
}

function priceForecast(item, forecast) {
  const region = h("div", {class: "widget-forecast"});
  const day = select("day", [["0", "Today"], ["1", "Tomorrow"]]);
  day.value = priceDays.get(item.id) || "0";
  const view = h("div");
  const renderDay = () => {
    const selected = forecast?.days?.[Number(day.value)];
    const rows = selected?.intervals[forecast.resolution] || [];
    const hasPrices = rows.some(([, value]) => Number.isFinite(value));
    if (!hasPrices) {
      const text = forecast?.status === "error" ? "Unable to load prices."
        : !forecast || forecast.status === "loading" ? "Loading prices…"
        : day.value === "1" ? "Tomorrow’s prices have not been published yet."
        : "No prices available for today.";
      view.replaceChildren(h("p", {class: "muted"}, text));
      return;
    }
    const localTime = new Intl.DateTimeFormat(undefined, {timeZone: forecast.timezone, hour: "2-digit", minute: "2-digit", hourCycle: "h23"});
    const tableTime = new Intl.DateTimeFormat(undefined, {timeZone: forecast.timezone,
      hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZoneName: "shortOffset"});
    const time = stamp => localTime.format(stamp * 1000);
    view.replaceChildren(h("p", {class: "muted"}, selected.date + " · " + forecast.resolution + " min · ¢/kWh"));
    if (item.display !== "table") {
      const asset = data.assets.find(entry => entry.id === item.cheapest?.asset);
      const count = item.cheapest?.hours ?? asset?.status.cheapest_hours;
      const cheapest = count ? cheapestPriceHours(rows, forecast.resolution, count) : new Set();
      view.append(priceChart(rows, time, forecast.resolution, forecast.timestamp ?? Date.now() / 1000, cheapest));
      if (item.cheapest) {
        const label = cheapest.size ? "Cheapest hours (green) · " + cheapest.size + " of " + count
          : count ? "No complete hours to highlight." : "Cheapest-hour schedule unavailable.";
        view.append(h("p", {class: "price-legend"}, label));
      }
    }
    if (item.display !== "chart") view.append(table(["Market time", "¢/kWh"],
      rows.map(([stamp, value]) => [tableTime.format(stamp * 1000), Number.isFinite(value) ? value.toFixed(2) : "—"]),
      "No prices for the selected day."));
  };
  day.addEventListener("change", () => {
    priceDays.set(item.id, day.value);
    renderDay();
  });
  region.append(field("Price day", day), view);
  renderDay();
  return region;
}

function widgetCard(item, index) {
  const widget = data.widgets.find(entry => entry.id === item.widget);
  const asset = data.assets.find(entry => entry.id === item.asset);
  const market = widget?.source === "market";
  const separator = widget?.source === "separator";
  const price = market ? data.prices[item.market] : null;
  const amount = market ? price?.amount : asset?.status[widget?.metric];
  const reading = typeof amount === "number" ? amount.toFixed(widget.decimals) + " " + widget.unit
    : typeof amount === "string" ? amount : "—";
  const source = market ? data.markets[item.market] || "Choose a market"
    : asset?.name || (item.asset ? "Asset unavailable" : "Choose an asset");
  const detail = price?.status === "loading" ? "Loading market price…"
    : price?.status === "unavailable" ? "Current price unavailable"
    : price?.status === "stale" ? "Last fetched market price"
    : price?.source ? price.source + (price.includes_vat ? " · VAT included" : " · Excludes VAT") : "";
  const position = boxFor(item, index);
  const title = item.name || widget?.label || "Widget unavailable";
  const editing = tab === "Widgets";
  const card = h("section", {class: "panel dashboard-widget" + (editing ? " editing-widget" : ""), "data-widget": item.id});
  if (item.background_color) card.style.setProperty("--widget-background", item.background_color);
  if (item.text_color) card.style.setProperty("--widget-text", item.text_color);
  const vertical = item.widget === "vertical-separator";
  if (separator) card.classList.add("separator-widget", vertical ? "separator-vertical" : "separator-horizontal");
  const content = separator
    ? h("div", {class: "separator-line", role: "separator", "aria-orientation": vertical ? "vertical" : "horizontal"})
    : h("div", {class: "widget-content"},
    h("p", {class: "muted widget-source"}, source),
    !market || item.show_current !== false
      ? h("div", {class: "reading"}, reading)
      : null,
    detail ? h("small", {class: "muted"}, detail) : null);
  if (editing || !separator) {
    card.append(h("h2", {}, editing ? widgetHandle(card, item, position, false, title) : title));
  }
  card.append(content);
  placeWidget(card, position);
  if (market && item.market && ["chart", "table", "both"].includes(item.display)) {
    content.append(priceForecast(item, price?.forecast));
  }
  if (editing) {
    card.append(h("div", {class: "row-actions widget-actions"},
      button("Configure", () => configureWidget(item)),
      button("Remove", async () => {
        try { await saveLayout(data.layout.filter(entry => entry.id !== item.id)); }
        catch (error) { message(error.message); }
      })), widgetHandle(card, item, position, true, title));
  }
  return card;
}

async function sendEquipmentCommand(asset, key, value) {
  await api("command", {asset: asset.id, key, value});
  if (key === "temperature") temperatureDrafts.delete(asset.id);
  await reload();
  message("Command queued. Waiting for the controller.");
}

const degrees = value => value.toFixed(1) + " °C";
const switches = [["true", "Enabled"], ["false", "Disabled"]];

function selected(name, choices, value) {
  const control = select(name, choices);
  control.value = String(value);
  return control;
}

function districtSlotLabel(slot) {
  return "Slot " + slot.slot + (slot.host ? " · " + (slot.kind === "ble" ? "BLE" : "IP") + " · " + slot.name : " · Empty");
}

function districtFeedbackStatus(status) {
  if (!status.online || typeof status.feedback !== "boolean") return null;
  if (!status.feedback) return "Room feedback disabled.";
  if (status.source === "outdoor") return "Outdoor compensation selected.";
  if (status.target_status === "nominal_unavailable") return "Target saved. Waiting for the RVD145 setpoint.";
  if (status.target_status === "outside_range") return "Target saved. Outside the available PPS adjustment range.";
  if (status.target_status === "pps_unavailable") return "Target saved. PPS writes are unavailable.";
  if (!status.room_active) return "Room reading unavailable. Gateway is using outdoor compensation.";
  return Number.isFinite(status.room_c) ? "Room feedback active · " + degrees(status.room_c) : "Room feedback active.";
}

function districtSettings() {
  const cards = data.assets.filter(asset => asset.kind === "district").map(asset => {
    const status = data.district[asset.id];
    const pending = status.command?.result === "queued";
    const slots = status.lan_sensors || [];
    const canConfigure = status.online && status.configuration_writable && !pending;
    const configure = async settings => {
      try {
        await api("admin/district-settings", {asset: asset.id, revision: status.revision, ...settings});
      } catch (error) {
        await reload().catch(() => {});
        throw error;
      }
      await reload();
      message("Settings queued. Waiting for the gateway.");
    };
    const run = async settings => {
      try { await configure(settings); }
      catch (error) { message(error.message); }
    };
    const controls = [];
    if (status.online && !pending && typeof status.reduced === "boolean") {
      controls.push(form([field("Reduced room setpoint", selected("reduced", switches, status.reduced))],
        "Apply reduced setpoint", values => configure({reduced: values.reduced === "true"})));
    }
    const ble = status.ble_enabled;
    let bleControl;
    if (typeof ble === "boolean" && status.online) {
      const toggle = button(ble ? "On" : "Off", async () => {
        toggle.disabled = true;
        await run({ble_enabled: !ble});
        if (toggle.isConnected) toggle.disabled = false;
      }, "power-switch");
      toggle.disabled = pending;
      toggle.setAttribute("role", "switch");
      toggle.setAttribute("aria-label", asset.name + " BLE receiver");
      toggle.setAttribute("aria-checked", String(ble));
      bleControl = h("div", {class: "power-control"}, h("strong", {}, "BLE receiver"), toggle);
    }
    const feedback = districtFeedbackStatus(status);
    if (status.writable && !pending && typeof status.feedback === "boolean" && !status.reduced) {
      controls.push(form([field("Room feedback", selected("feedback", switches, status.feedback))], "Apply feedback",
        values => configure({feedback: values.feedback === "true"})));
    }
    if (canConfigure && status.source && Number.isInteger(status.stale_s)) {
      const sources = [["local", "Gateway probe"], ["indoor", "Indoor display probe"], ["outdoor", "Outdoor only"]];
      for (const slot of slots) {
        if (slot.host) sources.push(["lan" + slot.slot, districtSlotLabel(slot)]);
      }
      if (!sources.some(([key]) => key === status.source)) sources.push([status.source, "Current source · " + status.source]);
      controls.push(form([
        field("Room feedback source", selected("source", sources, status.source)),
        field("Stale timeout (seconds)", input("stale", "number", {min: 30, max: 1800, value: status.stale_s}))
      ], "Apply source", values => configure({source: values.source, stale_s: Number(values.stale)})));
    }
    const configured = slots.filter(slot => slot.host);
    const slotTable = table(["Room slot", "Temperature", "Humidity", "Age", "Availability", "Actions"], configured.map(slot => {
      const active = status.source === "lan" + slot.slot;
      return [districtSlotLabel(slot) + (active ? " · selected" : ""),
        Number.isFinite(slot.temperature_c) ? degrees(slot.temperature_c) : "—",
        Number.isFinite(slot.humidity_pct) ? slot.humidity_pct.toFixed(1) + "%" : "—",
        Number.isFinite(slot.age_s) ? slot.age_s + " s" : "—",
        slot.reachable && Number.isFinite(slot.temperature_c) ? "Available" : "Unavailable",
        canConfigure && !active ? button("Clear slot", () => {
          if (confirm("Clear " + districtSlotLabel(slot) + "?")) {
            run({sensor_slot: slot.slot, sensor_host: ""});
          }
        }) : "—"];
    }), "No room sensor slots assigned.");
    const slotChoices = Array.from({length: 4}, (_, index) => {
      const number = index + 1;
      return [number, districtSlotLabel(slots.find(slot => slot.slot === number) || {slot: number})];
    });
    const canAssign = canConfigure && Array.isArray(status.lan_sensors);
    async function assignSensor(slot, host) {
      const existing = slots.find(item => item.slot === slot);
      if (existing?.host && existing.host !== host && !confirm("Replace " + districtSlotLabel(existing) + "?")) return;
      await configure({sensor_slot: slot, sensor_host: host});
    }
    const addSensor = canAssign ? form([
      field("Room slot", select("slot", slotChoices)),
      field("Private IPv4 or BLE address", input("address", "text", {
        maxlength: 17, placeholder: "192.168.1.20 or a0:b1:c2:d3:e4:f5", spellcheck: "false",
        autocapitalize: "none"
      }))
    ], "Add room sensor", async values => {
      const address = values.address.trim().toLowerCase();
      if (!address) throw new Error("Enter a private IPv4 address or BLE sensor address.");
      const isBle = /^(?:[0-9a-f]{12}|(?:[0-9a-f]{2}:){5}[0-9a-f]{2})$/.test(address);
      await assignSensor(Number(values.slot), isBle ? "ble" + address.replaceAll(":", "") : address);
    }) : null;
    const discovered = (status.ble_sensors || []).map(sensor => {
      const id = "ble" + sensor.address.replaceAll(":", "").toLowerCase();
      return h("section", {},
        h("p", {}, sensor.name + " · " + sensor.address + " · " + degrees(sensor.temperature_c) +
          " · " + sensor.humidity_pct.toFixed(1) + "% · " + sensor.age_s + " s"),
        form([field("Display name", input("name", "text", {maxlength: 48, value: sensor.name}))], "Save name",
          values => mutate("district-ble-name", {asset: asset.id, address: sensor.address, name: values.name})),
        canAssign ? form([field("Room slot", select("slot", slotChoices))],
          "Assign to room slot", values => assignSensor(Number(values.slot), id)) : null);
    });
    return panel(asset.name, h("p", {class: "muted"}, pathFor(asset.entity_id)),
      h("p", {}, status.online ? "Gateway online" : "Gateway offline"),
      status.command ? h("p", {role: "status"}, status.command.error || "Last command · " + status.command.result) : null,
      feedback ? h("p", {}, feedback) : null,
      ...controls, h("h3", {}, "Room sensor slots"),
      status.online && !status.configuration_writable ? h("p", {class: "muted"},
        "Room settings are read-only. Check PPS bus mode, QAA type 0x52, and PPS write access on the gateway.") : null,
      slotTable, addSensor,
      h("h3", {}, "Bluetooth Low Energy"),
      typeof ble === "boolean" ? null : h("p", {class: "muted"}, status.online
        ? "This gateway does not report BLE reception." : "BLE status unavailable while the gateway is offline."),
      bleControl, ...discovered,
      ble === true && !discovered.length ? h("p", {class: "muted"}, "No recent BLE advertisements.") : null);
  });
  return h("div", {class: "stack"}, cards.length ? cards : h("p", {}, "No district heating assets registered."));
}

function temperatureRoller(asset, control, pending) {
  const {nominal_c: nominal, revision, set_c: reported} = asset.status;
  const district = asset.kind === "district";
  const persistent = district && asset.status.target_supported === true;
  const {min, max, step} = persistent ? {min: 5, max: 38, step: 0.5}
    : district ? {min: nominal - 3, max: nominal + 3, step: 0.5} : control;
  const values = Array.from({length: Math.round((max - min) / step) + 1}, (_, index) => min + index * step);
  const saved = temperatureDrafts.get(asset.id);
  const draft = district ? (saved && (persistent || saved.nominal === nominal) && saved.revision === revision ? saved.target : null) : saved;
  let current = values.find(value => Math.abs(value - (draft ?? reported ?? Infinity)) < 1e-6) ?? null;
  let applying = false;
  const roller = h("div", {class: "temperature-roller", role: "group", "aria-label": "Target temperature in Celsius"});
  const caption = h("span", {class: "temperature-selection"});
  const controls = h("div", {class: "temperature-control"});
  const apply = button("Apply temperature", async () => {
    applying = true;
    apply.disabled = true;
    const value = persistent ? {target_c: current, revision}
      : district ? {target_c: current, nominal_c: nominal, revision} : current;
    try { await sendEquipmentCommand(asset, control.key, value); }
    catch (error) { message(error.message); }
    finally { applying = false; mark(current); }
  }, "button primary");
  function mark(value) {
    current = value;
    for (const child of roller.children) {
      child.setAttribute("aria-pressed", String(Number(child.dataset.value) === current));
      child.tabIndex = Number(child.dataset.value) === (current ?? values[0]) ? 0 : -1;
    }
    caption.textContent = current === null ? "Select a target" : current.toFixed(1) + " °C";
    apply.disabled = applying || pending || current === null || Math.abs(current - (reported ?? Infinity)) < 1e-6;
  }
  function center(value) {
    const choice = roller.children[values.indexOf(value)];
    if (choice) roller.scrollLeft = choice.offsetLeft + choice.offsetWidth / 2 - roller.clientWidth / 2;
  }
  for (const value of values) {
    const choice = button(value.toFixed(1), () => {
      temperatureDrafts.set(asset.id, district ? {target: value, nominal, revision} : value);
      mark(value);
      center(value);
    }, "temperature-choice");
    choice.dataset.value = value;
    choice.disabled = pending;
    roller.append(choice);
  }
  roller.addEventListener("keydown", event => {
    if (pending || !["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const index = Math.max(0, values.indexOf(current));
    const next = event.key === "Home" ? 0 : event.key === "End" ? values.length - 1
      : Math.max(0, Math.min(values.length - 1, index + (event.key === "ArrowLeft" ? -1 : 1)));
    roller.children[next].click();
    roller.children[next].focus({preventScroll: true});
  });
  let centered = false;
  roller.addEventListener("scrollend", () => {
    if (!centered || pending || !roller.isConnected) return;
    const middle = roller.scrollLeft + roller.clientWidth / 2;
    const closest = [...roller.children].reduce((best, option) =>
      Math.abs(option.offsetLeft + option.offsetWidth / 2 - middle) <
        Math.abs(best.offsetLeft + best.offsetWidth / 2 - middle) ? option : best);
    const value = Number(closest.dataset.value);
    if (value !== current) {
      temperatureDrafts.set(asset.id, district ? {target: value, nominal, revision} : value);
      mark(value);
    }
  });
  controls.append(h("div", {class: "temperature-heading"}, h("strong", {}, "Target temperature"), caption), roller, apply);
  mark(current);
  requestAnimationFrame(() => {
    if (current !== null) center(current);
    centered = true;
  });
  return controls;
}

function reducedModeSettings(asset, pending) {
  const {reduced, online, revision} = asset.status;
  const known = typeof reduced === "boolean";
  const toggle = button(known ? (reduced ? "On" : "Off") : "Unavailable", async () => {
    toggle.disabled = true;
    try { await sendEquipmentCommand(asset, "reduced", {reduced: !reduced, revision}); }
    catch (error) {
      message(error.message);
      toggle.disabled = false;
    }
  }, "power-switch");
  toggle.setAttribute("role", "switch");
  toggle.setAttribute("aria-label", asset.name + " reduced mode");
  toggle.setAttribute("aria-checked", String(reduced === true));
  toggle.disabled = pending || !known || !online || !Number.isInteger(revision);
  return h("fieldset", {class: "reduced-mode-settings"}, h("legend", {}, "Reduced mode"),
    asset.control && known ? toggle : h("p", {}, known ? (reduced ? "On" : "Off") : "Setting unavailable"),
    h("p", {class: "muted"}, "Set the reduced temperature on the Siemens heating controller."));
}

function equipment(asset) {
  const pending = ["queued", "delivered"].includes(asset.status.command?.result);
  const controls = asset.control && asset.status.writable ? asset.controls.map(control => {
    if (control.key === "temperature" && ["district", "panasonic"].includes(asset.kind)) {
      return temperatureRoller(asset, control, pending);
    }
    if (asset.kind === "panasonic" && control.key === "power") {
      const on = asset.status.power_on;
      const toggle = button(on === null ? "Unknown" : on ? "On" : "Off", async () => {
        toggle.disabled = true;
        try { await sendEquipmentCommand(asset, control.key, on ? 0 : 1); }
        catch (error) { message(error.message); }
        finally { toggle.disabled = pending || typeof on !== "boolean"; }
      }, "power-switch");
      toggle.setAttribute("role", "switch");
      toggle.setAttribute("aria-label", asset.name + " power");
      toggle.setAttribute("aria-checked", String(on === true));
      toggle.disabled = pending || typeof on !== "boolean";
      return h("div", {class: "power-control"}, h("strong", {}, "Power"), toggle);
    }
    const fieldInput = control.options ? select("value", Object.entries(control.options)) :
      input("value", "number", {min: control.min, max: control.max, step: control.step});
    return form([field(control.label, fieldInput)], "Apply", async values => {
      await sendEquipmentCommand(asset, control.key, Number(values.value));
    });
  }) : [];
  const readings = data.widgets.filter(widget => widget.source !== "market" && typeof asset.status[widget.metric] === "number");
  return panel(asset.name, h("p", {class: "muted"}, pathFor(asset.entity_id)),
    h("p", {class: asset.status.online ? "online" : "muted"}, asset.status.online ? "Online" : "Offline"),
    asset.kind === "panasonic" ? h("p", {}, "Operation mode · " + (asset.status.operation_mode ?? "—")) : null,
    ...readings.map(widget => h("p", {}, widget.label + " · " + asset.status[widget.metric].toFixed(widget.decimals) + " " + widget.unit)),
    asset.kind === "district" ? reducedModeSettings(asset, pending) : null,
    asset.kind === "district" && districtFeedbackStatus(asset.status) ?
      h("p", {}, districtFeedbackStatus(asset.status)) : null,
    asset.status.command ? h("p", {role: "status"},
      asset.status.command.error || "Last command · " + asset.status.command.result) : null,
    ...controls,
    asset.status.ble_sensors?.length ? h("section", {}, h("h3", {}, "BLE sensors"),
      table(["Sensor", "Temperature", "Humidity", "Age"], asset.status.ble_sensors.map(sensor =>
        [sensor.name, degrees(sensor.temperature_c), sensor.humidity_pct.toFixed(1) + "%", sensor.age_s + " s"]), "")) : null);

}

function userPage() {
  if (section === "Scheduling" || section === "Alerts") return panasonicPage(section);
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
  const ordered = data.layout.map((item, index) => ({item, index, ...boxFor(item, index)}))
    .sort((a, b) => a.y - b.y || a.x - b.x);
  const cards = h("div", {class: "dashboard-grid"}, ordered.map(({item, index}) => widgetCard(item, index)));
  if (tab === "Overview") {
    return data.layout.length ? h("div", {class: "stack"},
      h("div", {class: "dashboard-actions"}, button("Edit layout", () => navigate("Dashboard", "Widgets"))), cards)
      : panel("Your dashboard is empty", button("Configure widgets", () => navigate("Dashboard", "Widgets")));
  }
  return h("div", {class: "stack"}, panel("Add a widget", form([
    field("Widget type", select("widget", options(data.widgets, item => item.label))),
    field("Widget name (optional)", input("name", "text", {maxlength: 120, required: false}))
  ], "Create widget", async values => {
    const item = {...values, name: values.name.trim() || data.widgets.find(widget => widget.id === values.widget).label,
      id: crypto.randomUUID(), position: nextPosition(values.widget)};
    await saveLayout([...data.layout, item]);
    configureWidget(data.layout.find(entry => entry.id === item.id));
  }), h("p", {class: "muted"}, "Drag a card by its title or resize it from the lower-right corner. Set exact dimensions under Configure.")), cards);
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
  if (!account || document.hidden || layoutSaving) return;
  if (portal === "admin" && tab === "District heating") {
    if (document.activeElement?.closest("main form")) return;
    const previous = data;
    try {
      const next = await api("data");
      if (account && tab === "District heating" && data === previous && !document.activeElement?.closest("main form") &&
          JSON.stringify(next.district) !== JSON.stringify(previous.district)) {
        data = next;
        render();
      }
    } catch (error) { message(error.message); }
    return;
  }
  if (portal !== "user") return;
  const page = section;
  const currentTab = tab;
  const equipmentPage = page === "Equipment";
  const main = app.querySelector("main");
  if (!main || document.querySelector("dialog[open]") ||
      (!equipmentPage && currentTab !== "Overview")) return;
  const waiting = equipmentPage && data.assets.some(asset => ["queued", "delivered"].includes(asset.status.command?.result));
  if (!waiting && main.contains(document.activeElement)) return;
  try {
    const next = await api("data");
    if (!account || section !== page || tab !== currentTab || layoutSaving) return;
    if (equipmentPage && JSON.stringify(next.assets) === JSON.stringify(data.assets)) return;
    const scroll = new Map();
    for (const card of main.querySelectorAll("[data-widget]")) {
      const content = card.querySelector(".widget-content");
      if (content) scroll.set(card.dataset.widget, content.scrollTop);
    }
    data = next;
    main.replaceChildren(h("h1", {}, tab === "Overview" ? section : tab), userPage());
    for (const card of main.querySelectorAll("[data-widget]")) {
      const content = card.querySelector(".widget-content");
      if (content) content.scrollTop = scroll.get(card.dataset.widget) ?? 0;
    }
  } catch (error) { message(error.message); }
}, 5000);
