"use strict";

const selectedHeatPumps = {};

function heatPumpPicker(page, mount) {
  const assets = data.assets.filter(asset => asset.kind === "panasonic");
  if (!assets.length) return panel("No Panasonic heat pumps available",
    h("p", {class: "muted"}, "Heat pumps appear here when your account has access."));
  const picker = select("heat-pump", options(assets, asset => asset.name + " · " + pathFor(asset.entity_id)));
  picker.value = assets.some(asset => asset.id === selectedHeatPumps[page])
    ? selectedHeatPumps[page] : assets[0].id;
  const content = h("div", {class: "stack"});
  function show() {
    selectedHeatPumps[page] = picker.value;
    if (picker.value) content.replaceChildren(mount(picker.value));
    else content.replaceChildren();
  }
  picker.addEventListener("change", show);
  show();
  return h("div", {class: "stack"}, panel("Select heat pump", field("Heat pump", picker)), content);
}

function panasonicPage(page) {
  return heatPumpPicker(page, page === "Scheduling" ? scheduleEditor : temperatureAlerts);
}

function monitorFeature(root, path, render, feedback) {
  let stopped = false;
  let polling = false;
  let saving = false;
  async function refresh() {
    if (stopped || polling || saving) return;
    polling = true;
    try {
      const payload = await api(path);
      if (root.isConnected && !saving) render(payload);
    } catch (error) {
      if (root.isConnected && !saving) feedback.textContent = error.message;
    } finally {
      polling = false;
    }
  }
  const timer = setInterval(() => {
    if (root.isConnected) refresh();
    else {
      stopped = true;
      clearInterval(timer);
    }
  }, 6000);
  refresh();
  return async function save(body) {
    if (saving) return;
    saving = true;
    try {
      return await api(path, body);
    } finally {
      saving = false;
    }
  };
}

function checkboxGroup(title, choices, selected, name) {
  return h("fieldset", {class: "feature-fieldset"}, h("legend", {}, title),
    h("div", {class: "check-grid"}, choices.map(([value, nameText]) =>
      h("label", {class: "check-label"}, input(name, "checkbox", {required: false, value,
        checked: selected.includes(value)}), nameText))));
}

function scheduleEditor(assetId) {
  const feedback = h("p", {class: "muted feature-status", role: "status"}, "Loading schedule…");
  const editor = h("div", {class: "stack"});
  const forecast = h("div");
  const root = h("div", {class: "stack"}, panel("Controller schedule", feedback, editor), forecast);
  let latest;
  let renderedKey;
  let dirty = false;
  let pending = null;
  let pendingUntil = 0;
  let outcome = "";
  const save = monitorFeature(root, "schedule/" + assetId, update, feedback);

  function update(view) {
    latest = view;
    const change = view.update;
    const waiting = change && ["queued", "delivered"].includes(change.result);
    if (pending && change?.id === pending && !waiting) {
      outcome = change.result === "saved" ? "Schedule saved by the ESP32."
        : "The ESP32 did not save the schedule (" + change.result + ").";
      if (change.result === "saved" || change.result === "conflict") dirty = false;
      pending = null;
    } else if (pending && !waiting && Date.now() >= pendingUntil) {
      pending = null;
      outcome = "The ESP32 did not confirm the save. Review the reported settings.";
    }
    const settings = view.settings || view.defaults;
    const editable = view.can_edit && view.writable && !waiting && !pending;
    const fieldset = editor.querySelector(".schedule-settings");
    if (fieldset) fieldset.disabled = !editable;
    const status = [];
    if (outcome) status.push(outcome);
    if (!view.live) {
      status.push(view.online ? "The ESP32 has not reported a schedule." : "The ESP32 is offline.");
      status.push(view.settings ? "Showing the last reported settings." : "Showing firmware defaults.");
    } else if (waiting || pending) status.push("Waiting for the ESP32 to confirm the save.");
    else if (view.passive) status.push("Passive mode is enabled. Scheduling is paused.");
    else if (!view.can_edit || !view.writable) status.push("Schedule is read only.");
    if (view.live && view.settings) {
      if (view.minimum_active) status.push("Minimum temperature override active. Heating takes priority.");
      else if (view.settings.minimum_c !== null && view.minimum_reading === false) status.push("Waiting for selected temperature readings.");
      else if (view.price_fallback) status.push("Price data unavailable. Continuous operation.");
      else if (view.price_active) status.push("Electricity price override active.");
      else if (view.settings.mode !== "off" && view.desired != null)
        status.push(view.desired ? "Schedule calls for power on." : "Schedule calls for power off.");
    }
    if (dirty && renderedKey?.revision !== view.revision && !waiting)
      status.push("The device schedule changed. Refresh before applying your edits.");
    feedback.textContent = status.join(" ") || "Schedule is synchronized with the ESP32.";
    const key = JSON.stringify([settings, view.revision, view.can_edit, view.sensors?.map(item => [item.id, item.name])]);
    if (!renderedKey || (!dirty && renderedKey.key !== key)) {
      renderedKey = {key, revision: view.revision};
      editor.replaceChildren(buildForm(view, settings, editable));
    }
    renderForecast(view);
  }

  function buildForm(view, settings, editable) {
    const mode = select("mode", [["off", "Off"], ["cheapest", "Cheapest hours"], ["timer", "Weekly timer"]]);
    mode.value = settings.mode;
    const weekdays = checkboxGroup("Start weekdays",
      ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((day, index) => [index, day]),
      settings.weekdays, "day");
    const timezone = select("timezone", view.timezones.map(zone => [zone, zone]));
    timezone.value = settings.timezone || view.timezone;
    const choices = new Map((view.sensors || []).filter(sensor => sensor.id !== "indoor")
      .map(sensor => [sensor.id, sensor.name]));
    const selectedSensors = (settings.minimum_sensors || []).filter(id => id !== "indoor");
    for (const id of selectedSensors) {
      if (!choices.has(id)) choices.set(id, (view.sensor_labels[id] || "Saved sensor") + " (unavailable)");
    }
    const number = (name, value, min, max, step, required = true) =>
      input(name, "number", {value: value ?? "", min, max, step, required, placeholder: required ? undefined : "Disabled"});
    const weekly = h("fieldset", {class: "feature-fieldset"},
      h("legend", {}, "Weekly timer"),
      Object.hasOwn(settings, "timezone") ? field("Time zone", timezone) : null,
      h("div", {class: "feature-fields"}, field("Start", input("start", "time", {value: settings.start})),
        field("Stop", input("stop", "time", {value: settings.stop}))),
      weekdays, h("p", {class: "muted"}, "The selected weekdays apply to the start time. An earlier stop time falls the next day."));
    const cheapest = h("fieldset", {class: "feature-fieldset"}, h("legend", {}, "Cheapest hours"),
      field("Hours per day", number("hours", settings.hours, 4, 20, 1)),
      h("p", {class: "muted"}, "The ESP32 chooses the cheapest intervals in its configured electricity market."));
    const minimum = h("fieldset", {class: "feature-fieldset"}, h("legend", {}, "Minimum room temperature"),
      field("Minimum (°C)", number("minimum_c", settings.minimum_c, 4, 29, 0.5, false)),
      settings.minimum_sensors ? checkboxGroup("Temperature sources", [...choices], selectedSensors, "sensor")
        : h("p", {class: "muted"}, "Connect an ESP32 with external temperature sensor support."),
      h("p", {class: "muted"}, "Leave blank to disable. If a selected reading falls below this limit, the ESP32 prioritizes heating."));
    const priceOverride = Object.hasOwn(settings, "price_limit")
      ? h("fieldset", {class: "feature-fieldset"}, h("legend", {}, "Electricity price override"),
        field("Run below (¢/kWh)", number("price_limit", settings.price_limit, -20, 60, 1, false)),
        h("p", {class: "muted"}, "Leave blank to disable. Minimum temperature takes priority."))
      : null;
    const fields = h("fieldset", {class: "schedule-settings feature-fieldset", disabled: !editable},
      field("Scheduling mode", mode), weekly, cheapest, minimum, priceOverride);
    const apply = h("button", {type: "submit", class: "button primary"}, "Save to ESP32");
    fields.append(apply);

    function showMode() {
      weekly.hidden = mode.value !== "timer" && !!view.settings;
      cheapest.hidden = mode.value !== "cheapest" && !!view.settings;
    }

    mode.addEventListener("change", showMode);
    showMode();
    return h("form", {class: "feature-form", oninput: () => { dirty = true; outcome = ""; },
      onsubmit: async event => {
        event.preventDefault();
        if (fields.disabled) return;
        if (latest.revision !== view.revision) {
          feedback.textContent = "The device schedule changed. Refresh before applying edits.";
          return;
        }
        const values = new FormData(event.currentTarget);
        const submission = {...settings, mode: mode.value, hours: Number(values.get("hours")),
          start: values.get("start"), stop: values.get("stop"),
          weekdays: values.getAll("day").map(Number),
          minimum_c: values.get("minimum_c") === "" ? null : Number(values.get("minimum_c"))};
        if (settings.minimum_sensors) submission.minimum_sensors = values.getAll("sensor");
        if (Object.hasOwn(settings, "timezone")) submission.timezone = timezone.value;
        if (Object.hasOwn(settings, "price_limit"))
          submission.price_limit = values.get("price_limit") === "" ? null : Number(values.get("price_limit"));
        fields.disabled = true;
        try {
          const result = await save({revision: view.revision, settings: submission});
          pending = result.id;
          pendingUntil = Date.now() + (result.confirm_within_s + 8) * 1000;
          feedback.textContent = "Waiting for the ESP32 to confirm the save.";
        } catch (error) {
          feedback.textContent = error.message;
          fields.disabled = false;
        }
      }
    }, fields);
  }

  function renderForecast(view) {
    if (!view.live || view.settings?.mode !== "cheapest" || view.forecast_market === "none") {
      forecast.replaceChildren();
      return;
    }
    const clock = new Intl.DateTimeFormat(undefined, {timeZone: view.forecast_timezone, hour: "2-digit",
      minute: "2-digit", timeZoneName: "shortOffset"});
    forecast.replaceChildren(panel("Selected intervals · " + view.forecast_market,
      h("div", {class: "feature-fields"}, ["today", "tomorrow"].map(day =>
        h("div", {}, h("h3", {}, day === "today" ? "Today" : "Tomorrow"),
          view[day]?.length ? h("ul", {class: "schedule-slots"}, view[day].map(slot =>
            h("li", {}, clock.format(new Date(slot.start)) + " · " + slot.price + " ¢/kWh")))
            : h("p", {class: "muted"}, "Intervals unavailable."))))));
  }
  return root;
}

function temperatureAlerts(assetId) {
  const feedback = h("p", {class: "muted feature-status", role: "status"}, "Loading alerts…");
  const active = h("div");
  const editor = h("div");
  const root = h("div", {class: "stack"}, panel("Active temperature alerts", feedback, active),
    panel("Temperature alert settings", editor));
  let renderedKey = "";
  let dirty = false;
  let confirmation = "";
  const save = monitorFeature(root, "temperature-alerts/" + assetId, update, feedback);

  function update(view) {
    const {settings, sensors} = view;
    feedback.textContent = confirmation;
    active.replaceChildren(view.active.length
      ? h("ul", {class: "alert-list"}, view.active.map(alert =>
        h("li", {}, h("strong", {}, alert.message), h("div", {class: "muted"},
          new Date(alert.since * 1000).toLocaleString()))))
      : h("p", {class: "muted"}, settings.temperature ? "No active temperature alerts." : "Temperature alerts are disabled."));
    const key = JSON.stringify([settings, sensors]);
    if (dirty || renderedKey === key) return;
    renderedKey = key;
    const choices = new Map(sensors.map(sensor => [sensor.id, sensor.name]));
    for (const id of settings.sensors) {
      if (!choices.has(id)) choices.set(id, "Saved sensor (unavailable)");
    }
    const formNode = form([
      h("label", {class: "check-label"},
        input("temperature", "checkbox", {required: false, checked: settings.temperature}), "Enable temperature alerts"),
      checkboxGroup("Temperature sources", [...choices], settings.sensors, "sensor"),
      ...[["heat", "Heating"], ["cool", "Cooling"], ["other", "Dry, fan, off or offline"]].map(([mode, title]) =>
        h("fieldset", {class: "feature-fieldset"}, h("legend", {}, title), h("div", {class: "feature-fields"},
          ...[["low", "Low (°C)"], ["high", "High (°C)"]].map(([side, label]) =>
            field(label, input(mode + "_" + side, "number", {min: -40, max: 60, step: 1, value: settings[mode + "_" + side]})))))),
      h("p", {class: "muted"}, "Email is sent to your verified addresses when the system SMTP gateway is configured.")
    ], "Save alerts", async (values, target) => {
      const rules = {temperature: values.temperature === "on", sensors: new FormData(target).getAll("sensor")};
      for (const key of ["heat_low", "heat_high", "cool_low", "cool_high", "other_low", "other_high"])
        rules[key] = Number(values[key]);
      const updated = await save(rules);
      if (!updated) return;
      dirty = false;
      renderedKey = "";
      confirmation = "Alert settings saved.";
      update(updated);
    });
    formNode.classList.add("feature-form");
    formNode.addEventListener("input", () => { dirty = true; confirmation = ""; });
    editor.replaceChildren(formNode);
  }
  return root;
}
