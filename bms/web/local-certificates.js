"use strict";

function localCertificatesPage() {
  const root = h("div", {class: "stack"});
  const request = (action, values = {}) => api("local-certificates/" + action, values);

  async function refresh() {
    try {
      const inventory = await request("inventory");
      root.replaceChildren(...certificateInventory(inventory, request, refresh));
    } catch (error) {
      if (!root.isConnected) return;
      root.replaceChildren(panel("Certificate access", h("p", {}, error.message),
        portal === "admin" ? button("Open MFA settings", () => navigate("System Settings", "Multi-Factor Authentication")) : null,
        form([field("Authenticator code", input("code", "text", {
          inputmode: "numeric", autocomplete: "one-time-code", pattern: "[0-9]{6}", maxlength: 6
        }))], "Verify", async ({code}, element) => {
          element.reset();
          await request("unlock", {code});
          await refresh();
        })));
    }
  }

  refresh();
  return root;
}

function certificateFile(name, contents) {
  const url = URL.createObjectURL(new Blob([contents], {type: "application/octet-stream"}));
  const link = h("a", {href: url, download: name});
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function certificateInventory(state, request, refresh) {
  const apply = async (action, values) => {
    await request(action, values);
    await refresh();
    message("Certificate inventory updated.");
  };
  const act = (label, action, body) => button(label, async () => {
    try { await apply(action, body); }
    catch (error) { message(error.message); }
  });
  const caLabel = ca => "Generation " + ca.generation + " · " + ca.state;
  const admin = portal === "admin";
  if (!state.sites.length) return [panel("No certificate locations", h("p", {}, "Create a location first."))];
  return state.sites.map(site => {
    const scoped = values => ({...values, site: site.id});
    const cas = state.authorities.filter(ca => ca.site === site.id);
    const assets = state.assets.filter(asset => asset.site === site.id);
    const gateways = state.gateways.filter(gateway => gateway.site === site.id);
    const siteForms = [];
    const eligible = admin ? assets : assets.filter(asset => asset.active);
    const result = h("div", {class: "stack"});
    const assetSelect = select("asset", options(eligible, item => item.name));
    const hostnameInput = input("hostname", "text", {maxlength: 253, placeholder: "heating.home.arpa"});
    assetSelect.addEventListener("change", () => {
      hostnameInput.value = gateways.find(gateway => gateway.asset === assetSelect.value)?.hostname || "";
      result.replaceChildren();
    });
    const setup = panel("Set up a gateway",
      h("p", {}, "BMS uses the location’s active CA. If the location has no CA, BMS creates one for an administrator."),
      eligible.length ? form([
        field("District heating asset", assetSelect), field("Gateway LAN DNS name", hostnameInput),
        admin ? h("label", {class: "check-label"}, input("replace_token", "checkbox", {required: false}),
          "Replace the existing cloud token") : null
      ], "Prepare gateway", async values => {
        if (values.replace_token === "on" && !confirm("Replace this gateway’s cloud token? Its old token stops working immediately.")) return;
        result.replaceChildren();
        const prepared = await request("prepare", scoped({...values, replace_token: values.replace_token === "on"}));
        const secret = prepared.token ? h("pre", {class: "token"}, prepared.token) : null;
        result.replaceChildren(
          h("p", {}, "Approved for " + prepared.hostname + ". Close Serial Monitor before running the USB tool."),
          h("a", {href: "/provision_gateway.py", download: "provision_gateway.py"}, "Download USB setup tool"),
          h("p", {}, "Run this on the computer connected to the gateway. Replace PORT with its USB serial port."),
          h("code", {}, "python3 provision_gateway.py --port PORT --url " + prepared.exchange_url +
            " --output ~/gateway-panel"),
          secret ? h("div", {}, h("strong", {}, "Gateway cloud token"), secret,
            button("Hide token", () => { secret.textContent = ""; secret.hidden = true; })) :
            h("p", {}, "Use the saved gateway cloud token. If it was stored only as a hash, an administrator can explicitly replace it."),
          button("Refresh certificate status", refresh));
      }) : h("p", {}, "Register a district heating asset at this location first."), result);
    if (admin) {
      siteForms.push(form([field("CA name", input("name", "text", {maxlength: 64}))], "Create site CA",
        values => apply("create-ca", scoped(values))));
      if (state.accounts.length) {
        siteForms.push(form([field("Site certificate administrator", select("account", options(state.accounts, item => item.username)))],
          "Grant site access", values => apply("grant", scoped(values))));
      }
      for (const entry of state.operators.filter(operator => operator.site === site.id)) {
        siteForms.push(h("div", {class: "row-actions"}, entry.username,
          act("Remove site access", "revoke", scoped({account: entry.account}))));
      }
    }
    const unassigned = assets.filter(asset => asset.active && !gateways.some(gateway => gateway.asset === asset.id));
    if (unassigned.length && cas.some(ca => ca.state === "active")) {
      siteForms.push(form([
        field("District heating asset", select("asset", options(unassigned, item => item.name))),
        field("Issuing CA", select("ca", options(cas.filter(ca => ca.state === "active"), caLabel))),
        field("Gateway LAN DNS name", input("hostname", "text", {maxlength: 253}))
      ], "Assign gateway", values => apply("assign", scoped(values))));
    }
    const caTable = table(["CA", "Fingerprint", "Valid from", "Expires", "Actions"], cas.map(ca => [
      caLabel(ca), h("code", {}, ca.fingerprint), ca.starts, ca.expires,
      h("div", {class: "row-actions"}, button("Download CA", () => certificateFile("gateway-ca.pem", ca.pem)),
        admin && ca.state === "staged" ? act("Promote", "ca-state", scoped({ca: ca.id, state: "active"})) : null,
        admin && ca.state !== "retired" ? act("Retire", "ca-state", scoped({ca: ca.id, state: "retired"})) : null)
    ]), "No site CAs.");
    const gatewayCards = gateways.map(gateway => {
      const asset = assets.find(item => item.id === gateway.asset);
      const assigned = values => scoped({asset: gateway.asset, ...values});
      const ca = cas.find(item => item.id === gateway.ca);
      const replacements = cas.filter(item => item.id !== ca.id && item.state !== "retired");
      const bundle = form([
        field("Local HTTPS port", input("port", "number", {min: 1, max: 65535, value: 8443})),
        field("Gateway local bearer", input("token", "password", {
          pattern: "[0-9a-f]{64}", maxlength: 64, autocomplete: "new-password"
        }))
      ], "Download gateway.txt", ({port, token}, element) => {
        try {
          certificateFile("gateway.txt", "gateway=" + gateway.hostname + "\nport=" + port + "\ntoken=" + token + "\n");
        } finally {
          element.elements.token.value = "";
        }
      });
      const dual = replacements.length ? form([field("Second CA for panel rollover", select("ca", options(replacements, caLabel)))],
        "Download dual-trust gateway-ca.pem", ({ca: other}) => {
          certificateFile("gateway-ca.pem", ca.pem + cas.find(item => item.id === other).pem);
        }) : null;
      const result = h("div", {class: "row-actions"});
      const csr = h("input", {name: "csr", type: "file", accept: ".csr,.pem", required: true});
      const offline = form([field("Gateway CSR file", csr)], "Sign offline CSR", async () => {
        const file = csr.files[0];
        if (!file || file.size > 4096) throw new Error("Choose a PEM CSR file of at most 4096 bytes.");
        const issued = await request("offline", assigned({
          request_id: crypto.randomUUID().replaceAll("-", ""), csr_pem: await file.text()
        }));
        if (issued.state !== "issued") throw new Error("Approve enrollment before signing an offline CSR.");
        result.replaceChildren(
          button("Download leaf", () => certificateFile("gateway-leaf.pem", issued.leaf_pem)),
          button("Download CA", () => certificateFile("gateway-ca.pem", issued.ca_pem)),
          button("Refresh inventory", refresh));
        message("Certificate issued. Install it over USB and verify the gateway fingerprint.");
      });
      const installed = gateway.requests.find(item => item.installed_at);
      const issued = gateway.requests.find(item => item.leaf);
      const records = table(["Request", "State", "Fingerprint", "Expires", "Actions"], gateway.requests.map(item => [
        h("code", {}, item.request_id),
        [item.state.replaceAll("_", " "), item.expiry === "expired" ? "expired" :
          item.expiry === "urgent" ? "expires within 7 days" : item.expiry === "warning" ? "expires within 30 days" : null,
          item.reason].filter(Boolean).join(" · "),
        h("code", {}, item.fingerprint || "—"), item.expires || "—", h("div", {class: "stack"},
          button("Download CSR", () => certificateFile("gateway.csr", item.csr)),
          item.leaf ? button("Download leaf", () => certificateFile("gateway-leaf.pem", item.leaf)) : null,
          asset.active && item.leaf && item.state !== "retired" ? button("Retire leaf", async () => {
            if (!confirm("Retire this leaf in the inventory and pause future issuance? Installed panels may continue trusting it.")) return;
            try { await apply("retire-leaf", assigned({request_id: item.request_id})); }
            catch (error) { message(error.message); }
          }) : null,
          asset.active && item.offline && item.state === "issued" ? form([field("Fingerprint verified over USB",
            input("fingerprint", "text", {pattern: "[0-9a-f]{64}", maxlength: 64}))], "Confirm USB installation",
            values => apply("confirm-usb", assigned({request_id: item.request_id, ...values}))) : null)
      ]), "No certificate requests.");
      return panel(asset.name,
        h("p", {}, "LAN DNS: " + gateway.hostname + " · HTTPS port 8443 by default"),
        h("p", {}, "Last cloud check-in: " + (gateway.last_seen || "Unavailable since server start")),
        h("p", {}, gateway.approved ? "Enrollment approved" : "Pending approval",
          gateway.rollover ? " · USB rollover required" : ""),
        h("p", {}, "Latest issued leaf: ", h("code", {}, issued?.fingerprint || "—")),
        h("p", {}, "Last confirmed installed leaf: ", h("code", {}, installed?.fingerprint || "—")),
        asset.active ? act(gateway.approved ? "Pause enrollment" : "Approve enrollment",
          "approve", assigned({enabled: !gateway.approved})) : h("p", {}, "Gateway credential is revoked."),
        h("h3", {}, "Offline signing request"), asset.active ? offline : null, result,
        h("h3", {}, "Indoor GUI microSD files"), h("p", {},
          "Keep gateway.txt private. The local bearer stays in this browser during export."),
        bundle, button("Download gateway-ca.pem", () => certificateFile("gateway-ca.pem", ca.pem)), dual,
        asset.active && replacements.length ? form([
          field("Replacement CA", select("ca", options(replacements, caLabel))),
          h("label", {class: "check-label"}, input("panels_ready", "checkbox"), "All panels trust both CAs")
        ], "Switch issuing CA", values => apply("switch", assigned({...values, panels_ready: values.panels_ready === "on"}))) : null,
        asset.active ? form([
          field("New LAN DNS name", input("hostname", "text", {maxlength: 253})),
          h("label", {class: "check-label"}, input("usb_ready", "checkbox"), "Ready to commission the new name over USB")
        ], "Change hostname", values => apply("rename", assigned({...values, usb_ready: values.usb_ready === "on"}))) : null,
        records);
    });
    const audit = state.audit.filter(entry => entry.site === site.id);
    return h("section", {class: "stack"}, h("h2", {}, site.name), setup,
      h("details", {class: "panel stack"}, h("summary", {}, "Advanced certificates and CA rollover"),
      panel("Site CAs and assignments", caTable, ...siteForms), ...gatewayCards, panel("Certificate audit", table(["Time", "Actor", "Action", "Target", "Details"], audit.map(row =>
        [row.at, row.actor, row.action, row.target, row.detail]), "No certificate events."))));
  });
}

function adminAuthenticatorPage() {
  const root = h("div", {class: "stack"});
  const request = (action, values = {}) => api("admin/mfa/" + action, values);

  function credentials(configured) {
    return [
      field("Administrator password", input("password", "password", {autocomplete: "current-password", maxlength: 256})),
      configured ? codeField("current_code", "Current authenticator code") : null
    ];
  }

  function codeField(name, label) {
    return field(label, input(name, "text", {
      inputmode: "numeric", autocomplete: "one-time-code", pattern: "[0-9]{6}", maxlength: 6
    }));
  }

  async function refresh() {
    const {configured} = await request("status");
    const passwordForm = form(credentials(configured), configured ? "Set up replacement" : "Set up authenticator",
      async (values, element) => {
        element.reset();
        const {seed} = await request("start", values);
        const verify = form([codeField("code", "Code from the new authenticator")], "Enable authenticator",
          async ({code}, entry) => {
            entry.reset();
            await request("finish", {code});
            root.replaceChildren();
            message("Authenticator enabled. Use the next code to unlock Local Certificates.");
            await refresh();
          });
        verify.append(button("Cancel setup", async () => {
          root.replaceChildren();
          try { await request("cancel"); } catch (error) { message(error.message); }
          await refresh();
        }));
        root.replaceChildren(panel("Add account to your authenticator",
          h("p", {}, "Add a time-based account named BMS Admin with this setup key. It expires in five minutes."),
          h("code", {}, seed), verify));
      });
    const disable = configured ? panel("Turn off MFA",
      h("p", {}, "Turning off MFA locks Local Certificates for the global administrator until MFA is enabled again."),
      form(credentials(true), "Turn off MFA", async (values, element) => {
        if (!confirm("Turn off administrator MFA for Local Certificates?")) return;
        element.reset();
        await request("disable", values);
        message("Administrator authenticator disabled.");
        await refresh();
      })) : null;
    root.replaceChildren(panel(configured ? "Authenticator enabled" : "Authenticator disabled",
      h("p", {}, "The authenticator is required to unlock administrator access to Local Certificates."), passwordForm),
      ...(disable ? [disable] : []));
  }

  refresh().catch(error => root.replaceChildren(h("p", {role: "alert"}, error.message)));
  return root;
}
