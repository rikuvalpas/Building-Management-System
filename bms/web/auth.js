"use strict";

const admin = document.documentElement.dataset.portal === "admin";
const content = document.getElementById("content");
const statusLine = document.getElementById("status");
let secretFieldId = 0;
const names = {email: "Email", totp: "Authenticator app", passkey: "Passkey"};

async function api(action, data = {}) {
    const response = await fetch("/access/" + action, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(data),
        signal: AbortSignal.timeout(10000),
    });
    const result = await response.json();
    if (!response.ok) {
        const error = new Error(result.error);
        error.status = response.status;
        throw error;
    }
    return result;
}

function node(tag, text) {
    const element = document.createElement(tag);
    if (text) element.textContent = text;
    return element;
}

function message(text) {
    statusLine.textContent = text;
}

async function run(control, action) {
    if (control.disabled) return;
    control.disabled = true;
    message("");
    try {
        await action();
    } catch (error) {
        message(error.message);
    } finally {
        control.disabled = false;
    }
}

function button(parent, title, action) {
    const control = node("button", title);
    control.type = "button";
    control.onclick = () => run(control, action);
    parent.append(control);
    return control;
}

function secretField(label, field, caption) {
    const group = node("div");
    group.className = "secret-field";
    const row = node("div");
    row.className = "secret-field-input";
    const toggle = node("button");
    toggle.type = "button";
    const subject = /token/i.test(caption) ? "access token" : /secret/i.test(caption) ? "access secret" : "password";
    field.id = "secret-field-" + ++secretFieldId;
    label.htmlFor = field.id;
    toggle.setAttribute("aria-controls", field.id);
    function show(visible) {
        field.type = visible ? "text" : "password";
        toggle.textContent = visible ? "Hide" : "Show";
        toggle.setAttribute("aria-label", toggle.textContent + " " + subject);
    }
    toggle.onclick = () => show(field.type === "password");
    show(false);
    row.append(field, toggle);
    group.append(label, row);
    return {group, clear: () => { field.value = ""; show(false); }};
}

function form(parent, title, label, fields, action, captcha) {
    if (title) parent.append(node("h2", title));
    const element = node("form");
    const secrets = [];
    for (const [name, caption, attrs = {}] of fields) {
        const wrapper = node("label", caption);
        const {options, multiline, ...properties} = attrs;
        const field = node(options ? "select" : multiline ? "textarea" : "input");
        Object.assign(field, {name, required: true, ...properties});
        if (options) {
            for (const [value, display] of options) {
                field.add(new Option(display, value, false, properties.value === value));
            }
        }
        if (field.type === "password") {
            const secret = secretField(wrapper, field, caption);
            secrets.push(secret);
            element.append(secret.group);
        } else {
            wrapper.append(field);
            element.append(wrapper);
        }
    }
    const submit = node("button", label);
    submit.type = "submit";
    if (captcha) element.append(captcha);
    element.append(submit);
    element.onsubmit = event => {
        event.preventDefault();
        const data = Object.fromEntries(new FormData(element));
        if (captcha && !data.altcha) {
            message("Complete the bot protection check before signing in.");
            return;
        }
        for (const secret of secrets) secret.clear();
        for (const field of element.querySelectorAll('input[autocomplete="one-time-code"]')) {
            field.value = "";
        }
        run(submit, async () => {
            try {
                await action(data);
            } finally {
                if (captcha?.isConnected) captcha.reset?.();
            }
        });
    };
    parent.append(element);
    return element;
}

const username = ["username", "Username", {autocomplete: "username", maxLength: 64}];
const password = ["password", "Password", {type: "password", autocomplete: "current-password", maxLength: 256}];
const currentPassword = [password[0], "Current password", password[2]];
const newPassword = ["password", "New password", {
    type: "password", autocomplete: "new-password", minLength: 12, maxLength: 256,
}];
const code = ["code", "Verification code", {autocomplete: "one-time-code", inputMode: "numeric", maxLength: 8}];

function view(title, signedIn = false) {
    document.title = title + " | Building Management";
    document.getElementById("heading").textContent = title;
    document.getElementById("navigation").hidden = !signedIn || admin;
    document.getElementById("admin-navigation").hidden = !signedIn || !admin;
    document.getElementById("auth-sidebar").hidden = !signedIn;
    document.getElementById("auth-layout").classList.toggle("shell", signedIn);
    if (admin) {
        document.getElementById("auth-username").textContent = "Administrator";
        const section = location.pathname === "/users" ? "users" : "settings";
        for (const link of document.querySelectorAll("#admin-navigation [data-section]")) {
            if (link.dataset.section === section) link.setAttribute("aria-current", "page");
            else link.removeAttribute("aria-current");
        }
    }
    content.replaceChildren();
    message("");
}

function login() {
    view(admin ? "Administrator sign-in" : "Controller sign-in");
    const captcha = node("altcha-widget");
    captcha.setAttribute("challenge", "/access/login-challenge");
    captcha.setAttribute("name", "altcha");
    form(content, "", "Sign in", admin ? [password] : [username, password], async data => {
        const result = await api("login", data);
        if (admin) location.replace("/");
        else if (result.methods?.length) verify(result.methods);
        else location.replace("/");
    }, captcha);
    if (!admin) button(content, "Forgot password", recover);
}

function recover() {
    view("Password recovery");
    form(content, "", "Send recovery code", [username], async data => {
        await api("recover-start", data);
        view("Set a new password");
        message("If the account has a verified email address, a recovery code will be sent.");
        form(content, "", "Reset password", [code, newPassword], async values => {
            await api("recover-finish", {...data, ...values});
            login();
            message("Password updated. Sign in with your new password.");
        });
        button(content, "Back to sign-in", login);
    });
    button(content, "Back to sign-in", login);
}

function decode(value) {
    return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
}

function encode(value) {
    return btoa(String.fromCharCode(...new Uint8Array(value)))
        .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function webauthn(options, register) {
    if (!window.PublicKeyCredential) throw new Error("Passkeys are unavailable in this browser.");
    const publicKey = options.publicKey;
    publicKey.challenge = decode(publicKey.challenge);
    if (register) publicKey.user.id = decode(publicKey.user.id);
    const descriptors = publicKey[register ? "excludeCredentials" : "allowCredentials"] || [];
    for (const item of descriptors) item.id = decode(item.id);
    const credential = await navigator.credentials[register ? "create" : "get"]({publicKey});
    if (!credential) throw new Error("Passkey operation cancelled.");
    const response = {clientDataJSON: encode(credential.response.clientDataJSON)};
    for (const field of register ? ["attestationObject"] : ["authenticatorData", "signature", "userHandle"]) {
        if (credential.response[field]) response[field] = encode(credential.response[field]);
    }
    return {id: credential.id, rawId: encode(credential.rawId), type: credential.type,
        response, clientExtensionResults: credential.getClientExtensionResults()};
}

function verify(methods) {
    let emailSent = false;
    const finish = async (method, payload) => {
        await api("verify", {method, ...payload});
        location.replace("/");
    };
    const choices = {
        passkey: ["Passkey", "Use the passkey you saved on a device or security key."],
        totp: ["Authenticator app", "Enter the 6-digit code from your app."],
        email: ["Email code", "Get an 8-digit code at your verified email addresses."],
    };

    function show(method) {
        view("Verify your sign-in");
        const card = node("div");
        card.className = "mfa-card";
        const title = node("h2", method ? choices[method][0] : "Choose a verification method");
        title.tabIndex = -1;
        card.append(title);
        content.append(card);
        title.focus();

        function codeForm(label, length) {
            const field = [code[0], label, {...code[2], maxLength: length, pattern: `[0-9]{${length}}`}];
            return form(card, "", "Verify and sign in", [field], data => finish(method, data));
        }

        if (!method) {
            const options = node("div");
            options.className = "mfa-options";
            for (const option of methods) {
                const [label, detail] = choices[option];
                const control = button(options, label, () => show(option));
                control.className = "mfa-option";
                control.append(node("span", detail));
            }
            card.append(options);
        } else if (method === "passkey") {
            card.append(node("p", "Continue and follow your browser’s prompt to use your passkey."));
            button(card, "Continue with passkey", async () =>
                finish("passkey", {credential: await webauthn(await api("passkey-start"), false)}));
        } else if (method === "totp") {
            card.append(node("p", "Open your authenticator app and enter the current 6-digit code for this account."));
            codeForm("6-digit authenticator code", 6);
        } else {
            card.append(node("p", emailSent
                ? "Check your inbox and enter the 8-digit code. The code expires after 5 minutes."
                : "Send a sign-in code to your verified email addresses."));
            const emailForm = emailSent ? codeForm("8-digit email code", 8) : null;
            const send = button(card, emailSent ? "Resend code" : "Send email code", async () => {
                await api("email-send");
                if (!card.isConnected) return;
                emailSent = true;
                if (!emailForm) show("email");
                content.querySelector('input[name="code"]').focus();
                message(emailForm ? "A new email code was requested." : "Email code requested.");
            });
            if (emailSent) send.className = "mfa-secondary";
        }

        const navigation = node("div");
        navigation.className = "mfa-navigation";
        if (method && methods.length > 1) {
            button(navigation, "Choose another method", () => show()).className = "mfa-secondary";
        }
        button(navigation, "Back to sign-in", async () => {
            await api("logout");
            login();
        }).className = "mfa-secondary";
        content.append(navigation);
    }

    show(methods.length === 1 ? methods[0] : undefined);
}

async function adminUsers() {
    const {users} = await api("users");
    view("Users", true);
    const userSection = node("section");
    userSection.id = "users";
    content.append(userSection);
    const accountPassword = {...newPassword[2], required: false};
    form(userSection, "", "Create account", [username, newPassword], async data => {
        await api("save-user", data);
        await adminUsers();
        message("Account created.");
    });
    if (!users.length) userSection.append(node("p", "No users have been added."));
    for (const user of users) {
        const row = node("details");
        row.append(node("summary", user.username));
        form(row, "", "Save user", [
            ["username", "Username", {...username[2], value: user.username}],
            ["password", "New password (optional)", accountPassword],
        ], async data => {
            await api("save-user", {id: user.id, ...data});
            await adminUsers();
            message("Account updated.");
        });
        const actions = node("div");
        actions.className = "admin-user-actions";
        button(actions, "Reset MFA", async () => {
            if (!window.confirm("Remove all MFA methods for " + user.username + "?")) return;
            await api("reset-mfa", {id: user.id});
            await adminUsers();
            message("MFA reset. The user can enroll again after signing in.");
        }).className = "admin-secondary-action";
        button(actions, "Delete user", async () => {
            if (!window.confirm("Delete " + user.username + "?")) return;
            await api("delete-user", {id: user.id});
            await adminUsers();
            message("Account deleted.");
        }).className = "admin-delete-action";
        row.append(actions);
        userSection.append(row);
    }
}

async function adminSmtp() {
    const {smtp} = await api("smtp");
    view("SMTP gateway", true);
    const smtpSection = node("section");
    smtpSection.id = "smtp-gateway";
    content.append(smtpSection);
    form(smtpSection, "", "Save SMTP settings", [
        ["host", "Server hostname or IP address", {value: smtp?.host || ""}],
        ["port", "Port", {type: "number", min: 1, max: 65535, value: smtp?.port || 587}],
        ["mode", "TLS mode", {options: [["starttls", "STARTTLS"], ["tls", "Implicit TLS"]],
            value: smtp?.mode || "starttls"}],
        ["sender", "From address", {type: "email", value: smtp?.sender || ""}],
        ["username", "SMTP username", {value: smtp?.username || ""}],
        ["password", smtp ? "SMTP password (leave blank to keep it)" : "SMTP password",
            {type: "password", autocomplete: "new-password", required: !smtp, maxLength: 1024}],
    ], async data => {
        await api("save-smtp", data);
        await adminSmtp();
        message("SMTP settings saved.");
    });
}

async function adminLoginAccess() {
    const {networks, client_ip} = await api("login-policy");
    view("Administrator sign-in access", true);
    const section = node("section");
    section.id = "admin-login-policy";
    const help = node("p", "Enter an IP address or CIDR network per line. Leave the list empty to allow sign-in from any address.");
    help.id = "admin-login-policy-help";
    const address = node("p", client_ip
        ? "Your current IP address is " + client_ip + "."
        : "The server could not identify your current IP address.");
    const feedback = node("p");
    feedback.setAttribute("role", "status");
    section.append(help, address);
    const editor = form(section, "", "Save sign-in access", [
        ["networks", "Allowed IP addresses and networks", {
            multiline: true, required: false, rows: 5, maxLength: 4096,
            value: networks.join("\n"), spellcheck: false,
            placeholder: "192.0.2.10\n198.51.100.0/24\n2001:db8::/48",
        }],
    ], async data => {
        feedback.textContent = "";
        try {
            const saved = await api("save-login-policy", data);
            editor.elements.networks.value = saved.networks.join("\n");
            feedback.textContent = saved.networks.length
                ? "Administrator sign-ins are restricted to the listed addresses."
                : "Administrator sign-ins are allowed from any address.";
        } catch (error) {
            feedback.textContent = error.message;
        }
    });
    editor.elements.networks.setAttribute("aria-describedby", help.id);
    section.append(feedback);
    content.append(section);
}

async function account() {
    const details = await api("account");
    view("Account security", true);
    document.getElementById("auth-username").textContent = details.username;
    const refresh = async (action, data, confirmation) => {
        await api(action, data);
        await account();
        message(confirmation);
    };
    content.append(node("h2", "Recovery and sign-in email"));
    for (const address of details.emails) {
        form(content, "", "Remove " + address, [currentPassword], data =>
            refresh("remove-address", {address, ...data}, "Email address removed."));
    }
    if (details.emails.length < 2) {
        form(content, "", "Send verification code", [
            ["address", "Email address", {type: "email", maxLength: 254}], currentPassword,
        ], async data => {
            await api("add-address", data);
            view("Verify email address", true);
            message("Check " + data.address + " for a verification code.");
            form(content, "", "Verify address", [code], values =>
                refresh("verify-address", values, "Email address verified."));
            button(content, "Cancel", account);
        });
    }

    content.append(node("h2", "Multifactor authentication"));
    content.append(node("p", "Enable at least one method to require a second step at sign-in. "
        + "If several methods are enabled, you can choose one at sign-in."));
    for (const method of details.methods) form(content, names[method], "Turn off " + names[method],
        [currentPassword], data => refresh("disable", {method, ...data}, "Sign-in method turned off."));
    if (details.emails.length && !details.methods.includes("email")) {
        form(content, "", "Enable email MFA", [currentPassword], data =>
            refresh("enable-email", data, "Email MFA enabled."));
    }
    if (!details.methods.includes("totp")) {
        form(content, "", "Set up authenticator app", [currentPassword], async data => {
            const {seed} = await api("totp-start", data);
            view("Set up authenticator app", true);
            content.append(node("p", "Add a time-based account in your app using this setup key."));
            content.append(node("code", seed));
            form(content, "", "Enable authenticator app", [code], values =>
                refresh("totp-finish", values, "Authenticator app enabled."));
            button(content, "Cancel", account);
        });
    }
    if (!details.methods.includes("passkey")) {
        form(content, "", "Register a passkey", [currentPassword], async data => {
            const credential = await webauthn(await api("register-start", data), true);
            await refresh("register-finish", {credential}, "Passkey registered.");
        });
    }
}

(async () => {
    const signOut = document.querySelector("[data-sign-out]");
    signOut.onclick = () => run(signOut, async () => {
        await api("logout");
        location.replace("/login");
    });
    try {
        if (location.pathname === "/login") login();
        else if (!admin) await account();
        else if (location.pathname === "/smtp") await adminSmtp();
        else if (location.pathname === "/sign-in-access") await adminLoginAccess();
        else await adminUsers();
    } catch (error) {
        login();
        if (error.status !== 401) message(error.message);
    }
})();
