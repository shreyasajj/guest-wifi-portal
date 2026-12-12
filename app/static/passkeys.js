// Passkey ceremonies for the guest pages. No framework, no inline script; driven by data- attributes.
//
//   <button data-pk-signin data-pk-tx data-pk-options data-pk-verify data-pk-csrf>  sign in (get())
//   <button data-pk-register data-pk-options data-pk-verify data-pk-csrf [data-pk-tx]
//           [data-pk-name="#input"]>                                                register (create())
//   <button data-pk-stepup data-pk-options data-pk-verify data-pk-csrf>            step-up (get()) before managing
//   <div data-pk-poll="/passkeys/status" data-pk-state="pending">                  reload when the state changes
//   <p data-pk-status>                                                              messages
//   <div data-pk-reload="15">                                                       reload every 15 s
(function () {
  "use strict";

  // ---------------------------------------------------------------- base64url <-> ArrayBuffer
  function toBuffer(value) {
    var b64 = value.replace(/-/g, "+").replace(/_/g, "/");
    b64 += "===".slice((b64.length + 3) % 4);
    var raw = atob(b64);
    var bytes = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes.buffer;
  }

  function fromBuffer(buffer) {
    var bytes = new Uint8Array(buffer);
    var raw = "";
    for (var i = 0; i < bytes.length; i++) raw += String.fromCharCode(bytes[i]);
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // ------------------------------------------------------- JSON options -> PublicKeyCredential*Options
  function descriptors(list) {
    return (list || []).map(function (c) {
      var d = { type: c.type || "public-key", id: toBuffer(c.id) };
      if (c.transports) d.transports = c.transports;
      return d;
    });
  }

  function creationOptions(json) {
    var o = Object.assign({}, json);
    o.challenge = toBuffer(json.challenge);
    o.user = Object.assign({}, json.user, { id: toBuffer(json.user.id) });
    o.excludeCredentials = descriptors(json.excludeCredentials);
    return o;
  }

  function requestOptions(json) {
    var o = Object.assign({}, json);
    o.challenge = toBuffer(json.challenge);
    o.allowCredentials = descriptors(json.allowCredentials);
    return o;
  }

  // ------------------------------------------------------- PublicKeyCredential -> JSON
  function credentialJSON(cred) {
    var r = cred.response;
    var response = { clientDataJSON: fromBuffer(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = fromBuffer(r.attestationObject);
      response.transports = typeof r.getTransports === "function" ? r.getTransports() : [];
    } else {
      response.authenticatorData = fromBuffer(r.authenticatorData);
      response.signature = fromBuffer(r.signature);
      response.userHandle = r.userHandle ? fromBuffer(r.userHandle) : null;
    }
    return {
      id: cred.id,
      rawId: fromBuffer(cred.rawId),
      type: cred.type,
      response: response,
      clientExtensionResults: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
      authenticatorAttachment: cred.authenticatorAttachment || null,
    };
  }

  // ------------------------------------------------------------------ helpers
  function unsupported() {
    if (!window.isSecureContext) return "Passkeys need a secure (https) connection. Open this page over https.";
    if (!window.PublicKeyCredential || !navigator.credentials) return "This browser doesn't support passkeys. Try another browser or device.";
    return "";
  }

  function friendly(err) {
    if (err && err.name === "NotAllowedError") return "The passkey prompt was closed or timed out. Try again.";
    if (err && err.name === "InvalidStateError") return "This device already has a passkey for you.";
    if (err && err.name === "SecurityError") return "Passkeys can't be used on this address.";
    if (err && err.message) return err.message;
    return "Something went wrong. Try again.";
  }

  function post(url, csrf, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body),
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (!r.ok) {
          var err = new Error(data.error || "Something went wrong. Try again.");
          err.stepup = !!data.stepup;
          throw err;
        }
        return data;
      });
    });
  }

  function create(json) {
    return navigator.credentials.create({ publicKey: creationOptions(json) }).then(credentialJSON);
  }

  function get(json) {
    return navigator.credentials.get({ publicKey: requestOptions(json) }).then(credentialJSON);
  }

  window.GuestPasskeys = { toBuffer: toBuffer, fromBuffer: fromBuffer, create: create, get: get, post: post, friendly: friendly };

  // ------------------------------------------------------------------ wiring
  var status = document.querySelector("[data-pk-status]");
  function say(text) { if (status) status.textContent = text; }

  function ceremony(btn, run) {
    var problem = unsupported();
    if (problem) { say(problem); btn.disabled = true; return; }
    btn.addEventListener("click", function () {
      btn.disabled = true;
      say("Waiting for your passkey…");
      run().then(function (data) {
        if (data && data.redirect) { window.location.assign(data.redirect); return; }
        if (data && data.next) { window.location.assign(data.next); return; }
        window.location.reload();
      }).catch(function (err) {
        say(friendly(err));
        // The step-up has lapsed: the reloaded page offers the "verify with your passkey" action.
        if (err && err.stepup) { setTimeout(function () { window.location.reload(); }, 2500); return; }
        btn.disabled = false;
      });
    });
  }

  document.querySelectorAll("[data-pk-signin]").forEach(function (btn) {
    var d = btn.dataset;
    ceremony(btn, function () {
      return post(d.pkOptions, d.pkCsrf, { tx: d.pkTx }).then(function (opts) {
        return get(opts.options).then(function (response) {
          return post(d.pkVerify, d.pkCsrf, { tx: d.pkTx, challenge_id: opts.challenge_id, response: response });
        });
      });
    });
  });

  document.querySelectorAll("[data-pk-register]").forEach(function (btn) {
    var d = btn.dataset;
    ceremony(btn, function () {
      var nameInput = d.pkName ? document.querySelector(d.pkName) : null;
      return post(d.pkOptions, d.pkCsrf, { tx: d.pkTx || null }).then(function (opts) {
        return create(opts.options).then(function (response) {
          return post(d.pkVerify, d.pkCsrf, {
            tx: d.pkTx || null,
            challenge_id: opts.challenge_id,
            response: response,
            name: nameInput ? nameInput.value : "",
          });
        });
      });
    });
  });

  document.querySelectorAll("[data-pk-stepup]").forEach(function (btn) {
    var d = btn.dataset;
    ceremony(btn, function () {
      return post(d.pkOptions, d.pkCsrf, {}).then(function (opts) {
        return get(opts.options).then(function (response) {
          return post(d.pkVerify, d.pkCsrf, { challenge_id: opts.challenge_id, response: response });
        });
      });
    });
  });

  var poll = document.querySelector("[data-pk-poll]");
  if (poll) {
    var pollUrl = poll.getAttribute("data-pk-poll");
    var seen = poll.getAttribute("data-pk-state");
    var wasPending = poll.getAttribute("data-pk-pending") === "1";
    var delay = 4000;
    var check = function () {
      fetch(pollUrl, { credentials: "same-origin", cache: "no-store" })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (data && data.state && (data.state !== seen || !!data.pending !== wasPending)) { window.location.reload(); return; }
          delay = 4000;
          setTimeout(check, delay);
        })
        .catch(function () { delay = Math.min(delay * 2, 30000); setTimeout(check, delay); });
    };
    setTimeout(check, delay);
  }

  var reload = document.querySelector("[data-pk-reload]");
  if (reload) {
    var seconds = parseInt(reload.getAttribute("data-pk-reload"), 10) || 15;
    setTimeout(function () { window.location.reload(); }, seconds * 1000);
  }
})();
