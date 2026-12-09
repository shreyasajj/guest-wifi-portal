// Guest page helpers: cooldown countdown, approval polling and the device name. No framework.
(function () {
  // Countdown: <span data-countdown="20"> + optional button[data-countdown-enable]
  document.querySelectorAll("[data-countdown]").forEach(function (el) {
    var left = parseInt(el.getAttribute("data-countdown"), 10) || 0;
    var btn = document.querySelector("[data-countdown-enable]");
    if (btn) btn.disabled = left > 0;
    var tick = function () {
      el.textContent = left > 0 ? left + "s" : "now";
      if (left <= 0) { if (btn) btn.disabled = false; return; }
      left -= 1;
      setTimeout(tick, 1000);
    };
    tick();
  });

  // Approval polling: <div data-poll="/waiting/status">
  var poll = document.querySelector("[data-poll]");
  if (poll) {
    var url = poll.getAttribute("data-poll");
    var delay = 2000;
    var check = function () {
      fetch(url, { credentials: "same-origin", cache: "no-store" })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (d.state === "approved" || d.state === "failed") { window.location.href = d.next; return; }
          delay = 2000; setTimeout(check, delay);
        })
        .catch(function () { delay = Math.min(delay * 2, 15000); setTimeout(check, delay); });
    };
    setTimeout(check, delay);
  }

  // Device name: <input data-auto-name data-first data-label-phone data-label-other>. The name the
  // server suggested follows the chosen device type until the guest edits it. iPadOS reports
  // itself as a Mac, so a Mac with a touch screen is renamed an iPad.
  var nick = document.querySelector("[data-auto-name]");
  if (nick) {
    var labels = { phone: nick.getAttribute("data-label-phone"), other: nick.getAttribute("data-label-other") };
    var first = nick.getAttribute("data-first") || "";
    var named = function (label) { return (first + " " + label).trim(); };
    var auto = nick.value;
    if (labels.other === "Mac" && navigator.maxTouchPoints > 1) {
      labels.other = "iPad";
      if (nick.value === named("Mac")) { nick.value = auto = named("iPad"); }
    }
    nick.addEventListener("input", function () { auto = null; });
    document.querySelectorAll("input[name=device_type]").forEach(function (r) {
      r.addEventListener("change", function () {
        if (auto !== null && nick.value === auto && labels[r.value]) { nick.value = auto = named(labels[r.value]); }
      });
    });
  }

  // Disable submit buttons after the first click to avoid double posts.
  document.querySelectorAll("form[data-once]").forEach(function (f) {
    f.addEventListener("submit", function () {
      f.querySelectorAll("button[type=submit]").forEach(function (b) { setTimeout(function () { b.disabled = true; }, 0); });
    });
  });
})();
