document.addEventListener("DOMContentLoaded", () => {
  const menu = document.querySelector(".menu-button");
  menu?.addEventListener("click", () => {
    const open = document.body.classList.toggle("nav-open");
    menu.setAttribute("aria-expanded", String(open));
  });

  // Show progress, and stop a second submit, while a scan runs.
  document.querySelectorAll("form[data-scan]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (form.classList.contains("is-scanning")) {
        event.preventDefault();
        return;
      }
      form.classList.add("is-scanning");
      const button = form.querySelector('button[type="submit"]');
      if (button) {
        button.dataset.label = button.textContent;
        button.textContent = "Working…";
        button.setAttribute("aria-busy", "true");
      }
    });
  });
  // The browser can restore a page from memory with the old state.
  window.addEventListener("pageshow", () => {
    document.querySelectorAll("form.is-scanning").forEach((form) => {
      form.classList.remove("is-scanning");
      const button = form.querySelector('button[type="submit"]');
      if (button?.dataset.label) button.textContent = button.dataset.label;
      button?.removeAttribute("aria-busy");
    });
  });

  document.querySelectorAll("form[data-auto-submit] select").forEach((select) =>
    select.addEventListener("change", () => select.form.requestSubmit()));
  document.querySelectorAll("[data-print]").forEach((button) =>
    button.addEventListener("click", () => window.print()));
  document.querySelectorAll("[data-question]").forEach((button) =>
    button.addEventListener("click", () => {
      const field = document.getElementById("question");
      field.value = button.dataset.question;
      field.form.requestSubmit();
    }));

  const drop = document.querySelector(".drop");
  if (drop) {
    const input = drop.querySelector("input");
    const title = drop.querySelector("[data-file-name]");
    const show = () => {
      if (input.files.length) title.textContent = input.files[0].name;
    };
    input.addEventListener("change", show);
    for (const type of ["dragover", "dragleave", "drop"]) {
      drop.addEventListener(type, (event) => {
        event.preventDefault();
        drop.classList.toggle("is-over", type === "dragover");
        if (type === "drop" && event.dataTransfer.files.length) {
          input.files = event.dataTransfer.files;
          show();
        }
      });
    }
  }

  // One tooltip for every element with data-tip.
  const tip = document.createElement("div");
  tip.className = "tip";
  tip.hidden = true;
  document.body.append(tip);
  const showTip = (target, x, y) => {
    tip.textContent = target.dataset.tip;
    tip.hidden = false;
    const box = tip.getBoundingClientRect();
    tip.style.left = `${Math.max(8, Math.min(x + 14, window.innerWidth - box.width - 8))}px`;
    tip.style.top = `${y - box.height - 12 < 8 ? y + 18 : y - box.height - 12}px`;
  };
  document.addEventListener("pointermove", (event) => {
    const target = event.target.closest?.("[data-tip]");
    if (target) showTip(target, event.clientX, event.clientY);
    else tip.hidden = true;
  });
  document.addEventListener("focusin", (event) => {
    const target = event.target.closest?.("[data-tip]");
    if (!target) return;
    const box = target.getBoundingClientRect();
    showTip(target, box.left + box.width / 2, box.top);
  });
  document.addEventListener("focusout", () => { tip.hidden = true; });

  const endpoint = document.body.dataset.alerts;
  if (!endpoint) return;
  const count = document.getElementById("alert-count");
  const toasts = document.getElementById("toasts");
  let newest = null;
  const poll = async () => {
    if (document.hidden) return;
    try {
      const response = await fetch(`${endpoint}?after=${newest ?? 0}`, { cache: "no-store" });
      if (!response.ok) return;
      const data = await response.json();
      count.textContent = data.unread;
      count.hidden = data.unread === 0;
      // The first answer only sets the starting point.
      if (newest !== null) {
        for (const alert of data.alerts) {
          const toast = document.createElement("a");
          toast.className = "toast";
          toast.href = alert.scan_id ? `/scans/${Number(alert.scan_id)}` : "/alerts";
          const title = document.createElement("strong");
          title.textContent = alert.title;
          toast.append(title, alert.detail);
          toasts.append(toast);
          window.setTimeout(() => toast.remove(), 12000);
        }
      }
      newest = data.newest;
    } catch (_error) {
      // Offline or restarting: the next poll tries again.
    }
  };
  void poll();
  window.setInterval(poll, 10000);
});
