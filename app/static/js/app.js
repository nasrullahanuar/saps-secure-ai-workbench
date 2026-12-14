(() => {
  const root = document.documentElement;
  try {
    const savedTheme = localStorage.getItem("saps-theme");
    if (savedTheme === "light" || savedTheme === "dark") root.dataset.theme = savedTheme;
  } catch {
    // The theme still works in this tab when storage is unavailable.
  }

  function updateThemeButton() {
    const button = document.querySelector("[data-theme-toggle]");
    if (!button) return;
    const target = root.dataset.theme === "dark" ? "light" : "dark";
    const label = `Switch to ${target} mode`;
    button.setAttribute("aria-label", label);
    button.title = label;
  }

  updateThemeButton();
  document.addEventListener("htmx:load", updateThemeButton);
  document.addEventListener("htmx:historyRestore", updateThemeButton);
  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element) || !event.target.closest("[data-theme-toggle]")) return;
    const next = root.dataset.theme === "dark" ? "light" : "dark";
    root.dataset.theme = next;
    updateThemeButton();
    try {
      localStorage.setItem("saps-theme", next);
    } catch {
      // Persistence is optional when the browser blocks storage.
    }
  });

  const sidebar = document.querySelector("[data-sidebar]");
  const menuButton = document.querySelector("[data-menu-toggle]");
  if (sidebar && menuButton) {
    menuButton.addEventListener("click", () => {
      const open = sidebar.classList.toggle("is-open");
      menuButton.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("click", (event) => {
      if (window.innerWidth <= 820 && sidebar.classList.contains("is-open") &&
          !sidebar.contains(event.target) && !menuButton.contains(event.target)) {
        sidebar.classList.remove("is-open");
        menuButton.setAttribute("aria-expanded", "false");
      }
    });
  }

  const toast = document.querySelector("[data-toast]");
  if (toast) {
    const close = toast.querySelector("[data-toast-close]");
    if (close) close.addEventListener("click", () => { toast.hidden = true; });
    window.setTimeout(() => { toast.hidden = true; }, 5500);
  }

  const fileInput = document.querySelector("[data-file-input]");
  const dropZone = document.querySelector("[data-drop-zone]");
  const fileHint = document.querySelector("[data-file-hint]");
  if (fileInput && dropZone) {
    const updateFileHint = () => {
      const count = fileInput.files ? fileInput.files.length : 0;
      if (fileHint) fileHint.textContent = count ? `${count} file selected` : "Choose a file or drag it here";
    };
    fileInput.addEventListener("change", updateFileHint);
    ["dragenter", "dragover"].forEach((name) => dropZone.addEventListener(name, (event) => {
      event.preventDefault();
      dropZone.classList.add("is-dragging");
    }));
    ["dragleave", "drop"].forEach((name) => dropZone.addEventListener(name, (event) => {
      event.preventDefault();
      dropZone.classList.remove("is-dragging");
    }));
    dropZone.addEventListener("drop", (event) => {
      if (event.dataTransfer && event.dataTransfer.files.length) {
        fileInput.files = event.dataTransfer.files;
        updateFileHint();
      }
    });
  }

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!form.matches("[data-upload-form], [data-cosec-analysis]")) return;
    const button = form.querySelector("[data-submit-button]");
    if (button) {
      button.classList.add("is-loading");
      button.disabled = true;
    }
    const status = form.querySelector("[data-submit-status]");
    if (status) status.hidden = false;
  });

  const table = document.querySelector("[data-documents-table]");
  if (table) {
    const rows = Array.from(table.querySelectorAll("tbody tr[data-document-row]"));
    const filters = { service: "all", classification: "all" };
    const search = document.querySelector("[data-document-search]");
    const updateRows = () => {
      const term = search ? search.value.trim().toLowerCase() : "";
      rows.forEach((row) => {
        const matchesService = filters.service === "all" || row.dataset.service === filters.service;
        const matchesClass = filters.classification === "all" || row.dataset.classification === filters.classification;
        const matchesText = !term || row.textContent.toLowerCase().includes(term);
        row.hidden = !(matchesService && matchesClass && matchesText);
      });
    };
    table.querySelectorAll("[data-filter-type]").forEach((button) => {
      button.addEventListener("click", () => {
        filters[button.dataset.filterType] = button.dataset.filterValue;
        table.querySelectorAll(`[data-filter-type="${button.dataset.filterType}"]`).forEach((peer) => {
          peer.classList.toggle("is-selected", peer === button);
          peer.setAttribute("aria-pressed", String(peer === button));
        });
        updateRows();
      });
    });
    if (search) search.addEventListener("input", updateRows);

    table.querySelectorAll("[data-sort-key]").forEach((button) => {
      button.addEventListener("click", () => {
        const key = button.dataset.sortKey;
        const direction = button.dataset.direction === "asc" ? "desc" : "asc";
        button.dataset.direction = direction;
        const body = table.querySelector("tbody");
        rows.sort((a, b) => {
          const left = (a.dataset[key] || "").toLowerCase();
          const right = (b.dataset[key] || "").toLowerCase();
          return left.localeCompare(right, undefined, { numeric: true }) * (direction === "asc" ? 1 : -1);
        }).forEach((row) => body.appendChild(row));
      });
    });
  }

  document.querySelectorAll("[data-audit-fee-calculator]").forEach((panel) => {
    const form = panel.querySelector("form");
    const hoursOutput = panel.querySelector("[data-fee-hours]");
    const totalOutput = panel.querySelector("[data-fee-total]");
    if (!form || !hoursOutput || !totalOutput) return;
    const updateEstimate = () => {
      const fields = ["planning_hours", "fieldwork_hours", "review_hours", "reporting_hours"];
      const hours = fields.reduce((sum, name) => sum + (Number(form.elements[name].value) || 0), 0);
      const rate = Number(form.elements.hourly_rate.value) || 0;
      const expenses = Number(form.elements.direct_costs.value) || 0;
      hoursOutput.textContent = hours.toFixed(2);
      totalOutput.textContent = (Math.round((hours * rate + expenses) * 100) / 100).toFixed(2);
    };
    form.addEventListener("input", updateEstimate);
    updateEstimate();
  });

  document.querySelectorAll("[data-print-page]").forEach((button) => {
    button.addEventListener("click", () => window.print());
  });

  document.querySelectorAll("[data-audit-job]").forEach((panel) => {
    const message = panel.querySelector("[data-audit-job-message]");
    const link = panel.querySelector("[data-audit-job-link]");
    const statusUrl = panel.dataset.statusUrl;
    if (!message || !link || !statusUrl) return;
    let delay = 1500;
    const poll = async () => {
      try {
        const response = await fetch(statusUrl, {
          credentials: "same-origin",
          headers: { "Accept": "application/json" },
          cache: "no-store",
        });
        if (!response.ok) throw new Error("Audit task status is unavailable. Refresh this page to check again.");
        const result = await response.json();
        if (result.status === "completed") {
          message.textContent = "Audit procedures are ready for auditor review.";
          link.href = result.draft_url;
          link.textContent = "Open generated draft";
          link.hidden = false;
          return;
        }
        if (result.status === "failed") {
          message.textContent = result.error || "Audit analysis failed. Please retry.";
          panel.classList.add("alert-error");
          return;
        }
        message.textContent = result.status === "running"
          ? "The local model is analyzing the document. This may take a few minutes."
          : "Audit procedures are queued for the local model.";
        delay = Math.min(delay * 1.4, 6000);
      } catch (error) {
        message.textContent = error.message || "Audit task status is temporarily unavailable.";
        delay = Math.min(delay * 1.6, 10000);
      }
      window.setTimeout(poll, delay);
    };
    window.setTimeout(poll, delay);
  });

  document.querySelectorAll("[data-app-help]").forEach((widget) => {
    const toggle = widget.querySelector("[data-help-toggle]");
    const close = widget.querySelector("[data-help-close]");
    const panel = widget.querySelector("[data-help-panel]");
    const form = widget.querySelector("[data-help-form]");
    const input = form && form.elements.question;
    const messages = widget.querySelector("[data-help-messages]");
    const status = widget.querySelector("[data-help-status]");
    const send = widget.querySelector("[data-help-send]");
    const history = [];
    if (!toggle || !panel || !form || !input || !messages || !status || !send) return;

    const disclosure = widget instanceof HTMLDetailsElement;
    const setOpen = (open) => {
      if (disclosure) widget.open = open;
      else {
        panel.hidden = !open;
        toggle.setAttribute("aria-expanded", String(open));
      }
      if (open) input.focus();
    };
    const appendMessage = (role, content, sources = []) => {
      const group = document.createElement("div");
      const bubble = document.createElement("p");
      bubble.className = "help-message " + (role === "user" ? "help-user" : "help-assistant");
      bubble.textContent = content;
      group.appendChild(bubble);
      if (sources.length) {
        const links = document.createElement("div");
        links.className = "help-sources";
        sources.forEach((source) => {
          const link = document.createElement("a");
          link.className = "btn btn-secondary";
          link.href = source.url;
          link.textContent = source.label;
          links.appendChild(link);
        });
        group.appendChild(links);
      }
      messages.appendChild(group);
      messages.scrollTop = messages.scrollHeight;
    };
    if (disclosure) {
      widget.addEventListener("toggle", () => {
        if (widget.open) input.focus();
      });
    } else {
      toggle.addEventListener("click", () => setOpen(panel.hidden));
    }
    if (close) close.addEventListener("click", () => setOpen(false));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const question = input.value.trim();
      if (!question) return;
      appendMessage("user", question);
      input.value = "";
      status.textContent = "Checking the manuals…";
      send.disabled = true;
      try {
        const response = await fetch("/help/chat", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "Accept": "application/json" },
          body: JSON.stringify({ question, history: history.slice(-6) }),
        });
        const result = await response.json();
        if (!response.ok || result.error) throw new Error(result.error || "The help assistant could not answer.");
        appendMessage("assistant", result.answer, result.sources || []);
        history.push({ role: "user", content: question }, { role: "assistant", content: result.answer });
        status.textContent = "";
      } catch (error) {
        appendMessage("assistant", error.message || "App help is unavailable. Open your in-app manual.");
        status.textContent = "Your question was not saved.";
      } finally {
        send.disabled = false;
      }
    });
  });
})();
