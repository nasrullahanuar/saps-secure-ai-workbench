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
})();
