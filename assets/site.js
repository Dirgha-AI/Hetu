/* Hetu — page interaction: the pass table, the epoch root, and quiet reveals. */

(function () {
  "use strict";

  var HEX_DIGEST = /^[0-9a-f]{64}$/;

  var state = {
    report: null,
    epoch: null,
    format: "all",
    query: "",
    failed: false
  };

  var el = {
    list: document.getElementById("vector-list"),
    status: document.getElementById("table-status"),
    empty: document.getElementById("table-empty"),
    emptyQuery: document.getElementById("empty-query"),
    error: document.getElementById("table-error"),
    search: document.getElementById("vector-search"),
    chips: Array.prototype.slice.call(document.querySelectorAll(".chip")),
    clear: document.getElementById("clear-filters"),
    retry: document.getElementById("retry-load"),
    heroRoot: document.getElementById("hero-root"),
    anchorRoot: document.getElementById("anchor-root"),
    leavesDigest: document.getElementById("leaves-digest"),
    treeSizes: Array.prototype.slice.call(document.querySelectorAll("[data-tree-size]")),
    metaPassed: document.getElementById("meta-passed"),
    reportDate: document.getElementById("report-date"),
    copy: document.getElementById("copy-root"),
    copyLabel: document.querySelector("#copy-root .copy-label"),
    copyStatus: document.getElementById("copy-status")
  };

  /* ---------- helpers ---------- */

  function groupHex(hex, width) {
    var out = [];
    for (var i = 0; i < hex.length; i += width) {
      out.push(hex.slice(i, i + width));
    }
    return out;
  }

  function renderHex(target, hex) {
    if (!target) return;
    target.textContent = "";
    groupHex(hex, 16).forEach(function (line) {
      var span = document.createElement("span");
      span.className = "hex-line";
      span.textContent = line;
      target.appendChild(span);
    });
  }

  function shortDigest(value) {
    return value.slice(0, 12) + "\u2026" + value.slice(-4);
  }

  function plural(count, one, many) {
    return count === 1 ? one : many;
  }

  /* ---------- pass table ---------- */

  function visibleVectors() {
    if (!state.report) return [];
    var query = state.query.trim().toLowerCase();
    return state.report.vectors.filter(function (row) {
      if (state.format !== "all" && row.format !== state.format) return false;
      if (!query) return true;
      return (
        row.vector_id.toLowerCase().indexOf(query) !== -1 ||
        row.format.toLowerCase().indexOf(query) !== -1
      );
    });
  }

  function buildRow(row) {
    var li = document.createElement("li");
    li.className = "vector";
    li.dataset.format = row.format;

    var id = document.createElement("span");
    id.className = "vector-id";
    id.textContent = row.vector_id;
    id.title = row.vector_id;

    var format = document.createElement("span");
    format.className = "vector-format";
    format.textContent = row.format;

    var expected = document.createElement("span");
    expected.className = "vector-expected";
    expected.textContent = row.expected;

    var result = document.createElement("span");
    result.className = "vector-result";
    var badge = document.createElement("span");
    badge.className = "badge " + (row.ok ? "badge-pass" : "badge-fail");
    badge.textContent = row.ok ? "pass" : "fail";
    result.appendChild(badge);

    var evidence = document.createElement("span");
    evidence.className = "vector-digest";
    if (HEX_DIGEST.test(row.actual)) {
      evidence.textContent = shortDigest(row.actual);
      evidence.title = row.actual;
    } else {
      evidence.textContent = row.detail || row.actual;
    }

    li.appendChild(id);
    li.appendChild(format);
    li.appendChild(expected);
    li.appendChild(result);
    li.appendChild(evidence);
    return li;
  }

  function renderStatus(shown, total, passed) {
    var text =
      shown +
      " of " +
      total +
      " " +
      plural(total, "vector", "vectors") +
      " \u00b7 " +
      passed +
      " " +
      plural(passed, "passes", "pass");
    if (state.format !== "all") text += " \u00b7 format " + state.format;
    if (state.query.trim()) text += " \u00b7 matching \u201c" + state.query.trim() + "\u201d";
    el.status.textContent = text;
  }

  function render() {
    if (!state.report) return;

    var total = state.report.vectors.length;
    var rows = visibleVectors();
    var passed = rows.filter(function (row) { return row.ok; }).length;

    el.list.textContent = "";
    var fragment = document.createDocumentFragment();
    rows.forEach(function (row) {
      fragment.appendChild(buildRow(row));
    });
    el.list.appendChild(fragment);

    var isEmpty = rows.length === 0;
    el.empty.hidden = !isEmpty;
    el.emptyQuery.textContent = state.query.trim() ? "\u201c" + state.query.trim() + "\u201d" : "these filters";
    el.list.hidden = isEmpty;

    renderStatus(rows.length, total, passed);
  }

  function setLoading() {
    state.failed = false;
    el.error.hidden = true;
    el.empty.hidden = true;
    el.list.hidden = false;
    el.status.textContent = "Loading the pass table\u2026";
    el.list.textContent = "";
    for (var i = 0; i < 3; i += 1) {
      var li = document.createElement("li");
      li.className = "vector vector-skeleton";
      li.setAttribute("aria-hidden", "true");
      for (var j = 0; j < 5; j += 1) {
        var bar = document.createElement("span");
        bar.className = "skeleton-line";
        li.appendChild(bar);
      }
      el.list.appendChild(li);
    }
  }

  function showError() {
    state.failed = true;
    el.list.hidden = true;
    el.empty.hidden = true;
    el.error.hidden = false;
    el.status.textContent = "The pass table is unavailable.";
    if (el.heroRoot) el.heroRoot.textContent = "root unavailable";
    if (el.anchorRoot) el.anchorRoot.textContent = "root unavailable";
  }

  function applyReport(report) {
    state.report = report;

    el.metaPassed.textContent = report.passed + "/" + report.total;

    var date = (report.generated_at || "").slice(0, 10);
    if (date) el.reportDate.textContent = date;

    el.chips.forEach(function (chip) {
      var count = report.vectors.filter(function (row) {
        return chip.dataset.format === "all" || row.format === chip.dataset.format;
      }).length;
      var badge = chip.querySelector(".chip-count");
      if (badge) badge.textContent = String(count);
    });

    if (el.search) el.search.disabled = false;
    el.retry.disabled = true;
    render();
  }

  function applyEpoch(epoch) {
    state.epoch = epoch;
    state.epochHex = epoch.root_hex;

    if (el.heroRoot) renderHex(el.heroRoot, epoch.root_hex);
    if (el.anchorRoot) renderHex(el.anchorRoot, epoch.root_hex);
    if (el.leavesDigest) el.leavesDigest.textContent = shortDigest(epoch.leaves_digest);

    el.treeSizes.forEach(function (node) {
      node.textContent = String(epoch.tree_size);
    });

    el.copy.disabled = false;
    el.copy.dataset.root = epoch.root_hex;
  }

  function load() {
    setLoading();
    el.retry.disabled = true;

    var reportRequest = fetch("assets/conformance-report.json", { cache: "no-store" }).then(function (response) {
      if (!response.ok) throw new Error("report " + response.status);
      return response.json();
    });

    var epochRequest = fetch("assets/epoch-head.json", { cache: "no-store" }).then(function (response) {
      if (!response.ok) throw new Error("epoch " + response.status);
      return response.json();
    });

    return Promise.all([reportRequest, epochRequest])
      .then(function (results) {
        applyEpoch(results[1]);
        applyReport(results[0]);
      })
      .catch(function () {
        showError();
      });
  }

  /* ---------- filters ---------- */

  el.chips.forEach(function (chip) {
    chip.addEventListener("click", function () {
      state.format = chip.dataset.format;
      el.chips.forEach(function (other) {
        other.setAttribute("aria-pressed", String(other === chip));
      });
      if (state.report) render();
    });
  });

  if (el.search) {
    el.search.disabled = true;
    el.search.addEventListener("input", function () {
      state.query = el.search.value;
      if (state.report) render();
    });
  }

  if (el.clear) {
    el.clear.addEventListener("click", function () {
      state.query = "";
      state.format = "all";
      if (el.search) {
        el.search.value = "";
        el.search.focus();
      }
      el.chips.forEach(function (chip) {
        chip.setAttribute("aria-pressed", String(chip.dataset.format === "all"));
      });
      if (state.report) render();
    });
  }

  if (el.retry) {
    el.retry.disabled = true;
    el.retry.addEventListener("click", function () {
      load();
    });
  }

  /* ---------- copy root ---------- */

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (error) {
        ok = false;
      }
      document.body.removeChild(area);
      if (ok) resolve();
      else reject(new Error("copy unavailable"));
    });
  }

  if (el.copy) {
    el.copy.disabled = true;
    el.copy.addEventListener("click", function () {
      var hex = el.copy.dataset.root;
      if (!hex) return;
      copyText(hex).then(
        function () {
          el.copyLabel.textContent = "Copied";
          el.copyStatus.textContent = "Root copied to the clipboard.";
          window.setTimeout(function () {
            el.copyLabel.textContent = "Copy root";
            el.copyStatus.textContent = "";
          }, 2400);
        },
        function () {
          el.copyStatus.textContent = "Copy blocked \u2014 select the root and copy it manually.";
        }
      );
    });
  }

  /* ---------- quiet reveals ---------- */

  function reveal() {
    var targets = document.querySelectorAll(
      ".meta-strip, .section-head, .step, .spec-card, .spec-facts, .table-head, .anchor-copy, .anchor-panel, .run-copy, .code-figure"
    );
    var nodes = Array.prototype.slice.call(targets);
    nodes.forEach(function (node, index) {
      node.setAttribute("data-reveal", "");
      node.style.transitionDelay = Math.min(index % 6, 5) * 40 + "ms";
    });

    if (!("IntersectionObserver" in window)) {
      nodes.forEach(function (node) { node.classList.add("is-in"); });
      return;
    }

    var observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-in");
            observer.unobserve(entry.target);
          }
        });
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.05 }
    );

    nodes.forEach(function (node) { observer.observe(node); });
  }

  load();
  reveal();
})();
