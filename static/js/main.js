// ── Persistent global state (survives tab navigation) ─────
// We poll every 3s from any page; sidebar badge always updates.

let _logOffset = 0;

// Restore log offset from sessionStorage so console doesn't reset
function getLogOffset() {
  return parseInt(sessionStorage.getItem("avx_log_offset") || "0");
}
function setLogOffset(n) {
  sessionStorage.setItem("avx_log_offset", n);
  _logOffset = n;
}

// ── Sidebar badge ──────────────────────────────────────────
function updateBadge() {
  fetch("/api/scan/status")
    .then(r => r.json())
    .then(d => {
      const badge = document.getElementById("scan-badge");
      const bar   = document.getElementById("global-progress");
      if (!badge) return;

      if (d.running) {
        badge.className = "badge bg-success";
        badge.textContent = `Scanning ${d.progress || 0}%`;
        if (bar) {
          bar.style.display = "block";
          bar.querySelector(".progress-bar").style.width = (d.progress || 0) + "%";
        }
      } else if (d.vuln_count > 0) {
        badge.className = "badge bg-danger";
        badge.textContent = `${d.vuln_count} vulns`;
        if (bar) bar.style.display = "none";
      } else {
        badge.className = "badge bg-secondary";
        badge.textContent = "Idle";
        if (bar) bar.style.display = "none";
      }
    })
    .catch(() => {});
}

// ── Console polling (only active on console page) ──────────
function startConsolePoll() {
  const stream = document.getElementById("console-stream");
  if (!stream) return;

  _logOffset = getLogOffset();

  function poll() {
    fetch(`/api/logs?offset=${_logOffset}`)
      .then(r => r.json())
      .then(d => {
        if (d.logs && d.logs.length) {
          d.logs.forEach(line => {
            const div = document.createElement("div");
            div.className = "console-line";
            if (line.includes("[VULN]") || line.includes("★"))
              div.classList.add("c-vuln");
            else if (line.includes("[ERROR]"))
              div.classList.add("c-error");
            else if (line.includes("[CRAWL]"))
              div.classList.add("c-crawl");
            else if (line.includes("[SCAN]"))
              div.classList.add("c-scan");
            else if (line.includes("complete") || line.includes("✓"))
              div.classList.add("c-ok");
            div.textContent = line;
            stream.appendChild(div);
          });
          setLogOffset(d.total);
          const box = document.getElementById("console-box");
          if (box) box.scrollTop = box.scrollHeight;
        }
        // Keep polling while running or if we have new logs
        if (d.running || d.logs.length > 0) {
          setTimeout(poll, 1200);
        } else {
          setTimeout(poll, 3000);
        }
      })
      .catch(() => setTimeout(poll, 3000));
  }
  poll();
}

// ── Start everything ───────────────────────────────────────
updateBadge();
setInterval(updateBadge, 2500);
startConsolePoll();