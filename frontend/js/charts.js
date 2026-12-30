/**
 * Pure-SVG charts built via safe DOM APIs (zero innerHTML, strict-CSP safe).
 */

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

export function riskTierClass(level) {
  if (level === "HIGH_RISK") return "high";
  if (level === "MODERATE_RISK") return "moderate";
  return "low";
}

export function riskColor(percent) {
  if (percent >= 65) return "#f87171";
  if (percent >= 35) return "#fbbf24";
  return "#34d399";
}

export function createRiskGauge(percent) {
  const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
  const r = 68;
  const c = 2 * Math.PI * r;
  const offset = c - (clamped / 100) * c;

  const svg = svgEl("svg", { viewBox: "0 0 180 180", class: "gauge-svg", role: "img", "aria-label": `Estimated risk ${clamped.toFixed(1)} percent` });
  svg.appendChild(svgEl("circle", { cx: 90, cy: 90, r, fill: "none", stroke: "rgba(148,163,184,0.18)", "stroke-width": 14 }));
  svg.appendChild(
    svgEl("circle", {
      cx: 90,
      cy: 90,
      r,
      fill: "none",
      stroke: riskColor(clamped),
      "stroke-width": 14,
      "stroke-linecap": "round",
      "stroke-dasharray": c.toFixed(2),
      "stroke-dashoffset": offset.toFixed(2),
      transform: "rotate(-90 90 90)",
    })
  );

  const num = svgEl("text", { x: 90, y: 88, "text-anchor": "middle", class: "gauge-num" });
  num.textContent = `${clamped.toFixed(1)}%`;
  svg.appendChild(num);

  const lbl = svgEl("text", { x: 90, y: 110, "text-anchor": "middle", class: "gauge-lbl" });
  lbl.textContent = "ESTIMATED RISK";
  svg.appendChild(lbl);

  return svg;
}

export function renderTrendChart(container, points) {
  container.replaceChildren();
  if (!points || points.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted small";
    empty.textContent = "Complete an assessment to start tracking your trend.";
    container.appendChild(empty);
    return;
  }

  const w = 520;
  const h = 175;
  const padL = 36;
  const padR = 16;
  const padT = 18;
  const padB = 28;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, class: "chart-svg", role: "img", "aria-label": "Risk percentage trend" });

  // Horizontal grid lines at 0, 50, 100
  for (const val of [0, 50, 100]) {
    const y = padT + plotH - (val / 100) * plotH;
    svg.appendChild(svgEl("line", { x1: padL, y1: y, x2: w - padR, y2: y, stroke: "rgba(148,163,184,0.16)", "stroke-dasharray": "4 4" }));
    const t = svgEl("text", { x: padL - 6, y: y + 4, "text-anchor": "end", fill: "#94a3b8", "font-size": 10 });
    t.textContent = `${val}%`;
    svg.appendChild(t);
  }

  const stepX = points.length > 1 ? plotW / (points.length - 1) : 0;
  const coords = points.map((p, i) => {
    const x = points.length > 1 ? padL + i * stepX : padL + plotW / 2;
    const pct = Math.max(0, Math.min(100, Number(p.risk_percentage) || 0));
    const y = padT + plotH - (pct / 100) * plotH;
    return { x, y, pct, label: new Date(p.created_at).toLocaleDateString() };
  });

  if (coords.length > 1) {
    const pathD = coords.map((pt, i) => `${i === 0 ? "M" : "L"} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`).join(" ");
    svg.appendChild(svgEl("path", { d: pathD, fill: "none", stroke: "#38bdf8", "stroke-width": 2.5, "stroke-linejoin": "round", "stroke-linecap": "round" }));
  }

  for (const pt of coords) {
    const circle = svgEl("circle", { cx: pt.x.toFixed(1), cy: pt.y.toFixed(1), r: 4.5, fill: riskColor(pt.pct), stroke: "#070d19", "stroke-width": 1.5 });
    const title = svgEl("title");
    title.textContent = `${pt.label}: ${pt.pct.toFixed(1)}%`;
    circle.appendChild(title);
    svg.appendChild(circle);
  }

  container.appendChild(svg);
}

export function renderBarGroup(container, rows) {
  container.replaceChildren();
  for (const r of rows) {
    const row = document.createElement("div");
    row.className = "bar-row";

    const lbl = document.createElement("span");
    lbl.className = "muted";
    lbl.textContent = r.label;

    const track = document.createElement("div");
    track.className = "bar-track";

    const pct = Math.max(0, Math.min(100, Number(r.percent) || 0));
    // SVG inner progress bar avoids inline CSS style attribute under strict CSP
    const barSvg = svgEl("svg", { viewBox: "0 0 100 10", preserveAspectRatio: "none", width: "100%", height: "10" });
    const colorMap = { low: "#34d399", moderate: "#fbbf24", high: "#f87171", info: "#38bdf8" };
    barSvg.appendChild(svgEl("rect", { x: 0, y: 0, width: pct.toFixed(1), height: 10, rx: 5, fill: colorMap[r.tone] || "#38bdf8" }));
    track.appendChild(barSvg);

    const val = document.createElement("strong");
    val.textContent = r.valueText;

    row.append(lbl, track, val);
    container.appendChild(row);
  }
}
