// Ícones desenhados para o projeto (SVG montado via DOM, sem innerHTML).
// Não são os logotipos oficiais das distros: cada distro é indicada pela cor da marca e pelo nome.

const NS = "http://www.w3.org/2000/svg";

// [tag, atributos]. Traço usa currentColor; preenchimentos fixos só nos selos de SO.
const LINE = {
  server: [
    ["rect", { x: 3, y: 3.5, width: 18, height: 7, rx: 2 }],
    ["rect", { x: 3, y: 13.5, width: 18, height: 7, rx: 2 }],
    ["circle", { cx: 7, cy: 7, r: 1, class: "fill" }],
    ["circle", { cx: 7, cy: 17, r: 1, class: "fill" }],
    ["path", { d: "M11 7h6M11 17h6" }],
  ],
  vm: [
    ["rect", { x: 2.5, y: 3.5, width: 19, height: 13, rx: 2 }],
    ["path", { d: "M8 20.5h8M12 16.5v4" }],
    ["path", { d: "M7 8.5l2.5 2-2.5 2M12 12.5h4" }],
  ],
  database: [
    ["ellipse", { cx: 12, cy: 5.5, rx: 8, ry: 3 }],
    ["path", { d: "M4 5.5v13c0 1.7 3.6 3 8 3s8-1.3 8-3v-13" }],
    ["path", { d: "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3" }],
  ],
  web: [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["path", { d: "M3 12h18" }],
    ["path", { d: "M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9S9.5 5.5 12 3z" }],
  ],
  container: [
    ["path", { d: "M12 2.8l8.5 4.7v9L12 21.2l-8.5-4.7v-9z" }],
    ["path", { d: "M3.5 7.5L12 12.2l8.5-4.7M12 12.2v9" }],
  ],
  network: [
    ["rect", { x: 2.5, y: 13, width: 19, height: 7, rx: 2 }],
    ["circle", { cx: 6.5, cy: 16.5, r: 1, class: "fill" }],
    ["circle", { cx: 10, cy: 16.5, r: 1, class: "fill" }],
    ["path", { d: "M12 13V9M9 6.8a4.5 4.5 0 0 1 6 0M6.5 4.2a8 8 0 0 1 11 0" }],
  ],
  storage: [
    ["rect", { x: 3, y: 4, width: 18, height: 16, rx: 2 }],
    ["path", { d: "M3 14h18M6.5 17h5" }],
    ["circle", { cx: 16.5, cy: 17, r: 1, class: "fill" }],
  ],
  search: [["circle", { cx: 11, cy: 11, r: 7 }], ["path", { d: "M20 20l-3.5-3.5" }]],
  sun: [
    ["circle", { cx: 12, cy: 12, r: 4 }],
    ["path", { d: "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" }],
  ],
  moon: [["path", { d: "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z" }]],
  logout: [["path", { d: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" }]],
  refresh: [["path", { d: "M20 11a8 8 0 0 0-14.3-4.9L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9L20 16M20 20v-4h-4" }]],
  play: [["path", { d: "M7 4.5v15l12-7.5z" }]],
  check: [["path", { d: "M4.5 12.5l5 5 10-11" }]],
  x: [["path", { d: "M6 6l12 12M18 6L6 18" }]],
  alert: [
    ["path", { d: "M10.3 3.9L2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" }],
    ["path", { d: "M12 9v4M12 17h.01" }],
  ],
  clock: [["circle", { cx: 12, cy: 12, r: 9 }], ["path", { d: "M12 7v5l3 2" }]],
  map: [["path", { d: "M9 4L3 6.5v13.5l6-2.5 6 2.5 6-2.5V4l-6 2.5zM9 4v13.5M15 6.5V20" }]],
  list: [["path", { d: "M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01" }]],
  shield: [["path", { d: "M12 21s8-3.5 8-10V5l-8-3-8 3v6c0 6.5 8 10 8 10z" }], ["path", { d: "M8.5 12l2.5 2.5 4.5-5" }]],
  cursor: [["path", { d: "M5 3l14 7-6 2-2 6z" }]],
  users: [
    ["circle", { cx: 9, cy: 8, r: 3.5 }],
    ["path", { d: "M2.5 20c0-3.6 2.9-6.5 6.5-6.5s6.5 2.9 6.5 6.5M16 4.8a3.5 3.5 0 0 1 0 6.4M18.5 20c0-2.6-1.2-4.6-3-5.8" }],
  ],
  key: [["circle", { cx: 8, cy: 15, r: 4.5 }], ["path", { d: "M11.2 11.8L20 3M16.5 6.5l2.5 2.5M14 9l2 2" }]],
  plus: [["path", { d: "M12 5v14M5 12h14" }]],
  chevron: [["path", { d: "M6 9l6 6 6-6" }]],
  external: [["path", { d: "M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" }]],
  copy: [["rect", { x: 8, y: 8, width: 12, height: 12, rx: 2 }], ["path", { d: "M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" }]],
  lock: [["rect", { x: 4, y: 11, width: 16, height: 10, rx: 2 }], ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }]],
};

// Selos de SO: preenchidos, desenhados num quadro 16x16.
const BADGE = {
  linux: [
    ["ellipse", { cx: 8, cy: 9.4, rx: 5, ry: 6, class: "p-body" }],
    ["ellipse", { cx: 8, cy: 11, rx: 3.2, ry: 4, class: "p-belly" }],
    ["circle", { cx: 6.6, cy: 6, r: 1, class: "p-belly" }],
    ["circle", { cx: 9.4, cy: 6, r: 1, class: "p-belly" }],
    ["circle", { cx: 6.8, cy: 6.1, r: 0.45, class: "p-body" }],
    ["circle", { cx: 9.2, cy: 6.1, r: 0.45, class: "p-body" }],
    ["path", { d: "M6.7 7.6h2.6L8 9.1z", class: "p-beak" }],
    ["ellipse", { cx: 5.4, cy: 15.2, rx: 2.1, ry: 0.9, class: "p-beak" }],
    ["ellipse", { cx: 10.6, cy: 15.2, rx: 2.1, ry: 0.9, class: "p-beak" }],
  ],
  windows: [
    ["rect", { x: 1.5, y: 1.5, width: 6, height: 6, rx: 0.6, class: "w-pane" }],
    ["rect", { x: 8.5, y: 1.5, width: 6, height: 6, rx: 0.6, class: "w-pane" }],
    ["rect", { x: 1.5, y: 8.5, width: 6, height: 6, rx: 0.6, class: "w-pane" }],
    ["rect", { x: 8.5, y: 8.5, width: 6, height: 6, rx: 0.6, class: "w-pane" }],
  ],
};

function build(viewBox, shapes, cls) {
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", viewBox);
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  svg.setAttribute("class", cls);
  for (const [tag, attrs] of shapes) {
    const s = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) s.setAttribute(k, String(v));
    svg.append(s);
  }
  return svg;
}

export function icon(name, cls = "") {
  return build("0 0 24 24", LINE[name] || LINE.server, `icon ${cls}`.trim());
}

export function osBadge(os) {
  return build("0 0 16 16", BADGE[os] || BADGE.linux, `os-glyph os-glyph-${os}`);
}

export function brandMark() {
  // Marca do obsmap: três nós ligados, um deles em alerta.
  return build(
    "0 0 32 32",
    [
      ["path", { d: "M9 22L16 9l7 13z", class: "bm-line" }],
      ["circle", { cx: 16, cy: 9, r: 4.2, class: "bm-ok" }],
      ["circle", { cx: 9, cy: 22, r: 4.2, class: "bm-ok" }],
      ["circle", { cx: 23, cy: 22, r: 4.2, class: "bm-bad" }],
    ],
    "brand-svg",
  );
}

// Nome exibido de cada distro conhecida. A cor fica no CSS (.distro-<id>).
export const DISTROS = {
  ubuntu: "Ubuntu",
  debian: "Debian",
  rhel: "Red Hat",
  rocky: "Rocky Linux",
  alma: "AlmaLinux",
  centos: "CentOS",
  fedora: "Fedora",
  suse: "SUSE",
  alpine: "Alpine",
  amazon: "Amazon Linux",
  arch: "Arch Linux",
  oracle: "Oracle Linux",
  "windows-server": "Windows Server",
};

export const KINDS = {
  server: "servidor",
  vm: "máquina virtual",
  database: "banco de dados",
  web: "servidor web",
  container: "container",
  network: "rede",
  storage: "armazenamento",
};
