package report

// cssBlock holds the dashboard stylesheet. Design tokens follow
// docs/ui_ux.md: AA contrast on dark, semantic risk colours, no emoji.

const cssBlock = `
:root{
  --bg:#0d1117; --panel:#161b22; --panel2:#1c2129; --border:#30363d;
  --text:#e6edf3; --muted:#9aa7b3;
  --critical:#f85149; --high:#db6d28; --medium:#d29922; --info:#58a6ff;
  --ok:#3fb950; --accent:#539bf5; --remed:#3fb950;
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);
  font:16px/1.55 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  padding:32px clamp(16px,4vw,56px)}
a{color:var(--accent)}
.wrap{max-width:1180px;margin:0 auto}

header{display:flex;flex-wrap:wrap;gap:28px;align-items:center;
  border-bottom:1px solid var(--border);padding-bottom:24px;margin-bottom:26px}
.brand h1{font-size:22px;letter-spacing:.4px;display:flex;align-items:center;gap:12px}
.brand .mark{width:44px;height:44px;padding:6px;border-radius:10px;
  background:#f5f8fc;border:1px solid var(--border)}
.meta{color:var(--muted);font-size:14px;margin-top:6px}
.ring{position:relative;width:132px;height:132px;flex:none;margin-left:auto}
.ring svg{transform:rotate(-90deg)}
.ring .track{fill:none;stroke:var(--border);stroke-width:11}
.ring .arc{fill:none;stroke-width:11;stroke-linecap:round}
.ring.ok .arc{stroke:var(--ok)}   .ring.good .arc{stroke:#d8b13c}
.ring.warn .arc{stroke:var(--high)} .ring.crit .arc{stroke:var(--critical)}
.ring .val{position:absolute;inset:0;display:flex;flex-direction:column;
  align-items:center;justify-content:center}
.ring .val b{font-size:34px;line-height:1.05}
.ring .val span{font-size:12.5px;color:var(--muted)}

.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
  gap:14px;margin-bottom:30px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;
  padding:14px 18px}
.card b{display:block;font-size:28px;line-height:1.15}
.card span{color:var(--muted);font-size:13.5px}
.card.critical b{color:var(--critical)} .card.high b{color:var(--high)}
.card.medium b{color:var(--medium)}     .card.info b{color:var(--info)}

section{margin-bottom:34px}
h2{font-size:15px;text-transform:uppercase;letter-spacing:1.2px;
  color:var(--muted);margin-bottom:14px}
.chips{display:flex;flex-wrap:wrap;gap:8px}
.chip{background:var(--panel);border:1px solid var(--border);border-radius:99px;
  padding:4px 12px;font-size:13.5px;text-decoration:none}
.chip:hover{border-color:var(--accent)}
.chip i{font-style:normal;color:var(--muted)}

.controls{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:16px;align-items:center}
.controls input[type=search]{flex:1;min-width:220px;background:var(--panel);
  border:1px solid var(--border);border-radius:8px;color:var(--text);
  padding:9px 14px;font-size:14.5px}
.controls input:focus-visible,.fbtn:focus-visible,summary:focus-visible{
  outline:2px solid var(--accent);outline-offset:2px}
.fbtn{background:var(--panel);border:1px solid var(--border);border-radius:8px;
  color:var(--text);padding:8px 14px;font-size:13.5px;cursor:pointer}
.fbtn[aria-pressed=true]{border-color:currentColor}
.fbtn.all[aria-pressed=true]{background:var(--text);color:var(--bg)}
.fbtn.critical[aria-pressed=true]{background:var(--critical);color:#fff;border-color:var(--critical)}
.fbtn.high[aria-pressed=true]{background:var(--high);color:#fff;border-color:var(--high)}
.fbtn.medium[aria-pressed=true]{background:var(--medium);color:#14100a;border-color:var(--medium)}
.fbtn.info[aria-pressed=true]{background:var(--info);color:#06121f;border-color:var(--info)}
.minibtn{background:none;border:none;color:var(--muted);cursor:pointer;
  font-size:13px;text-decoration:underline;padding:4px}
.minibtn:hover{color:var(--text)}

/* ---- module group accordions ---- */
details.modgroup{background:var(--panel);border:1px solid var(--border);
  border-radius:12px;margin-bottom:14px;overflow:hidden}
details.modgroup>summary{list-style:none;cursor:pointer;display:flex;
  align-items:center;gap:12px;padding:15px 18px;flex-wrap:wrap}
details.modgroup>summary::-webkit-details-marker{display:none}
details.modgroup[open]>summary{border-bottom:1px solid var(--border)}
.gname{font-weight:700;font-size:15.5px}
.gchev{margin-left:auto;color:var(--muted);transition:transform .18s ease;
  font-size:12px}
details.modgroup[open] .gchev{transform:rotate(90deg)}
.gbadges{display:flex;gap:6px;flex-wrap:wrap}

/* ---- finding cards ---- */
.fcard{border-bottom:1px solid var(--border)}
.fcard:last-child{border-bottom:none}
.fcard>summary{list-style:none;cursor:pointer;display:flex;align-items:center;
  gap:10px;padding:13px 18px}
.fcard>summary:hover{background:var(--panel2)}
.fcard>summary::-webkit-details-marker{display:none}
.fchev{color:var(--muted);font-size:11px;transition:transform .18s ease;flex:none}
.fcard[open]>summary .fchev{transform:rotate(90deg)}
.badge{flex:none;display:inline-block;padding:2.5px 10px;border-radius:99px;
  font-size:11.5px;font-weight:700;letter-spacing:.6px}
.badge.CRITICAL{background:rgba(248,81,73,.14);color:var(--critical)}
.badge.HIGH{background:rgba(219,109,40,.16);color:var(--high)}
.badge.MEDIUM{background:rgba(210,153,34,.15);color:var(--medium)}
.badge.INFO{background:rgba(88,166,255,.13);color:var(--info)}
.ftitle{font-size:14.5px}
.fconf{margin-left:auto;color:var(--muted);font-size:12.5px;white-space:nowrap}
.fbody{padding:4px 18px 16px 42px}
.fdesc{color:var(--muted);font-size:14px;margin-bottom:12px}
.dtable{width:100%;border-collapse:collapse;font-size:13.5px;margin-bottom:12px}
.dtable td{padding:6px 10px;border:1px solid var(--border);vertical-align:top;
  overflow-wrap:anywhere}
.dtable td.k{width:190px;color:var(--muted);background:var(--panel2);
  font-family:Consolas,monospace;font-size:12.5px}
.dtable td.v.remed{color:var(--remed)}
.mitrelink{display:inline-block;background:rgba(88,166,255,.12);
  color:var(--info);border:1px solid rgba(88,166,255,.3);border-radius:6px;
  padding:2px 9px;font-size:12.5px;text-decoration:none}

footer{color:var(--muted);font-size:13.5px;border-top:1px solid var(--border);
  margin-top:36px;padding-top:16px;display:flex;justify-content:space-between;
  flex-wrap:wrap;gap:8px}
.empty{padding:26px;text-align:center;color:var(--muted)}
@media print{body{background:#fff;color:#111}}
`
