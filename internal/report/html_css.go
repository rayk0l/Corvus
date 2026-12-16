package report

// cssBlock holds the dashboard stylesheet: PROJE_1-derived monochrome
// frosted-glass theme. Design tokens follow docs/ui_ux.md — AA contrast
// on dark, semantic risk colours on glass chrome, no emoji, offline.

const cssBlock = `
:root{
  --bg:#000000; --text:#ffffff; --muted:#94a3b8;
  --glass:rgba(36,38,44,.55); --glass2:rgba(40,40,42,.5);
  --border:rgba(255,255,255,.18); --border-hi:rgba(255,255,255,.45);
  --critical:#f85149; --high:#db6d28; --medium:#d29922; --info:#58a6ff;
  --ok:#10b981; --accent:#ffffff;
  --font-sans:-apple-system,"Segoe UI",system-ui,sans-serif;
  --font-mono:"Cascadia Code","JetBrains Mono",Consolas,monospace;
  --ease:cubic-bezier(0.16,1,0.3,1);
}
*{box-sizing:border-box;margin:0;padding:0}
html{background:var(--bg)}
body{background:var(--bg);color:var(--text);
  font:16px/1.55 var(--font-sans);
  padding:32px clamp(16px,4vw,56px)}
body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;
  background:radial-gradient(circle at 50% 0%,rgba(0,0,0,0) 0%,rgba(0,0,0,.55) 100%)}
#fx-binary{position:fixed;inset:0;z-index:0;width:100%;height:100%;
  opacity:.12;pointer-events:none}
a{color:var(--accent)}
.wrap{max-width:1180px;margin:0 auto;position:relative;z-index:1}

header{display:flex;flex-wrap:wrap;gap:28px;align-items:center;
  padding-bottom:24px;margin-bottom:26px;
  animation:glassReveal .6s var(--ease) .05s both}
.coverage-note{color:var(--muted);font-size:13px;margin:-16px 0 24px}
.brand h1{font-family:'Geist Pixel',var(--font-mono);font-size:24px;
  letter-spacing:-0.02em;text-transform:uppercase;color:var(--text);
  display:flex;align-items:center;gap:12px;font-weight:400}
.brand .mark{width:44px;height:44px;padding:6px;border-radius:12px;
  background:var(--glass2);border:1px solid var(--border);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  box-shadow:0 0 14px rgba(255,255,255,.08)}
.meta{color:var(--muted);font-size:14px;margin-top:6px;display:flex;
  align-items:center;flex-wrap:wrap;gap:6px}
.bbadge{font-family:var(--font-mono);font-size:.76rem;letter-spacing:.05em;
  color:var(--text);opacity:.9;background:var(--glass2);
  border:1px solid var(--border);border-radius:999px;padding:1px 9px;
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}

.ring{position:relative;width:132px;height:132px;flex:none;margin-left:auto;
  animation:glassReveal .6s var(--ease) .08s both}
.ring svg{transform:rotate(-90deg)}
.ring .track{fill:none;stroke:rgba(255,255,255,.12);stroke-width:11}
.ring .arc{fill:none;stroke:var(--ok);stroke-width:11;stroke-linecap:round;
  filter:drop-shadow(0 0 6px rgba(255,255,255,.25))}
.ring.ok .arc{stroke:var(--ok)}   .ring.good .arc{stroke:#d8b13c}
.ring.warn .arc{stroke:var(--high)} .ring.crit .arc{stroke:var(--critical)}
.ring .val{position:absolute;inset:0;display:flex;flex-direction:column;
  align-items:center;justify-content:center}
.ring .val b{font-size:34px;line-height:1.05;font-family:var(--font-mono)}
.ring .val span{font-size:12.5px;color:var(--muted)}
.assessment{margin-left:auto;min-width:210px;padding:14px 18px;
  border:1px solid var(--border);border-radius:16px;background:var(--glass)}
.assessment span,.assessment small{display:block;color:var(--muted);font-size:12.5px}
.assessment b{display:block;font-size:20px;margin:3px 0}
.assessment.ok b{color:var(--ok)} .assessment.warn b{color:var(--high)}
.assessment.crit b{color:var(--critical)} .assessment.good b{color:var(--medium)}

.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
  gap:14px;margin-bottom:30px;
  animation:glassReveal .6s var(--ease) .1s both}
.card{background:var(--glass);border:1px solid var(--border);border-radius:16px;
  padding:14px 18px;
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  transition:transform .25s var(--ease),border-color .25s ease,
    background .25s ease}
.card:hover{transform:translateY(-2px);border-color:var(--border-hi);
  background:rgba(255,255,255,.07)}
.card b{display:block;font-size:28px;line-height:1.15;font-family:var(--font-mono)}
.card span{color:var(--muted);font-size:13.5px}
.card.critical b{color:var(--critical)} .card.high b{color:var(--high)}
.card.medium b{color:var(--medium)}     .card.info b{color:var(--info)}

.sectionheading{display:flex;align-items:baseline;justify-content:space-between;
  flex-wrap:wrap;gap:4px 20px;margin-bottom:14px}
.sectionheading h2{margin-bottom:0}
.sectionheading p{color:var(--muted);font-size:13.5px}
.summarygrid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}
.summarycard{--tone:var(--info);min-width:0;min-height:190px;padding:18px 20px;
  border:1px solid var(--border);border-top:2px solid var(--tone);
  border-radius:16px;background:linear-gradient(155deg,rgba(43,47,56,.72),rgba(22,25,31,.76));
  box-shadow:0 12px 30px rgba(0,0,0,.12)}
.summarycard.limits{--tone:var(--medium)}
.summarycard.actions{--tone:var(--ok)}
.summarycardhead{display:flex;align-items:flex-start;gap:11px;margin-bottom:17px}
.summaryindex{flex:none;color:var(--tone);font:12px/1.5 var(--font-mono);
  border:1px solid currentColor;border-radius:7px;padding:2px 6px}
.summarycard h3{font-size:14.5px;line-height:1.4;font-weight:650}
.summarylist{list-style:none;display:grid;gap:11px}
.summarylist li{min-width:0;padding-left:12px;border-left:2px solid var(--border);
  color:#e1e5eb;font-size:13.5px;line-height:1.55;
  overflow-wrap:break-word;word-break:normal}
.summarylist li small{display:block;color:var(--muted);font-size:12px;margin-top:3px}
.scopebar{display:flex;align-items:center;flex-wrap:wrap;gap:8px 16px;
  margin-top:12px;padding:10px 15px;border:1px solid var(--border);
  border-radius:12px;background:var(--glass2);color:var(--muted);font-size:12.5px}
.scopebar strong{color:var(--text);font-size:12.5px}
.scopebar span{overflow-wrap:break-word}

.statusgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));
  gap:10px}
.statusitem{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 12px;
  min-width:0;
  padding:10px 13px;border:1px solid var(--border);border-radius:12px;
  background:var(--glass2);font-size:12.5px}
.statusname{overflow-wrap:anywhere}.statusvalue{font-family:var(--font-mono);
  text-transform:uppercase;color:var(--muted)}
.statusitem.success .statusvalue{color:var(--ok)}
.statusitem.failed .statusvalue,.statusitem.partial .statusvalue{color:var(--critical)}
.statusitem.unsupported .statusvalue{color:var(--medium)}
.statuserror{grid-column:1/-1;color:var(--muted);overflow-wrap:anywhere}
.metricstable{grid-column:1/-1;border-collapse:collapse;margin-top:6px;
  width:100%;table-layout:fixed}
.metricstable td{padding:3px 6px;border-top:1px solid var(--border);vertical-align:top}
.metricstable td:first-child{width:35%;color:var(--muted);overflow-wrap:break-word}
.metricstable td:last-child{font-family:var(--font-mono);overflow-wrap:anywhere}

section{margin-bottom:34px}
h2{font-family:'Geist Pixel',var(--font-mono);font-size:15px;
  text-transform:uppercase;letter-spacing:-0.02em;color:var(--text);
  margin-bottom:14px;font-weight:400}
.chips{display:flex;flex-wrap:wrap;gap:8px}
.chip{background:var(--glass);border:1px solid var(--border);border-radius:999px;
  padding:4px 12px;font-size:13.5px;text-decoration:none;color:var(--text);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  transition:transform .25s var(--ease),border-color .25s ease;
  display:inline-block}
.chip:hover{transform:translateY(-2px);border-color:var(--border-hi);
  background:rgba(255,255,255,.09)}
.chip:active{transform:scale(.98)}
.chip i{font-style:normal;color:var(--muted);font-family:var(--font-mono)}

.controls{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:16px;align-items:center}
.controls input[type=search]{flex:1;min-width:220px;background:var(--glass);
  border:1px solid var(--border);border-radius:999px;color:var(--text);
  padding:9px 18px;font-size:14.5px;
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  transition:border-color .25s ease,background .25s ease}
.controls input[type=search]:hover{border-color:var(--border-hi)}
.controls input::placeholder{color:var(--muted)}
.controls input:focus-visible,.fbtn:focus-visible,summary:focus-visible{
  outline:2px solid var(--accent);outline-offset:2px}
.fbtn{background:var(--glass);border:1px solid var(--border);border-radius:999px;
  color:var(--text);padding:8px 16px;font-size:13.5px;cursor:pointer;
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  transition:transform .25s var(--ease),border-color .25s ease,
    background .25s ease,box-shadow .25s ease}
.fbtn:hover{transform:translateY(-2px);border-color:var(--border-hi);
  background:rgba(255,255,255,.09)}
.fbtn:active{transform:scale(.98);transition-duration:.08s}
.fbtn[aria-pressed=true]{border-color:currentColor}
.fbtn.all[aria-pressed=true]{background:var(--text);color:#000;
  box-shadow:0 0 20px rgba(255,255,255,.25)}
.fbtn.critical[aria-pressed=true]{background:var(--critical);color:#fff;border-color:var(--critical)}
.fbtn.high[aria-pressed=true]{background:var(--high);color:#fff;border-color:var(--high)}
.fbtn.medium[aria-pressed=true]{background:var(--medium);color:#14100a;border-color:var(--medium)}
.fbtn.info[aria-pressed=true]{background:var(--info);color:#06121f;border-color:var(--info)}
.minibtn{background:none;border:none;color:var(--muted);cursor:pointer;
  font-size:13px;text-decoration:underline;padding:4px}
.minibtn:hover{color:var(--text)}

/* ---- module group accordions ---- */
details.modgroup{background:var(--glass);border:1px solid var(--border);
  border-radius:16px;margin-bottom:14px;overflow:hidden;
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  animation:glassReveal .6s var(--ease) both;animation-delay:var(--d,.15s);
  transition:border-color .25s ease}
details.modgroup:hover{border-color:var(--border-hi)}
details.modgroup>summary{list-style:none;cursor:pointer;display:flex;
  align-items:center;gap:12px;padding:15px 18px;flex-wrap:wrap}
details.modgroup>summary::-webkit-details-marker{display:none}
details.modgroup[open]>summary{border-bottom:1px solid var(--border)}
.gname{font-weight:700;font-size:15.5px}
.gchev{margin-left:auto;color:var(--muted);transition:transform .25s var(--ease);
  font-size:12px}
details.modgroup[open] .gchev{transform:rotate(90deg)}
.gbadges{display:flex;gap:6px;flex-wrap:wrap}

/* staggered reveal for the first dozen module groups */
section>details.modgroup:nth-of-type(2){animation-delay:.20s}
section>details.modgroup:nth-of-type(3){animation-delay:.25s}
section>details.modgroup:nth-of-type(4){animation-delay:.30s}
section>details.modgroup:nth-of-type(5){animation-delay:.35s}
section>details.modgroup:nth-of-type(6){animation-delay:.40s}
section>details.modgroup:nth-of-type(7){animation-delay:.45s}
section>details.modgroup:nth-of-type(8){animation-delay:.50s}
section>details.modgroup:nth-of-type(9){animation-delay:.55s}
section>details.modgroup:nth-of-type(10){animation-delay:.60s}
section>details.modgroup:nth-of-type(11){animation-delay:.65s}
section>details.modgroup:nth-of-type(12){animation-delay:.70s}

@keyframes glassReveal{
  from{opacity:0;transform:translateY(14px);filter:blur(5px)}
  to{opacity:1;transform:none;filter:none}}

/* ---- finding cards ---- */
.fcard{border-bottom:1px solid var(--border)}
.fcard:last-child{border-bottom:none}
.fcard>summary{list-style:none;cursor:pointer;display:flex;align-items:center;
  gap:10px;padding:13px 18px;transition:background .2s ease}
.fcard>summary:hover{background:rgba(255,255,255,.05)}
.fcard>summary::-webkit-details-marker{display:none}
.fchev{color:var(--muted);font-size:11px;transition:transform .25s var(--ease);flex:none}
.fcard[open]>summary .fchev{transform:rotate(90deg)}
.badge{flex:none;display:inline-block;padding:2.5px 10px;border-radius:999px;
  font-size:11.5px;font-weight:700;letter-spacing:.6px;
  font-family:var(--font-mono)}
.badge.CRITICAL{background:rgba(248,81,73,.13);color:var(--critical);
  border:1px solid rgba(248,81,73,.35)}
.badge.HIGH{background:rgba(219,109,40,.13);color:var(--high);
  border:1px solid rgba(219,109,40,.35)}
.badge.MEDIUM{background:rgba(210,153,34,.13);color:var(--medium);
  border:1px solid rgba(210,153,34,.35)}
.badge.INFO{background:rgba(88,166,255,.13);color:var(--info);
  border:1px solid rgba(88,166,255,.35)}
.eclass{flex:none;color:var(--muted);font-size:11.5px;font-family:var(--font-mono);
  border:1px solid var(--border);border-radius:999px;padding:2px 8px}
.ftitle{font-size:14.5px}
.fconf{margin-left:auto;color:var(--muted);font-size:12.5px;white-space:nowrap;
  font-family:var(--font-mono)}
.fbody{padding:4px 18px 16px 42px}
.fdesc{color:var(--muted);font-size:14px;margin-bottom:12px}
.dtable{width:100%;border-collapse:collapse;font-size:13.5px;margin-bottom:12px}
.dtable td{padding:6px 10px;border:1px solid var(--border);vertical-align:top;
  overflow-wrap:anywhere;background:rgba(255,255,255,.03)}
.dtable td.k{width:190px;color:var(--muted);background:rgba(255,255,255,.06);
  font-family:var(--font-mono);font-size:12.5px}
.dtable td.v.remed{color:var(--ok)}
.actionbox{margin-top:14px;padding:14px 18px;border:1px solid rgba(61,211,126,.35);
  border-radius:10px;background:rgba(61,211,126,.06);min-width:0}
.actionbox strong{display:block;color:var(--ok);font-size:12px;letter-spacing:.04em;
  text-transform:uppercase;margin-bottom:8px}
.actionbox ol{margin:0;padding-left:22px;color:var(--text);line-height:1.55}
.actionbox li{margin:5px 0;overflow-wrap:break-word;word-break:normal}
.mitrelink{display:inline-block;background:rgba(88,166,255,.13);
  color:var(--info);border:1px solid rgba(88,166,255,.35);border-radius:999px;
  padding:2px 11px;font-size:12.5px;text-decoration:none;
  font-family:var(--font-mono);
  transition:transform .25s var(--ease),border-color .25s ease}
.mitrelink:hover{transform:translateY(-2px);border-color:rgba(88,166,255,.6)}

footer{color:var(--muted);font-size:13.5px;border-top:1px solid var(--border);
  margin-top:36px;padding-top:16px;display:flex;justify-content:space-between;
  flex-wrap:wrap;gap:8px}
.empty{padding:26px;text-align:center;color:var(--muted)}

@media (max-width:850px){
  .summarygrid{grid-template-columns:1fr}
  .summarycard{min-height:0}
}

@media (max-width:480px){
  .summarycard{padding:16px}
  .fcard>summary{align-items:flex-start;flex-wrap:wrap}
  .ftitle{flex:1 0 100%}
  .fconf{margin-left:0}
}

@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation:none!important;transition:none!important}
  header,.cards,details.modgroup{opacity:1!important;transform:none!important;
    filter:none!important}
  #fx-binary{display:none}
}

@media print{
  body{background:#fff;color:#111}
  body::before,#fx-binary{display:none!important}
  *{background:#fff!important;color:#111!important;border-color:#bbb!important;
    box-shadow:none!important;filter:none!important;text-shadow:none!important;
    backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
  a{text-decoration:underline}
}
`
