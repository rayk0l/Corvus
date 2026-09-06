package report

// htmlBody is the dashboard markup: verdict/coverage header, stat cards, MITRE
// chips and legacy-style per-module accordions of expandable finding
// cards with detail tables.

const htmlBody = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:image/x-icon;base64,{{.IconURI}}">
<title>Corvus First Response Report — {{.R.Hostname}}</title>
<style>{{.FontCSS}}` + cssBlock + `</style>
</head>
<body>
<canvas id="fx-binary" aria-hidden="true"></canvas>
<div class="wrap">

<header>
  <div class="brand">
    <h1><img class="mark" src="data:image/x-icon;base64,{{.IconURI}}"
         alt="Corvus" width="44" height="44">
      Corvus First Response Report</h1>
    <div class="meta">{{.R.Hostname}} · {{.R.GOOS}} ·
      scan {{.R.ScanTime.Format "2006-01-02 15:04 UTC"}} ·
      <span class="bbadge">0101</span> ·
      {{printf "%.1f" .R.Duration}}s · {{.R.Profile}} · pack {{.R.ContentPack.Version}}</div>
  </div>
  <div class="ring {{.VerdictClass}}" role="img"
       aria-label="Scan coverage {{printf "%.0f" .R.Coverage}} percent, verdict {{.VerdictLabel}}">
    <svg width="132" height="132" viewBox="0 0 120 120" aria-hidden="true">
      <circle class="track" cx="60" cy="60" r="52"/>
      <circle class="arc" cx="60" cy="60" r="52"
        stroke-dasharray="{{printf "%.0f" (ringLen .R.Coverage)}} 999"/>
    </svg>
    <div class="val"><b>{{printf "%.0f" .R.Coverage}}%</b><span>{{.VerdictLabel}}</span></div>
  </div>
</header>

<div class="cards">
  <div class="card critical"><b>{{.Confirmed}}</b><span>Confirmed indicators</span></div>
  <div class="card high"><b>{{.Behavior}}</b><span>Malicious behaviors</span></div>
  <div class="card medium"><b>{{.Trace}}</b><span>Forensic traces</span></div>
  <div class="card info"><b>{{.Supporting}}</b><span>Supporting observations</span></div>
</div>

<section aria-label="Collector coverage">
  <h2>Collector coverage</h2>
  <div class="statusgrid">
  {{range .R.Collectors}}
    <div class="statusitem {{.Status}}">
      <span class="statusname">{{.Scanner}}</span>
      <span class="statusvalue">{{.Status}}</span>
      {{if .Error}}<span class="statuserror">{{.Error}}</span>{{end}}
    </div>
  {{end}}
  </div>
</section>

{{if .Mitres}}
<section aria-label="MITRE ATT&amp;CK coverage">
  <h2>MITRE ATT&amp;CK techniques</h2>
  <div class="chips">
  {{range .Mitres}}<a class="chip" href="{{.URL}}" target="_blank"
     rel="noopener">{{.ID}} <i>×{{.Count}}</i></a>{{end}}
  </div>
</section>
{{end}}

<section aria-label="Evidence and observations by collector">
  <h2>Evidence and observations by collector</h2>
  <div class="controls">
    <input type="search" id="q" placeholder="Search findings…"
           aria-label="Search findings">
    <button class="fbtn all" data-f="ALL" aria-pressed="true">All</button>
    <button class="fbtn critical" data-f="CRITICAL" aria-pressed="false">Critical</button>
    <button class="fbtn high" data-f="HIGH" aria-pressed="false">High</button>
    <button class="fbtn medium" data-f="MEDIUM" aria-pressed="false">Medium</button>
    <button class="fbtn info" data-f="INFO" aria-pressed="false">Info</button>
    <button class="minibtn" id="expandAll">expand all</button>
    <button class="minibtn" id="collapseAll">collapse all</button>
  </div>

  {{$d := .}}
  {{range .Groups}}
  <details class="modgroup" data-mod="{{.Name}}">
    <summary>
      <span class="gname">{{.Name}}</span>
      <span class="gbadges">
        {{if .Critical}}<span class="badge CRITICAL">{{.Critical}}</span>{{end}}
        {{if .High}}<span class="badge HIGH">{{.High}}</span>{{end}}
        {{if .Medium}}<span class="badge MEDIUM">{{.Medium}}</span>{{end}}
        {{if .Info}}<span class="badge INFO">{{.Info}}</span>{{end}}
      </span>
      <span class="gchev">&#9654;</span>
    </summary>
    {{range .Findings}}
    <details class="fcard" data-risk="{{.Risk.String}}">
      <summary>
        <span class="fchev">&#9654;</span>
        <span class="badge {{.Risk.String}}">{{.Risk.String}}</span>
        <span class="eclass">{{.EvidenceClass.Label}}</span>
        <span class="ftitle">{{.Title}}</span>
        <span class="fconf">conf {{.Confidence}}</span>
      </summary>
      <div class="fbody">
        <p class="fdesc">{{.Description}}</p>
        {{if .DetailRows}}
        <table class="dtable"><tbody>
          {{range .DetailRows}}
          <tr><td class="k">{{.Key}}</td><td class="v">{{.Val}}</td></tr>
          {{end}}
        </tbody></table>
        {{end}}
        {{if .MitreURL}}<a class="mitrelink" href="{{.MitreURL}}"
           target="_blank" rel="noopener">MITRE {{.MitreID}} &#8599;</a>{{end}}
        {{if .Remediation}}
        <table class="dtable" style="margin-top:12px"><tbody>
          <tr><td class="k">Remediation</td>
              <td class="v remed">{{.Remediation}}</td></tr>
        </tbody></table>
        {{end}}
      </div>
    </details>
    {{else}}
    <div class="empty">No suspicious findings detected in this module.</div>
    {{end}}
  </details>
  {{else}}
  <details class="modgroup" open>
    {{if eq .R.Verdict "NO_INDICATORS_DETECTED"}}
    <summary><span class="gname">No threat indicators detected</span></summary>
    <div class="empty">The completed scan found no evidence strong enough to indicate compromise. This is not a guarantee that the endpoint is clean.</div>
    {{else}}
    <summary><span class="gname">No reportable threat evidence</span></summary>
    <div class="empty">The scan was incomplete. Absence of findings is not evidence that the endpoint is uncompromised.</div>
    {{end}}
  </details>
  {{end}}
</section>

<footer>
  <span>Corvus — read-only scan, no system changes made.</span>
  <span>Generated {{.Generated}}</span>
</footer>

</div>
<script>
(function(){
  var filter="ALL", q="";
  var cards=[].slice.call(document.querySelectorAll(".fcard"));
  var groups=[].slice.call(document.querySelectorAll("details.modgroup"));
  function apply(){
    // pass 1: card visibility
    cards.forEach(function(c){
      var okF=(filter==="ALL"||c.dataset.risk===filter);
      var okQ=(!q||c.textContent.toLowerCase().indexOf(q)>=0);
      c.style.display=(okF&&okQ)?"":"none";
    });
    // pass 2: groups show only when they contain visible cards;
    // while filtering, auto-open matching groups so results appear
    // immediately instead of hiding inside collapsed sections.
    var filtering=(filter!=="ALL"||q!=="");
    groups.forEach(function(g){
      if(!filtering){ g.style.display=""; return; }
      var visible=[].slice.call(g.querySelectorAll(".fcard"))
        .some(function(c){ return c.style.display===""; });
      g.style.display=visible?"":"none";
      if(visible){ g.open=true; }
    });
  }
  [].slice.call(document.querySelectorAll(".fbtn")).forEach(function(btn){
    btn.addEventListener("click",function(){
      document.querySelectorAll(".fbtn").forEach(function(b){
        b.setAttribute("aria-pressed","false");});
      btn.setAttribute("aria-pressed","true");
      filter=btn.dataset.f; apply();
    });
  });
  document.getElementById("q").addEventListener("input",function(e){
    q=e.target.value.toLowerCase(); apply();
  });
  document.getElementById("expandAll").addEventListener("click",function(){
    document.querySelectorAll("details.modgroup,details.fcard").forEach(
      function(d){ d.open=true; });
  });
  document.getElementById("collapseAll").addEventListener("click",function(){
    document.querySelectorAll("details.modgroup,details.fcard").forEach(
      function(d){ d.open=false; });
  });
})();
</script>
<script>
/* Binary rain ambience: vanilla canvas, ~24fps, pauses when the tab is
   hidden and skips entirely under prefers-reduced-motion. */
(function(){
  if(window.matchMedia&&matchMedia("(prefers-reduced-motion: reduce)").matches)return;
  var cv=document.getElementById("fx-binary");
  if(!cv||!cv.getContext)return;
  var ctx=cv.getContext("2d"),FS=13,W,H,cols,drops=[];
  function fit(){W=cv.width=innerWidth;H=cv.height=innerHeight;
    cols=Math.ceil(W/FS);drops=[];
    for(var i=0;i<cols;i++)drops.push(Math.random()*-80);}
  fit();addEventListener("resize",fit);
  var last=0;
  function tick(t){
    requestAnimationFrame(tick);
    if(document.hidden){last=t;return;}
    if(t-last<42)return;
    last=t;
    ctx.clearRect(0,0,W,H);
    ctx.font=FS+"px monospace";
    for(var i=0;i<cols;i++){
      var y=drops[i]*FS;
      if(y>0&&y<H+FS){
        ctx.fillStyle=Math.random()<.06?"rgba(255,255,255,.5)":"rgba(255,255,255,.25)";
        ctx.fillText(Math.random()<.5?"0":"1",i*FS,y);
      }
      drops[i]+=.5;
      if(drops[i]*FS>H&&Math.random()<.02)drops[i]=Math.random()*-60;
    }
  }
  requestAnimationFrame(tick);
})();
</script>
</body></html>`

func ringLen(coverage float64) float64 { return coverage / 100.0 * 326.7 }
