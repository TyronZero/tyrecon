package report

import (
	"html/template"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
)

// reportCSS is mobile first: tables become stacked cards below 720px (each cell carries its column name in
// data-label), nothing is wider than the viewport, and long names and URLs wrap instead of scrolling.
const reportCSS = `
:root{--ink:#34312c;--muted:#6f6a61;--line:#e4e0d8;--bg:#fbfaf8;--accent:#3d5a73;--high:#9b2c22;--mid:#8a5a12}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.wrap{max-width:1040px;margin:0 auto;padding:clamp(20px,5vw,40px) clamp(14px,4vw,24px) 48px}
h1{margin:0;font-size:clamp(22px,5vw,28px);font-weight:500;letter-spacing:-.01em}.sub{color:var(--muted);margin:4px 0 0}
h2{margin:36px 0 12px;padding-top:16px;border-top:1px solid var(--line);font-size:18px;font-weight:600}
h3{margin:24px 0 8px;font-size:15px;font-weight:600}h3 small{font-weight:400;color:var(--muted);margin-left:6px}
dl{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,210px),1fr));gap:12px 24px;margin:24px 0 0}
dt{font-size:12px;color:var(--muted)}dd{margin:2px 0 0}
.metrics{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,150px),1fr));border-top:1px solid var(--line);border-left:1px solid var(--line);margin:16px 0}
.metric{border-right:1px solid var(--line);border-bottom:1px solid var(--line);padding:10px 14px}
.metric strong{display:block;font-size:22px;font-weight:500;line-height:1.2}.metric span{color:var(--muted);font-size:12px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:7px 10px 7px 0;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;font-weight:500;color:var(--muted)}tr:last-child td{border-bottom:0}
.sev{font-weight:600}.sev.alta{color:var(--high)}.sev.media{color:var(--mid)}.sev.baja,.sev.info{color:var(--muted)}
.bar{height:4px;background:var(--accent);min-width:2px}.track{background:var(--line);width:140px;max-width:100%}
input,select{font:inherit;max-width:100%;padding:6px 10px;border:1px solid var(--line);border-radius:4px;margin:0 8px 12px 0;background:#fff;color:var(--ink)}
ul{margin:0;padding-left:20px}li{margin:3px 0}.muted{color:var(--muted)}.note{color:var(--muted);font-size:13px;margin:0 0 12px}
details{margin-top:16px}summary{cursor:pointer;color:var(--accent);padding:4px 0}
footer{color:var(--muted);font-size:12px;margin-top:40px;padding-top:12px;border-top:1px solid var(--line)}
@media(max-width:720px){
body{font-size:14px}
h2{margin-top:28px}
table,thead,tbody,tr,th,td{display:block;width:100%}
thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
tr{padding:10px 0;border-bottom:1px solid var(--line)}tr:last-child{border-bottom:0}
td{display:grid;grid-template-columns:minmax(84px,34%) 1fr;gap:2px 12px;padding:3px 0;border:0}
td[data-label]::before{content:attr(data-label);font-size:12px;color:var(--muted)}
td:empty{display:none}
td[colspan]{display:block}
.track{width:100%}
input,select{width:100%;margin-right:0}
}
@media(max-width:380px){.metric strong{font-size:19px}}
@media print{body{background:#fff}details>*{display:block}input,select{display:none}
table{display:table}thead{position:static;width:auto;height:auto;clip:auto}tr{display:table-row;padding:0}td,th{display:table-cell;padding:7px 10px 7px 0;border-bottom:1px solid var(--line)}td::before{content:none}}
`

const reportJS = `const rows=[...document.querySelectorAll('#assets tbody tr')];function filter(){let q=document.querySelector('#q').value.toLowerCase(),s=document.querySelector('#state').value;rows.forEach(r=>r.hidden=!(r.textContent.toLowerCase().includes(q)&&(!s||r.cells[1].dataset.id===s)))}document.querySelector('#q').addEventListener('input',filter);document.querySelector('#state').addEventListener('change',filter);document.querySelectorAll('#assets th').forEach((h,i)=>h.addEventListener('click',()=>{let body=document.querySelector('#assets tbody');[...body.rows].sort((a,b)=>a.cells[i].textContent.localeCompare(b.cells[i].textContent)).forEach(r=>body.appendChild(r))}));`

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"sev":  func(s string) string { return i18n.T(sevLabel(s)) },
	"web":  func(a recon.Asset) string { return webSummary(quietWeb(a.Web)) },
	"t":    i18n.T,
	"lang": func() string { return string(i18n.Current()) },
	"css":  func() template.CSS { return template.CSS(reportCSS) },
	"js":   func() template.JS { return template.JS(reportJS) },
	"stat": func(s string) string { return i18n.T(statusText(s)) },
	"src":  i18n.T,
}).Parse(`<!doctype html><html lang="{{lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{t "Informe de reconocimiento"}} · {{.R.Domain}}</title><style>{{css}}</style></head><body><div class="wrap">
<h1>{{t "Informe de reconocimiento"}}</h1><p class="sub">{{.R.Domain}}</p>
<dl>{{range .Cover}}<div><dt>{{index . 0}}</dt><dd>{{index . 1}}</dd></div>{{end}}</dl>
<h2>{{t "Resumen ejecutivo"}}</h2><p class="note">{{.NoteResolution}}</p>
<div class="metrics">{{range .Figures}}<div class="metric"><strong>{{index . 1}}</strong><span>{{index . 0}}</span></div>{{end}}</div>
{{if .Top}}<p>{{t "Hallazgos de mayor severidad"}}</p><ul>{{range .Top}}<li><span class="sev {{.Severity}}">{{sev .Severity}}</span> {{.Title}}<span class="muted"> · {{.Count}}</span></li>{{end}}</ul>{{end}}
{{if .RiskLine}}<p class="note">{{.NoteRisk}}: {{.RiskLine}}.</p>{{end}}
<h2>{{t "Superficie expuesta"}}</h2>
{{if .Shared}}<p class="note">{{.GroupNote}}</p>{{end}}
{{range .Shared}}<h3>{{.Header}}<small>{{len .Assets}} {{t "activos"}}</small></h3>{{if .CommonLine}}<p class="note">{{.CommonLine}}</p>{{end}}<table><thead><tr><th>{{t "Estado"}}</th><th>HTTP</th><th>{{t "Título"}}</th><th>{{t "Excepciones"}}</th><th>{{t "Activos"}}</th></tr></thead><tbody>{{range .Sets}}<tr><td data-label="{{t "Estado"}}">{{.Status}}</td><td data-label="HTTP">{{.Code}}</td><td data-label="{{t "Título"}}">{{.Title}}</td><td data-label="{{t "Excepciones"}}">{{.Extra}}</td><td data-label="{{t "Activos"}}">{{range $i, $n := .Names}}{{if $i}}, {{end}}{{$n}}{{end}}</td></tr>{{end}}</tbody></table>{{end}}
{{if .Own}}<h3>{{t "Activos con IP propia"}}<small>{{len .Own}}</small></h3><table><thead><tr><th>{{t "Activo"}}</th><th>IP</th><th>{{t "Estado"}}</th><th>HTTP</th><th>{{t "Título"}}</th><th>{{t "Puertos alternos"}}</th></tr></thead><tbody>{{range .Own}}<tr><td data-label="{{t "Activo"}}">{{.Name}}</td><td data-label="IP">{{.IP}}</td><td data-label="{{t "Estado"}}">{{.Status}}</td><td data-label="HTTP">{{.Code}}</td><td data-label="{{t "Título"}}">{{.Title}}</td><td data-label="{{t "Puertos alternos"}}">{{.Extra}}</td></tr>{{end}}</tbody></table>{{end}}
{{if and (not .Shared) (not .Own)}}<p class="muted">{{t "Ningún activo resolvió a una IP."}}</p>{{end}}
<h2>{{t "Hallazgos"}}<small class="muted"> {{len .Findings}}</small></h2><table><thead><tr><th>{{t "Severidad"}}</th><th>{{t "Hallazgo"}}</th><th>{{t "Afectados"}}</th><th>{{t "Detalle"}}</th></tr></thead><tbody>{{range .Findings}}<tr><td data-label="{{t "Severidad"}}"><span class="sev {{.Severity}}">{{sev .Severity}}</span></td><td data-label="{{t "Hallazgo"}}">{{.Title}}</td><td data-label="{{t "Afectados"}}">{{len .Affected}}: {{.List 0}}</td><td data-label="{{t "Detalle"}}" class="muted">{{.Detail}}</td></tr>{{else}}<tr><td colspan="4" class="muted">{{t "Sin hallazgos."}}</td></tr>{{end}}</tbody></table>
<h2>{{t "Excepciones web y certificados"}}</h2>{{if .Exceptions}}<table><thead><tr><th>{{t "Problema"}}</th><th>{{t "Destino"}}</th><th>{{t "Activos"}}</th></tr></thead><tbody>{{range .Exceptions}}<tr><td data-label="{{t "Problema"}}">{{.Problem}}</td><td data-label="{{t "Destino"}}">{{.Target}}</td><td data-label="{{t "Activos"}}">{{range $i, $n := .Names}}{{if $i}}, {{end}}{{$n}}{{end}}</td></tr>{{end}}</tbody></table>{{else}}<p class="muted">{{t "Sin certificados caducados, por caducar o no confiables, ni respuestas 5xx del origen."}}</p>{{end}}
<h2>{{t "Cambios desde el escaneo anterior"}}</h2><ul>{{range .Changes}}<li>{{.}}</li>{{end}}</ul>
<h2>{{t "Cobertura y limitaciones"}}</h2><table><thead><tr><th>{{t "Fuente"}}</th><th>{{t "Estado"}}</th><th>{{t "Nombres"}}</th><th>{{t "Nota"}}</th><th></th></tr></thead><tbody>{{range .Coverage}}<tr><td data-label="{{t "Fuente"}}">{{.Source}}</td><td data-label="{{t "Estado"}}">{{.Status}}</td><td data-label="{{t "Nombres"}}">{{.Count}}</td><td data-label="{{t "Nota"}}">{{.Note}}</td><td><div class="track"><div class="bar" style="width:{{.Pct}}%"></div></div></td></tr>{{end}}</tbody></table>
<p class="note" style="margin-top:12px">{{.NoteMethod}} {{.NoteFindings}}</p><ul>{{range .Limits}}<li>{{.}}</li>{{end}}</ul>
<h2>{{t "Parámetros del escaneo"}}</h2><table><tbody>{{range .Params}}<tr><td class="muted">{{index . 0}}</td><td>{{index . 1}}</td></tr>{{end}}</tbody></table>
<h2>{{t "Apéndice técnico"}}</h2>
{{if .Tech}}<h3>{{t "Resumen técnico"}}</h3><p class="note">{{.TechNote}}</p><ul>{{range .Tech}}<li>{{.Line}}<br><span class="muted">{{.CompactFor $.R.Domain}}</span></li>{{end}}</ul><details><summary>{{.TechDetailTitle}}</summary><ul>{{range .TechAll}}<li>{{.}}</li>{{end}}</ul></details>{{end}}
<h3>{{t "Direcciones IP"}}<small>{{len .IPs}}</small></h3><table><thead><tr><th>IP</th><th>{{t "DNS inverso"}}</th><th>{{t "Proveedor"}}</th><th>{{t "Tipo"}}</th><th>{{t "Puertos abiertos"}}</th></tr></thead><tbody>{{range .IPs}}<tr><td data-label="IP">{{.IP}}</td><td data-label="{{t "DNS inverso"}}">{{.PTR}}</td><td data-label="{{t "Proveedor"}}">{{.Provider}}</td><td data-label="{{t "Tipo"}}">{{.Kind}}</td><td data-label="{{t "Puertos abiertos"}}">{{.Ports}}</td></tr>{{else}}<tr><td colspan="5" class="muted">{{t "Sin direcciones analizadas."}}</td></tr>{{end}}</tbody></table>
{{if .CNAMEs}}<h3>{{t "CNAME observados"}}</h3><ul>{{range .CNAMEs}}<li>{{.}}</li>{{end}}</ul>{{end}}
<h3>{{t "Inventario"}}<small>{{len .R.Assets}}</small></h3><details><summary>{{t "Detalle completo por activo"}}</summary><input id="q" aria-label="{{t "Buscar"}}" placeholder="{{t "Buscar activo"}}"><select id="state" aria-label="{{t "Estado"}}"><option value="">{{t "Todos los estados"}}</option><option value="candidato">{{stat "candidato"}}</option><option value="confirmado">{{stat "confirmado"}}</option><option value="wildcard_distinto">{{stat "wildcard_distinto"}}</option><option value="wildcard">{{stat "wildcard"}}</option><option value="sin_resolucion">{{stat "sin_resolucion"}}</option><option value="no_comprobado">{{stat "no_comprobado"}}</option></select><table id="assets"><thead><tr><th>{{t "Activo"}}</th><th>{{t "Estado"}}</th><th>{{t "Proveedor"}}</th><th>{{t "IP observada"}}</th><th>{{t "Fuentes"}}</th><th>{{t "Evidencia"}}</th><th>Web</th></tr></thead><tbody>{{range .R.Assets}}<tr><td data-label="{{t "Activo"}}">{{.Name}}</td><td data-label="{{t "Estado"}}" data-id="{{.Status}}">{{stat .Status}}</td><td data-label="{{t "Proveedor"}}">{{.Provider}}</td><td data-label="{{t "IP observada"}}">{{range .IPs}}{{.}} {{end}}</td><td data-label="{{t "Fuentes"}}">{{range .Sources}}{{src .}}<br>{{end}}</td><td data-label="{{t "Evidencia"}}">{{range .Evidence}}{{src .Reference}}<br>{{end}}</td><td data-label="Web">{{web .}}</td></tr>{{end}}</tbody></table></details>
<footer>{{.Credit}}</footer>
</div>
<script>{{js}}</script>
</body></html>`))
