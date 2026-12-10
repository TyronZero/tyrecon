package report

import (
	"html/template"

	"github.com/TyronZero/tyrecon/internal/recon"
)

// page is the self-contained HTML report. No external requests, no script except the table filter.
var page = template.Must(template.New("report").Funcs(template.FuncMap{"sev": sevLabel, "web": func(a recon.Asset) string { return webSummary(quietWeb(a.Web)) }}).Parse(`<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Informe de reconocimiento · {{.R.Domain}}</title><style>
:root{--ink:#34312c;--muted:#6f6a61;--line:#e4e0d8;--bg:#fbfaf8;--accent:#3d5a73;--high:#9b2c22;--mid:#8a5a12}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;font-variant-numeric:tabular-nums}
.wrap{max-width:1040px;margin:0 auto;padding:40px 24px 48px}
h1{margin:0;font-size:28px;font-weight:500;letter-spacing:-.01em}.sub{color:var(--muted);margin:4px 0 0}
h2{margin:40px 0 12px;padding-top:16px;border-top:1px solid var(--line);font-size:18px;font-weight:600}h3{margin:24px 0 8px;font-size:15px;font-weight:600;word-break:break-word}h3 small{font-weight:400;color:var(--muted);margin-left:6px}
dl{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px 24px;margin:24px 0 0}dt{font-size:12px;color:var(--muted)}dd{margin:2px 0 0;word-break:break-word}
.metrics{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:0;border-top:1px solid var(--line);border-left:1px solid var(--line);margin:16px 0}.metric{border-right:1px solid var(--line);border-bottom:1px solid var(--line);padding:10px 14px}.metric strong{display:block;font-size:22px;font-weight:500;line-height:1.2}.metric span{color:var(--muted);font-size:12px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 10px 7px 0;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}th{font-size:12px;font-weight:500;color:var(--muted)}tr:last-child td{border-bottom:0}
.sev{font-weight:600}.sev.alta{color:var(--high)}.sev.media{color:var(--mid)}.sev.baja,.sev.info{color:var(--muted)}
.bar{height:4px;background:var(--accent);min-width:2px}.track{background:var(--line);width:140px}
input,select{font:inherit;padding:6px 10px;border:1px solid var(--line);border-radius:4px;margin:0 8px 12px 0;background:#fff;color:var(--ink)}
ul{margin:0;padding-left:20px}li{margin:3px 0}.muted{color:var(--muted)}.note{color:var(--muted);font-size:13px;margin:0 0 12px}
details{margin-top:16px}summary{cursor:pointer;color:var(--accent)}
footer{color:var(--muted);font-size:12px;margin-top:40px;padding-top:12px;border-top:1px solid var(--line)}
@media(max-width:650px){.wrap{padding:24px 12px 32px}table{font-size:12px}}
@media print{body{background:#fff}details>*{display:block}input,select{display:none}}
</style></head><body><div class="wrap">
<h1>Informe de reconocimiento</h1><p class="sub">{{.R.Domain}}</p>
<dl>{{range .Cover}}<div><dt>{{index . 0}}</dt><dd>{{index . 1}}</dd></div>{{end}}</dl>
<h2>Resumen ejecutivo</h2><p class="note">` + noteResolution + `</p>
<div class="metrics">{{range .Figures}}<div class="metric"><strong>{{index . 1}}</strong><span>{{index . 0}}</span></div>{{end}}</div>
{{if .Top}}<p>Hallazgos de mayor severidad</p><ul>{{range .Top}}<li><span class="sev {{.Severity}}">{{sev .Severity}}</span> {{.Title}}<span class="muted"> · {{.Count}}</span></li>{{end}}</ul>{{end}}
{{if .RiskLine}}<p class="note">` + noteRisk + `: {{.RiskLine}}.</p>{{end}}
<h2>Superficie expuesta</h2>
{{if .Shared}}<p class="note">Los nombres de los grupos son relativos a {{.R.Domain}} (@ es el propio dominio).</p>{{end}}
{{range .Shared}}<h3>{{.Header}}<small>{{len .Assets}} activos</small></h3>{{if .CommonLine}}<p class="note">{{.CommonLine}}</p>{{end}}<table><thead><tr><th>Estado</th><th>HTTP</th><th>Título</th><th>Excepciones</th><th>Activos</th></tr></thead><tbody>{{range .Sets}}<tr><td>{{.Status}}</td><td>{{.Code}}</td><td>{{.Title}}</td><td>{{.Extra}}</td><td>{{range $i, $n := .Names}}{{if $i}}, {{end}}{{$n}}{{end}}</td></tr>{{end}}</tbody></table>{{end}}
{{if .Own}}<h3>Activos con IP propia<small>{{len .Own}}</small></h3><table><thead><tr><th>Activo</th><th>IP</th><th>Estado</th><th>HTTP</th><th>Título</th><th>Puertos alternos</th></tr></thead><tbody>{{range .Own}}<tr><td>{{.Name}}</td><td>{{.IP}}</td><td>{{.Status}}</td><td>{{.Code}}</td><td>{{.Title}}</td><td>{{.Extra}}</td></tr>{{end}}</tbody></table>{{end}}
{{if and (not .Shared) (not .Own)}}<p class="muted">Ningún activo resolvió a una IP.</p>{{end}}
<h2>Hallazgos<small class="muted"> {{len .Findings}}</small></h2><table><thead><tr><th>Severidad</th><th>Hallazgo</th><th>Afectados</th><th>Detalle</th></tr></thead><tbody>{{range .Findings}}<tr><td><span class="sev {{.Severity}}">{{sev .Severity}}</span></td><td>{{.Title}}</td><td>{{len .Affected}}: {{.List 0}}</td><td class="muted">{{.Detail}}</td></tr>{{else}}<tr><td colspan="4" class="muted">Sin hallazgos.</td></tr>{{end}}</tbody></table>
<h2>Excepciones web y certificados</h2>{{if .Exceptions}}<table><thead><tr><th>Problema</th><th>Destino</th><th>Activos</th></tr></thead><tbody>{{range .Exceptions}}<tr><td>{{.Problem}}</td><td>{{.Target}}</td><td>{{range $i, $n := .Names}}{{if $i}}, {{end}}{{$n}}{{end}}</td></tr>{{end}}</tbody></table>{{else}}<p class="muted">Sin certificados caducados, por caducar o no confiables, ni respuestas 5xx del origen.</p>{{end}}
<h2>Cambios desde el escaneo anterior</h2><ul>{{range .Changes}}<li>{{.}}</li>{{end}}</ul>
<h2>Cobertura y limitaciones</h2><table><thead><tr><th>Fuente</th><th>Estado</th><th>Nombres</th><th>Nota</th><th></th></tr></thead><tbody>{{range .Coverage}}<tr><td>{{.Source}}</td><td>{{.Status}}</td><td>{{.Count}}</td><td>{{.Note}}</td><td><div class="track"><div class="bar" style="width:{{.Pct}}%"></div></div></td></tr>{{end}}</tbody></table>
<p class="note" style="margin-top:12px">` + noteMethod + ` ` + noteFindings + `</p><ul>{{range .Limits}}<li>{{.}}</li>{{end}}</ul>
<h2>Parámetros del escaneo</h2><table><tbody>{{range .Params}}<tr><td class="muted">{{index . 0}}</td><td>{{index . 1}}</td></tr>{{end}}</tbody></table>
<h2>Apéndice técnico</h2>
{{if .Tech}}<h3>` + noteTechTitle + `</h3><p class="note">{{.TechNote}}</p><ul>{{range .Tech}}<li>{{.Line}}<br><span class="muted">{{.CompactFor $.R.Domain}}</span></li>{{end}}</ul><details><summary>Detalle completo por activo ({{len .TechAll}})</summary><ul>{{range .TechAll}}<li>{{.}}</li>{{end}}</ul></details>{{end}}
<h3>Direcciones IP<small>{{len .IPs}}</small></h3><table><thead><tr><th>IP</th><th>DNS inverso</th><th>Proveedor</th><th>Tipo</th><th>Puertos abiertos</th></tr></thead><tbody>{{range .IPs}}<tr><td>{{.IP}}</td><td>{{.PTR}}</td><td>{{.Provider}}</td><td>{{.Kind}}</td><td>{{.Ports}}</td></tr>{{else}}<tr><td colspan="5" class="muted">Sin direcciones analizadas.</td></tr>{{end}}</tbody></table>
{{if .CNAMEs}}<h3>CNAME observados</h3><ul>{{range .CNAMEs}}<li>{{.}}</li>{{end}}</ul>{{end}}
<h3>Inventario<small>{{len .R.Assets}}</small></h3><details><summary>Detalle completo por activo</summary><input id="q" aria-label="Buscar" placeholder="Buscar activo"><select id="state" aria-label="Estado"><option value="">Todos los estados</option><option value="candidato">Candidato</option><option value="confirmado">Confirmado</option><option value="wildcard_distinto">Wildcard distinto</option><option value="wildcard">Wildcard</option><option value="sin_resolucion">Sin resolución</option><option value="no_comprobado">No comprobado</option></select><table id="assets"><thead><tr><th>Activo</th><th>Estado</th><th>Proveedor</th><th>IP observada</th><th>Fuentes</th><th>Evidencia</th><th>Web</th></tr></thead><tbody>{{range .R.Assets}}<tr><td>{{.Name}}</td><td>{{.Status}}</td><td>{{.Provider}}</td><td>{{range .IPs}}{{.}} {{end}}</td><td>{{range .Sources}}{{.}}<br>{{end}}</td><td>{{range .Evidence}}{{.Reference}}<br>{{end}}</td><td>{{web .}}</td></tr>{{end}}</tbody></table></details>
<footer>{{.Credit}}</footer>
</div>
<script>const rows=[...document.querySelectorAll('#assets tbody tr')];function filter(){let q=document.querySelector('#q').value.toLowerCase(),s=document.querySelector('#state').value;rows.forEach(r=>r.hidden=!(r.textContent.toLowerCase().includes(q)&&(!s||r.cells[1].textContent===s)))}document.querySelector('#q').addEventListener('input',filter);document.querySelector('#state').addEventListener('change',filter);document.querySelectorAll('#assets th').forEach((h,i)=>h.addEventListener('click',()=>{let body=document.querySelector('#assets tbody');[...body.rows].sort((a,b)=>a.cells[i].textContent.localeCompare(b.cells[i].textContent)).forEach(r=>body.appendChild(r))}));</script>
</body></html>`))
