package report

import (
	"bytes"
	"fmt"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
)

func htmlData(r recon.Result, o Options) ([]byte, error) {
	var b bytes.Buffer
	err := page.Execute(&b, struct {
		view
		Credit, NoteResolution, NoteRisk, NoteMethod, NoteFindings, GroupNote, TechDetailTitle string
	}{buildView(r, o), i18n.T(credit), i18n.T(noteResolution), i18n.T(noteRisk), i18n.T(noteMethod), i18n.T(noteFindings),
		fmt.Sprintf(i18n.T("Los nombres de los grupos son relativos a %s (@ es el propio dominio)."), r.Domain),
		fmt.Sprintf(i18n.T("Detalle completo por activo (%d)"), len(techDetail(r)))})
	return b.Bytes(), err
}
