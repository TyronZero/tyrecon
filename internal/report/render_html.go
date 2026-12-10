package report

import (
	"bytes"

	"github.com/TyronZero/tyrecon/internal/recon"
)

func htmlData(r recon.Result, o Options) ([]byte, error) {
	var b bytes.Buffer
	err := page.Execute(&b, struct {
		view
		Credit string
	}{buildView(r, o), credit})
	return b.Bytes(), err
}
