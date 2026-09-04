package report

import (
	"bytes"
	"html/template"
)

// WriteHTML renders the standalone dashboard (offline, single file).
func (r *Report) WriteHTML(path string) error {
	tmpl := template.Must(template.New("report").Funcs(template.FuncMap{
		"ringLen": ringLen,
	}).Parse(htmlBody))
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, buildData(r)); err != nil {
		return err
	}
	return writeAtomic(path, buf.Bytes())
}
