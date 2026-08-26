package report

import (
	"html/template"
	"os"
)

// WriteHTML renders the standalone dashboard (offline, single file).
func (r *Report) WriteHTML(path string) error {
	tmpl := template.Must(template.New("report").Funcs(template.FuncMap{
		"ringLen": ringLen,
	}).Parse(htmlBody))
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return tmpl.Execute(f, buildData(r))
}
