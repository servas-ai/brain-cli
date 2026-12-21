package hub

import (
	"html/template"
	"net/http"
)

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} · Brain</title><link rel="icon" href="/icon.svg" type="image/svg+xml">
<style>
body{font:16px/1.5 system-ui,sans-serif;max-width:30rem;margin:12vh auto;padding:0 1.2rem;color:#1d1d1f;background:#fff}
@media (prefers-color-scheme:dark){body{color:#f2f2f2;background:#161618}a{color:#8ab4ff}}
img{width:48px;height:48px}h1{font-size:1.4rem;margin:.4rem 0 1rem}
.btn{display:inline-block;padding:.65rem 1.1rem;border-radius:8px;border:0;background:#1d1d1f;color:#fff;font:inherit;text-decoration:none;cursor:pointer;margin:.2rem 0}
@media (prefers-color-scheme:dark){.btn{background:#f2f2f2;color:#161618}}
form{margin:.3rem 0}.small{font-size:.9rem;opacity:.8}
</style></head><body>
<img src="/icon.svg" alt="">
<h1>{{.Title}}</h1>
{{range .Lines}}<p>{{.}}</p>{{end}}
{{if .Button}}<p><a class="btn" href="{{.Button.URL}}">{{.Button.Label}}</a></p>{{end}}
{{if .Choose}}<p>Welches Repo ist dein Brain?</p>{{range .Choose.Repos}}<form method="post" action="/github/main"><input type="hidden" name="pending" value="{{$.Choose.Pending}}"><button class="btn" name="repo" value="{{.}}">{{.}}</button></form>{{end}}{{end}}
{{if .Link}}<p class="small"><a href="{{.Link.URL}}">{{.Link.Label}}</a></p>{{end}}
</body></html>`))

type pageLink struct{ URL, Label string }

type page struct {
	Title  string
	Lines  []string
	Button *pageLink
	Link   *pageLink
	Choose *struct {
		Pending string
		Repos   []string
	}
}

// writePage renders a page for a person. It never answers 5xx: the public edge
// replaces every 5xx body with a maintenance page, hiding the reason. A server
// side failure is shown with status 200 and the reason in the text.
func writePage(w http.ResponseWriter, status int, p page) {
	if status >= 500 {
		status = http.StatusOK
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, p)
}
