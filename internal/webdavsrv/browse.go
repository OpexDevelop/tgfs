package webdavsrv

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/webdav"
)

type browseCrumb struct {
	Name string
	Href string
}

type browseEntry struct {
	Name    string
	Href    string
	IsDir   bool
	SizeStr string
	ModTime string
}

type browsePageData struct {
	Title      string
	Path       string
	ParentHref string
	Crumbs     []browseCrumb
	Entries    []browseEntry
	ReadOnly   bool
}

const browseCSS = `:root{--bg:#fff;--fg:#111827;--muted:#6b7280;--border:#e5e7eb;--hover:#f3f4f6;--accent:#2563eb;--danger:#dc2626;--card:#f9fafb}
@media(prefers-color-scheme:dark){:root{--bg:#0f172a;--fg:#f1f5f9;--muted:#94a3b8;--border:#1e293b;--hover:#1e293b;--accent:#60a5fa;--danger:#f87171;--card:#111827}}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg);line-height:1.45}
.wrap{max-width:960px;margin:0 auto;padding:16px}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding-bottom:12px;border-bottom:1px solid var(--border)}
.crumbs{font-size:15px;font-weight:600;word-break:break-all}
.crumbs a{color:var(--accent);text-decoration:none}
.crumbs a:hover{text-decoration:underline}
.actions{display:flex;gap:8px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;gap:6px;padding:7px 12px;font-size:13px;font-weight:500;border-radius:8px;border:1px solid var(--border);background:var(--card);color:var(--fg);cursor:pointer;text-decoration:none}
.btn:hover{background:var(--hover)}
.btn-primary{background:var(--accent);color:#fff;border-color:transparent}
.btn-primary:hover{opacity:.9}
.btn-danger{color:var(--danger)}
#status{margin:10px 0 0;font-size:13px;color:var(--muted);display:none}
table{width:100%;border-collapse:collapse;margin-top:12px}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border);font-size:14px}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600}
tr:hover td{background:var(--hover)}
.name-cell{word-break:break-word}
.name-cell a{color:var(--fg);text-decoration:none;font-weight:500}
.name-cell a:hover{color:var(--accent)}
.size,.date{white-space:nowrap;color:var(--muted);font-size:13px}
.ops{white-space:nowrap;text-align:right}
.ops a,.ops button{font-size:12px;padding:4px 8px;margin-left:4px}
.empty{padding:36px 8px;text-align:center;color:var(--muted);font-size:14px}
@media(max-width:640px){.date{display:none}th,td{padding:9px 6px}}`

const browseJS = `<script>
const statusEl = document.getElementById('status');
const baseHref = location.pathname.endsWith('/') ? location.pathname : location.pathname + '/';
function setStatus(msg) { statusEl.style.display = 'block'; statusEl.textContent = msg; }
document.getElementById('fileInput').addEventListener('change', async (e) => {
  const files = Array.from(e.target.files || []);
  if (!files.length) return;
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    setStatus('Загрузка (' + (i + 1) + '/' + files.length + '): ' + f.name + '...');
    const res = await fetch(baseHref + encodeURIComponent(f.name), { method: 'PUT', body: f });
    if (!res.ok) { alert('Ошибка загрузки ' + f.name + ': ' + res.status); return; }
  }
  location.reload();
});
document.getElementById('mkdirBtn').addEventListener('click', async () => {
  const name = prompt('Имя новой папки:');
  if (!name || !name.trim()) return;
  const res = await fetch(baseHref + encodeURIComponent(name.trim()) + '/', { method: 'MKCOL' });
  if (!res.ok) { alert('Не удалось создать папку: ' + res.status); return; }
  location.reload();
});
document.querySelectorAll('[data-del]').forEach(btn => {
  btn.addEventListener('click', async () => {
    const name = btn.getAttribute('data-name');
    if (!confirm('Удалить «' + name + '»?')) return;
    const res = await fetch(btn.getAttribute('data-del'), { method: 'DELETE' });
    if (!res.ok) { alert('Ошибка удаления: ' + res.status); return; }
    location.reload();
  });
});
</script>`

// renderBrowsePage builds the directory listing HTML using html.EscapeString instead of
// html/template so Go's linker keeps dead-code elimination active (saves ~27 MB on arm64).
func renderBrowsePage(d browsePageData) string {
	var b strings.Builder
	b.Grow(4096 + len(d.Entries)*256)

	b.WriteString(`<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>`)
	b.WriteString(html.EscapeString(d.Title))
	b.WriteString(" — tgfs</title>\n<style>\n")
	b.WriteString(browseCSS)
	b.WriteString(`
</style>
</head>
<body>
<div class="wrap">
<header>
  <div class="crumbs">
    <a href="/">tgfs</a>`)

	for _, c := range d.Crumbs {
		b.WriteString(` / <a href="`)
		b.WriteString(html.EscapeString(c.Href))
		b.WriteString(`">`)
		b.WriteString(html.EscapeString(c.Name))
		b.WriteString(`</a>`)
	}

	b.WriteString(`
  </div>
  <div class="actions">`)
	if !d.ReadOnly {
		b.WriteString(`
    <label class="btn btn-primary">Загрузить<input id="fileInput" type="file" multiple hidden></label>
    <button class="btn" id="mkdirBtn" type="button">+ Папка</button>`)
	}
	b.WriteString(`
    <a class="btn" href="/healthz">Статус</a>
  </div>
</header>
<div id="status"></div>
<table>
  <thead>
    <tr><th>Имя</th><th>Размер</th><th class="date">Изменён</th><th class="ops"></th></tr>
  </thead>
  <tbody>`)

	if d.ParentHref != "" {
		b.WriteString(`
    <tr>
      <td class="name-cell" colspan="4"><a href="`)
		b.WriteString(html.EscapeString(d.ParentHref))
		b.WriteString(`">📁 ..</a></td>
    </tr>`)
	}

	for _, e := range d.Entries {
		escHref := html.EscapeString(e.Href)
		escName := html.EscapeString(e.Name)
		b.WriteString(`
    <tr>
      <td class="name-cell"><a href="`)
		b.WriteString(escHref)
		b.WriteString(`">`)
		if e.IsDir {
			b.WriteString("📁 ")
		}
		b.WriteString(escName)
		b.WriteString(`</a></td>
      <td class="size">`)
		b.WriteString(html.EscapeString(e.SizeStr))
		b.WriteString(`</td>
      <td class="date">`)
		b.WriteString(html.EscapeString(e.ModTime))
		b.WriteString(`</td>
      <td class="ops">`)
		if !e.IsDir {
			b.WriteString(`<a class="btn" href="`)
			b.WriteString(escHref)
			b.WriteString(`" download="`)
			b.WriteString(escName)
			b.WriteString(`">↓</a>`)
		}
		if !d.ReadOnly {
			b.WriteString(`<button class="btn btn-danger" type="button" data-del="`)
			b.WriteString(escHref)
			b.WriteString(`" data-name="`)
			b.WriteString(escName)
			b.WriteString(`">✕</button>`)
		}
		b.WriteString(`</td>
    </tr>`)
	}

	b.WriteString(`
  </tbody>
</table>`)
	if len(d.Entries) == 0 {
		b.WriteString("\n<div class=\"empty\">Папка пуста</div>")
	}
	b.WriteString("\n</div>\n")
	if !d.ReadOnly {
		b.WriteString(browseJS)
		b.WriteByte('\n')
	}
	b.WriteString("</body>\n</html>")
	return b.String()
}

func escapePathSegments(p string, trailingSlash bool) string {
	clean := path.Clean("/" + p)
	if clean == "/" {
		return "/"
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	out := "/" + strings.Join(parts, "/")
	if trailingSlash {
		out += "/"
	}
	return out
}

func formatBytes(n int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.2f ГБ", float64(n)/float64(gb))
	case n >= mb:
		return fmt.Sprintf("%.2f МБ", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1f КБ", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d Б", n)
	}
}

// tryServeDirListing renders an HTML file browser when a browser requests GET/HEAD on a directory.
// Returns true if the request was handled, or false to fall through to standard WebDAV handling.
func tryServeDirListing(w http.ResponseWriter, r *http.Request, fs webdav.FileSystem, readOnly bool) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	clean := path.Clean("/" + r.URL.Path)
	info, err := fs.Stat(r.Context(), clean)
	if err != nil || !info.IsDir() {
		return false
	}
	// Redirect /dir -> /dir/ so relative links resolve cleanly.
	if clean != "/" && !strings.HasSuffix(r.URL.Path, "/") {
		http.Redirect(w, r, escapePathSegments(clean, true), http.StatusMovedPermanently)
		return true
	}

	f, err := fs.OpenFile(r.Context(), clean, os.O_RDONLY, 0)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return true
	}
	defer f.Close()

	infos, err := f.Readdir(-1)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return true
	}

	sort.Slice(infos, func(i, j int) bool {
		if infos[i].IsDir() != infos[j].IsDir() {
			return infos[i].IsDir()
		}
		return strings.ToLower(infos[i].Name()) < strings.ToLower(infos[j].Name())
	})

	entries := make([]browseEntry, 0, len(infos))
	for _, fi := range infos {
		childPath := path.Join(clean, fi.Name())
		sizeStr := "—"
		if !fi.IsDir() {
			sizeStr = formatBytes(fi.Size())
		}
		mod := ""
		if !fi.ModTime().IsZero() {
			mod = fi.ModTime().In(time.Local).Format("02.01.2006 15:04")
		}
		entries = append(entries, browseEntry{
			Name:    fi.Name(),
			Href:    escapePathSegments(childPath, fi.IsDir()),
			IsDir:   fi.IsDir(),
			SizeStr: sizeStr,
			ModTime: mod,
		})
	}

	var crumbs []browseCrumb
	if clean != "/" {
		parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
		acc := ""
		for _, seg := range parts {
			acc += "/" + seg
			crumbs = append(crumbs, browseCrumb{
				Name: seg,
				Href: escapePathSegments(acc, true),
			})
		}
	}

	parentHref := ""
	if clean != "/" {
		parent := path.Dir(clean)
		parentHref = escapePathSegments(parent, true)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return true
	}
	_, _ = w.Write([]byte(renderBrowsePage(browsePageData{
		Title:      clean,
		Path:       clean,
		ParentHref: parentHref,
		Crumbs:     crumbs,
		Entries:    entries,
		ReadOnly:   readOnly,
	})))
	return true
}
