// Package webui serves embedded Vue assets without intercepting API routes.
package webui

import (
 "embed"
 "io/fs"
 "net/http"
 "path"
 "strings"
)

//go:embed all:dist
var assets embed.FS

func Handler(api http.Handler) http.Handler {
 root, err := fs.Sub(assets, "dist")
 if err != nil { panic(err) }
 files := http.FileServer(http.FS(root))
 return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("X-Content-Type-Options", "nosniff")
  w.Header().Set("Referrer-Policy", "no-referrer")
  w.Header().Set("X-Frame-Options", "DENY")
  if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
   api.ServeHTTP(w,r); return
  }
  if r.Method != http.MethodGet && r.Method != http.MethodHead {
   w.Header().Set("Allow","GET, HEAD")
   http.Error(w,"method not allowed",405); return
  }
  if r.URL.Path == "/" || r.URL.Path == "/index.html" {
   w.Header().Set("Cache-Control","no-cache")
  }
  name := strings.TrimPrefix(path.Clean(r.URL.Path),"/")
  if name != "" && name != "." {
   info, err := fs.Stat(root,name)
   if err != nil || info.IsDir() { http.NotFound(w,r); return }
  }
  files.ServeHTTP(w,r)
 })
}
