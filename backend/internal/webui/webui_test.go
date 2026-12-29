package webui

import (
 "net/http"
 "net/http/httptest"
 "testing"
)

func TestHandler(t *testing.T) {
 api := http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(http.StatusUnauthorized)})
 h := Handler(api)
 for _, tc := range []struct{method,path string; status int}{
  {"GET","/api/tasks",401},
  {"GET","/api",401},
  {"GET","/missing.js",404},
  {"POST","/",405},
 } {
  w := httptest.NewRecorder()
  h.ServeHTTP(w,httptest.NewRequest(tc.method,tc.path,nil))
  if w.Code != tc.status {t.Errorf("%s %s: got %d want %d",tc.method,tc.path,w.Code,tc.status)}
  if w.Header().Get("X-Content-Type-Options")!="nosniff"{t.Error("missing security header")}
 }
}
