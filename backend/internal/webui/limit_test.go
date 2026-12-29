package webui
import("net/http";"net/http/httptest";"testing")
func TestAuthLimit(t *testing.T){
 h:=Limit(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(204)}))
 for i:=0;i<6;i++{
  r:=httptest.NewRequest("POST","/api/auth/login",nil)
  r.RemoteAddr="192.0.2.1:1234"
  r.Header.Set("X-Forwarded-For",string(rune('a'+i)))
  w:=httptest.NewRecorder();h.ServeHTTP(w,r)
  want:=204;if i==5{want=429}
  if w.Code!=want{t.Fatalf("request %d: got %d want %d",i,w.Code,want)}
 }
}
