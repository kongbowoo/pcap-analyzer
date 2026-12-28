package api

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/kongbowoo/pcap-analyzer/backend/internal/auth"
 "github.com/kongbowoo/pcap-analyzer/backend/internal/store"
 "github.com/kongbowoo/pcap-analyzer/backend/internal/task"
)

func TestAccountIsolationAndPasswordChange(t *testing.T){
 dir:=t.TempDir()
 if err:=os.MkdirAll(filepath.Join(dir,"uploads"),0700);err!=nil{t.Fatal(err)}
 st,err:=store.Open(filepath.Join(dir,"analyzer.db"));if err!=nil{t.Fatal(err)};defer st.Close()
 accounts,err:=auth.Open(filepath.Join(dir,"accounts.db"));if err!=nil{t.Fatal(err)};defer accounts.Close()
 mux:=http.NewServeMux();RegisterRoutes(mux,New(st,task.NewManager(st,dir,1)),accounts)
 req:=func(method,path,body string,cookie *http.Cookie,origin string)*httptest.ResponseRecorder{
  t.Helper()
  r:=httptest.NewRequest(method,"https://example.test"+path,strings.NewReader(body))
  if body!=""{r.Header.Set("Content-Type","application/json")}
  if origin!=""{r.Header.Set("Origin",origin)}
  if cookie!=nil{r.AddCookie(cookie)}
  w:=httptest.NewRecorder();mux.ServeHTTP(w,r);return w
 }
 expect:=func(w *httptest.ResponseRecorder,code int){t.Helper();if w.Code!=code{t.Fatalf("expected %d got %d: %s",code,w.Code,w.Body.String())}}
 const old="test-password-111"
 const next="test-password-222"
 credential:=func(username,password string)string{b,_:=json.Marshal(map[string]string{"username":username,"password":password});return string(b)}
 expect(req("GET","/api/health","",nil,""),200)
 expect(req("GET","/api/tasks","",nil,""),401)
 expect(req("POST","/api/auth/register",credential("alice",old),nil,"https://evil.test"),403)
 expect(req("POST","/api/auth/register",credential("alice","weak"),nil,""),400)
 expect(req("POST","/api/auth/register",credential("Alice",old),nil,"https://example.test"),201)
 expect(req("POST","/api/auth/register",credential("alice",old),nil,""),409)
 expect(req("POST","/api/auth/register",credential("bob",old),nil,""),201)
 login:=func(name,password string)*http.Cookie{
  w:=req("POST","/api/auth/login",credential(name,password),nil,"https://example.test");expect(w,200)
  cookies:=w.Result().Cookies();if len(cookies)!=1{t.Fatalf("missing session cookie")}
  c:=cookies[0];if c.Name!=sessionCookie||!c.Secure||!c.HttpOnly||c.SameSite!=http.SameSiteStrictMode||c.Path!="/"{t.Fatalf("invalid session cookie attributes")}
  return c
 }
 a:=login("alice",old);otherA:=login("alice",old);b:=login("bob",old)
 alice,err:=accounts.Session(context.Background(),a.Value);if err!=nil{t.Fatal(err)}
 for _,v:=range []store.Task{{ID:"alice-task",OwnerID:alice.ID,Filename:"alice.pcap"},{ID:"legacy-task",Filename:"legacy.pcap"}}{
  if err:=st.CreateTask(context.Background(),v);err!=nil{t.Fatal(err)}
 }
 w:=req("GET","/api/tasks","",a,"");expect(w,200);if !strings.Contains(w.Body.String(),"alice-task")||strings.Contains(w.Body.String(),"legacy-task"){t.Fatal(w.Body.String())}
 w=req("GET","/api/tasks","",b,"");expect(w,200);if strings.TrimSpace(w.Body.String())!="[]"{t.Fatal(w.Body.String())}
 expect(req("GET","/api/tasks/alice-task","",a,""),200)
 for _,suffix:=range []string{"","/overview","/packets","/packets/0","/flows","/alerts","/alerts/1","/report?format=json","/report?format=html"}{
  expect(req("GET","/api/tasks/alice-task"+suffix,"",b,""),404)
  expect(req("GET","/api/tasks/legacy-task"+suffix,"",a,""),404)
  expect(req("GET","/api/tasks/alice-task"+suffix,"",nil,""),401)
 }
 expect(req("DELETE","/api/tasks/alice-task","",b,""),404)
 expect(req("DELETE","/api/tasks/alice-task","",a,"https://evil.test"),403)
 expect(req("POST","/api/auth/password",`{"old_password":"not-current","new_password":"test-password-222"}`,a,""),401)
 expect(req("POST","/api/auth/password",`{"old_password":"test-password-111","new_password":"test-password-222"}`,a,""),200)
 expect(req("GET","/api/auth/me","",a,""),401)
 expect(req("GET","/api/auth/me","",otherA,""),401)
 expect(req("POST","/api/auth/login",credential("alice",old),nil,""),401)
 fresh:=login("alice",next)
 expect(req("GET","/api/tasks/alice-task","",fresh,""),200)
 expect(req("GET","/api/auth/me","",b,""),200)
 expect(req("POST","/api/auth/logout","{}",fresh,""),200)
 expect(req("GET","/api/auth/me","",fresh,""),401)
}
