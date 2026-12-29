package api

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "mime"
 "net/http"
 "net/url"
 "strings"
 "sync"
 "time"

 "github.com/kongbowoo/pcap-analyzer/backend/internal/auth"
)

const sessionCookie = "__Host-pcap_session"
type identityKey struct{}
func ownerID(r *http.Request)string{u,_:=r.Context().Value(identityKey{}).(auth.User);return u.ID}

type accountsAPI struct{
 accounts *auth.Store
 work chan struct{}
 mu sync.Mutex
 start time.Time
 attempts int
}
// A bounded process-wide admission limit prevents floods from exhausting the
// small ECS CPU with expensive password hashes. The edge adds per-IP limits.
func(a *accountsAPI) admit(w http.ResponseWriter)bool{
 a.mu.Lock()
 if time.Since(a.start)>=time.Minute { a.start=time.Now();a.attempts=0 }
 if a.attempts>=60 {a.mu.Unlock();writeErr(w,429,"RATE_LIMIT","请求过多，请稍后重试");return false}
 select{
 case a.work<-struct{}{}: a.attempts++;a.mu.Unlock();return true
 default:a.mu.Unlock();writeErr(w,429,"RATE_LIMIT","请求过多，请稍后重试");return false
 }
}
func(a *accountsAPI) release(){<-a.work}
func safeOrigin(r *http.Request)bool{
 if r.Method==http.MethodGet||r.Method==http.MethodHead||r.Method==http.MethodOptions{return true}
 if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"),"cross-site"){return false}
 origin:=r.Header.Get("Origin")
 if origin==""{return true} // CLI clients; browser cross-site cookies are SameSite=Strict.
 u,err:=url.Parse(origin)
 return err==nil && u.User==nil && u.Path=="" && u.RawQuery=="" && u.Fragment=="" &&
 (u.Scheme=="https"||u.Scheme=="http") && strings.EqualFold(u.Host,r.Host)
}
func guardOrigin(h http.HandlerFunc)http.HandlerFunc{
 return func(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store")
 if !safeOrigin(r){writeErr(w,403,"CSRF","请求来源无效");return}
 h(w,r)
 }
}
func sessionToken(r *http.Request)string{c,err:=r.Cookie(sessionCookie);if err!=nil{return ""};return c.Value}
func setSession(w http.ResponseWriter,token string){
 c:=&http.Cookie{Name:sessionCookie,Value:token,Path:"/",Secure:true,HttpOnly:true,SameSite:http.SameSiteStrictMode,MaxAge:int(auth.SessionLifetime.Seconds())}
 if token==""{c.MaxAge=-1}
 http.SetCookie(w,c)
}
func(a *accountsAPI) require(h http.HandlerFunc)http.HandlerFunc{
 return guardOrigin(func(w http.ResponseWriter,r *http.Request){
  u,err:=a.accounts.Session(r.Context(),sessionToken(r))
  if errors.Is(err,auth.ErrSession){writeErr(w,401,"AUTH_REQUIRED","请先登录");return}
  if err!=nil{writeErr(w,500,"INTERNAL","无法验证会话");return}
  h(w,r.WithContext(context.WithValue(r.Context(),identityKey{},u)))
 })
}
func readAuthJSON(w http.ResponseWriter,r *http.Request,v any)bool{
 typ,_,err:=mime.ParseMediaType(r.Header.Get("Content-Type"))
 if err!=nil||typ!="application/json"{writeErr(w,415,"BAD_REQUEST","需要 JSON 请求");return false}
 r.Body=http.MaxBytesReader(w,r.Body,4096)
 d:=json.NewDecoder(r.Body);d.DisallowUnknownFields()
 if err=d.Decode(v);err!=nil{writeErr(w,400,"BAD_REQUEST","请求参数无效");return false}
 if err=d.Decode(new(any));err!=io.EOF{writeErr(w,400,"BAD_REQUEST","请求参数无效");return false}
 return true
}
func accountError(w http.ResponseWriter,err error){
 switch {
 case errors.Is(err,auth.ErrInvalid):writeErr(w,400,"INVALID_INPUT","用户名需为3–32位字母、数字、点、下划线或短横线，密码需为12–128字节且新旧密码不同")
 case errors.Is(err,auth.ErrCredentials):writeErr(w,401,"INVALID_CREDENTIALS","用户名或密码不正确")
 case errors.Is(err,auth.ErrConflict):writeErr(w,409,"USERNAME_UNAVAILABLE","用户名已被使用")
 default:writeErr(w,500,"INTERNAL","账号操作失败")
 }
}
type credentials struct {Username string `json:"username"`; Password string `json:"password"`}
func(a *accountsAPI) register(w http.ResponseWriter,r *http.Request){
 var c credentials;if !readAuthJSON(w,r,&c)||!a.admit(w){return};defer a.release()
 u,err:=a.accounts.Register(r.Context(),c.Username,c.Password)
 if err!=nil{accountError(w,err);return};writeJSON(w,201,u)
}
func(a *accountsAPI) login(w http.ResponseWriter,r *http.Request){
 var c credentials;if !readAuthJSON(w,r,&c)||!a.admit(w){return};defer a.release()
 u,token,err:=a.accounts.Authenticate(r.Context(),c.Username,c.Password)
 if err!=nil{accountError(w,err);return}
 if old:=sessionToken(r);old!=""{_ = a.accounts.Logout(r.Context(),old)}
 setSession(w,token);writeJSON(w,200,u)
}
func(a *accountsAPI) me(w http.ResponseWriter,r *http.Request){u,_:=r.Context().Value(identityKey{}).(auth.User);writeJSON(w,200,u)}
func(a *accountsAPI) logout(w http.ResponseWriter,r *http.Request){
 if err:=a.accounts.Logout(r.Context(),sessionToken(r));err!=nil{accountError(w,err);return}
 setSession(w,"");writeJSON(w,200,map[string]bool{"ok":true})
}
func(a *accountsAPI) change(w http.ResponseWriter,r *http.Request){
 var c struct{Old string `json:"old_password"`; New string `json:"new_password"`}
 if !readAuthJSON(w,r,&c)||!a.admit(w){return};defer a.release()
 if err:=a.accounts.ChangePassword(r.Context(),ownerID(r),c.Old,c.New);err!=nil{accountError(w,err);return}
 setSession(w,"");writeJSON(w,200,map[string]bool{"ok":true})
}
// RegisterRoutes is the sole production route installer. Every task endpoint,
// including downloadable reports and packet details, authenticates and checks ownership.
func RegisterRoutes(mux *http.ServeMux,s *Server,accounts *auth.Store){
 a:=&accountsAPI{accounts:accounts,work:make(chan struct{},2),start:time.Now()}
 mux.HandleFunc("GET /api/health",s.handleHealth)
 mux.HandleFunc("POST /api/auth/register",guardOrigin(a.register))
 mux.HandleFunc("POST /api/auth/login",guardOrigin(a.login))
 mux.HandleFunc("GET /api/auth/me",a.require(a.me))
 mux.HandleFunc("POST /api/auth/logout",a.require(a.logout))
 mux.HandleFunc("POST /api/auth/password",a.require(a.change))
 registerTaskRoutes(mux,s,func(h http.HandlerFunc)http.HandlerFunc{
  return a.require(func(w http.ResponseWriter,r *http.Request){
   if id:=r.PathValue("id");id!="" {
    owned,err:=s.st.OwnsTask(r.Context(),id,ownerID(r))
    if err!=nil{writeErr(w,500,"INTERNAL","无法验证任务权限");return}
    if !owned{writeErr(w,404,"TASK_NOT_FOUND","任务不存在");return}
   }
   h(w,r)
  })
 })
}
