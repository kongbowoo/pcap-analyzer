package webui

import (
 "net"
 "net/http"
 "sync"
 "time"
)

type bucket struct { tokens float64; at time.Time }
func (b *bucket) take(now time.Time, rate, burst float64) bool {
 if b.at.IsZero(){b.tokens=burst}else{b.tokens=min(burst,b.tokens+now.Sub(b.at).Seconds()*rate)}
 b.at=now
 if b.tokens<1{return false};b.tokens--;return true
}
type peerBudget struct { general, auth bucket; seen time.Time }

// Limit uses the actual socket peer, never untrusted forwarding headers.
func Limit(next http.Handler) http.Handler {
 var mu sync.Mutex
 peers:=make(map[string]*peerBudget)
 var global bucket
 var lastSweep time.Time
 active:=make(chan struct{},64)
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  reject:=func(){w.Header().Set("Retry-After","10");w.Header().Set("Content-Type","application/json");w.WriteHeader(429);_,_=w.Write([]byte("{\"code\":\"RATE_LIMIT\",\"message\":\"Too many requests\"}"))}
  host,_,err:=net.SplitHostPort(r.RemoteAddr)
  if err!=nil{host=r.RemoteAddr}
  now:=time.Now()
  mu.Lock()
  if now.Sub(lastSweep)>time.Minute {
   for k,p:=range peers{if now.Sub(p.seen)>10*time.Minute{delete(peers,k)}}
   lastSweep=now
  }
  p:=peers[host]
  if p==nil && len(peers)<4096{p=&peerBudget{};peers[host]=p}
  allowed:=false
  if p!=nil {
   p.seen=now
   allowed=p.general.take(now,20,40)
   if allowed && r.Method=="POST" && (r.URL.Path=="/api/auth/login"||r.URL.Path=="/api/auth/register"||r.URL.Path=="/api/auth/password"){
    allowed=p.auth.take(now,0.1,5)
   }
   if allowed{allowed=global.take(now,100,200)}
  }
  mu.Unlock()
  if !allowed{reject();return}
  select{case active<-struct{}{}:defer func(){<-active}();default:reject();return}
  next.ServeHTTP(w,r)
 })
}
