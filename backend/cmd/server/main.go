package main

import (
 "crypto/tls"
 "log"
 "net/http"
 "os"
 "time"

 "github.com/kongbowoo/pcap-analyzer/backend/internal/app"
 "github.com/kongbowoo/pcap-analyzer/backend/internal/config"
 "github.com/kongbowoo/pcap-analyzer/backend/internal/webui"
)

func main() {
 cfg,err:=config.Load()
 if err!=nil{log.Fatalf("load configuration: %v",err)}
 application,err:=app.New(cfg)
 if err!=nil{log.Fatalf("initialize application: %v",err)}
 defer application.Close()

 server:= &http.Server{
  Addr:cfg.ServerAddr,Handler:application.Handler(),
  ReadHeaderTimeout:10*time.Second,IdleTimeout:60*time.Second,
  ReadTimeout:10*time.Minute, WriteTimeout:12*time.Minute,
  MaxHeaderBytes:32<<10,
 }
 if os.Getenv("PCAP_NATIVE_HTTPS")=="1" {
  certs,err:=webui.NewCertificateStore(os.Getenv("TLS_CERT_FILE"),os.Getenv("TLS_KEY_FILE"))
  if err!=nil{log.Fatalf("initialize TLS: %v",err)}
  server.Handler=webui.Limit(webui.Handler(application.Handler()))
  server.TLSConfig=&tls.Config{MinVersion:tls.VersionTLS12,GetCertificate:certs.GetCertificate}
  go func(){
   ticker:=time.NewTicker(time.Minute)
   defer ticker.Stop()
   for range ticker.C {
    if err:=certs.Reload();err!=nil{log.Printf("TLS reload rejected: %v",err)}
   }
  }()
  log.Printf("native HTTPS listening on %s",cfg.ServerAddr)
  log.Fatal(server.ListenAndServeTLS("",""))
 }
 log.Printf("legacy HTTP listening on %s",cfg.ServerAddr)
 log.Fatal(server.ListenAndServe())
}
