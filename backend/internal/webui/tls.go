package webui

import (
 "crypto/tls"
 "crypto/x509"
 "fmt"
 "sync/atomic"
 "time"
)

type CertificateStore struct {
 current atomic.Pointer[tls.Certificate]
 certFile, keyFile string
}

func NewCertificateStore(certFile,keyFile string)(*CertificateStore,error){
 s:= &CertificateStore{certFile:certFile,keyFile:keyFile}
 if err:=s.Reload();err!=nil{return nil,err}
 return s,nil
}

// Reload retains the last valid certificate if renewal files are incomplete.
func(s *CertificateStore) Reload() error {
 c,err:=tls.LoadX509KeyPair(s.certFile,s.keyFile)
 if err!=nil{return err}
 leaf,err:=x509.ParseCertificate(c.Certificate[0])
 if err!=nil{return err}
 now:=time.Now()
 if now.Before(leaf.NotBefore)||!now.Before(leaf.NotAfter){
  return fmt.Errorf("certificate outside validity period")
 }
 c.Leaf=leaf
 s.current.Store(&c)
 return nil
}

func(s *CertificateStore) GetCertificate(_ *tls.ClientHelloInfo)(*tls.Certificate,error){
 c:=s.current.Load()
 if c==nil{return nil,fmt.Errorf("no TLS certificate")}
 return c,nil
}
