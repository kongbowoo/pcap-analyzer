package webui

import (
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/x509"
 "crypto/x509/pkix"
 "encoding/pem"
 "math/big"
 "os"
 "path/filepath"
 "testing"
 "time"
)

func writePair(t *testing.T,cert,key string,serial int64,expired bool){
 t.Helper()
 k,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
 now:=time.Now()
 end:=now.Add(time.Hour);if expired{end=now.Add(-time.Minute)}
 tmpl:= &x509.Certificate{SerialNumber:big.NewInt(serial),Subject:pkix.Name{CommonName:"localhost"},DNSNames:[]string{"localhost"},NotBefore:now.Add(-time.Hour),NotAfter:end,KeyUsage:x509.KeyUsageDigitalSignature}
 der,err:=x509.CreateCertificate(rand.Reader,tmpl,tmpl,&k.PublicKey,k);if err!=nil{t.Fatal(err)}
 kd,err:=x509.MarshalECPrivateKey(k);if err!=nil{t.Fatal(err)}
 if err=os.WriteFile(cert,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der}),0600);err!=nil{t.Fatal(err)}
 if err=os.WriteFile(key,pem.EncodeToMemory(&pem.Block{Type:"EC PRIVATE KEY",Bytes:kd}),0600);err!=nil{t.Fatal(err)}
}

func TestCertificateReload(t *testing.T){
 dir:=t.TempDir();cert,key:=filepath.Join(dir,"cert.pem"),filepath.Join(dir,"key.pem")
 writePair(t,cert,key,1,false)
 s,err:=NewCertificateStore(cert,key);if err!=nil{t.Fatal(err)}
 assertSerial:=func(want int64){t.Helper();c,e:=s.GetCertificate(nil);if e!=nil||c.Leaf.SerialNumber.Int64()!=want{t.Fatalf("expected certificate %d, error %v",want,e)}}
 assertSerial(1)
 writePair(t,cert,key,2,false)
 if err=s.Reload();err!=nil{t.Fatal(err)};assertSerial(2)
 writePair(t,cert,key,3,true)
 if err=s.Reload();err==nil{t.Fatal("accepted expired certificate")};assertSerial(2)
 if err=os.WriteFile(key,[]byte("invalid"),0600);err!=nil{t.Fatal(err)}
 if err=s.Reload();err==nil{t.Fatal("accepted invalid key")};assertSerial(2)
}
