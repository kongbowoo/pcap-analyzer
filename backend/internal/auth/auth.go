// Package auth provides persistent users and opaque, revocable sessions.
package auth

import (
 "context"
 "crypto/pbkdf2"
 "crypto/rand"
 "crypto/sha256"
 "crypto/subtle"
 "database/sql"
 "encoding/hex"
 "errors"
 "fmt"
 "os"
 "regexp"
 "strings"
 "time"
 _ "github.com/mattn/go-sqlite3"
)

const iterations = 600000
const SessionLifetime = 24*time.Hour
var (
 ErrCredentials = errors.New("invalid credentials")
 ErrConflict = errors.New("username unavailable")
 ErrInvalid = errors.New("invalid username or password")
 ErrSession = errors.New("invalid session")
 usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,31}$`)
)
type User struct {
 ID string `json:"-"`
 Username string `json:"username"`
}
type Store struct { db *sql.DB }
func Open(path string) (*Store,error) {
 // Pre-create the account database with owner-only permissions; SQLite WAL
 // and shared-memory sidecars inherit the database file's mode.
 file,err:=os.OpenFile(path,os.O_CREATE|os.O_RDWR,0600)
 if err!=nil{return nil,err}
 if err=file.Chmod(0600);err!=nil{file.Close();return nil,err}
 if err=file.Close();err!=nil{return nil,err}
 db,err:=sql.Open("sqlite3","file:"+path+"?_journal_mode=WAL&_synchronous=FULL&_busy_timeout=5000&_foreign_keys=on")
 if err!=nil{return nil,err}
 db.SetMaxOpenConns(1)
 _,err=db.Exec(`
 CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
 CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires);
 `)
 if err!=nil{db.Close();return nil,err}
 return &Store{db:db},nil
}
func(s *Store) Close() error{return s.db.Close()}
func normalize(name string) string{return strings.ToLower(strings.TrimSpace(name))}
func validPassword(password string) bool{return len(password)>=12 && len(password)<=128}
func randomHex(size int) (string,error){b:=make([]byte,size);_,err:=rand.Read(b);return hex.EncodeToString(b),err}
func passwordHash(password string)(string,error){
 salt:=make([]byte,16);if _,err:=rand.Read(salt);err!=nil{return "",err}
 key,err:=pbkdf2.Key(sha256.New,password,salt,iterations,32);if err!=nil{return "",err}
 return fmt.Sprintf("pbkdf2-sha256$%d$%x$%x",iterations,salt,key),nil
}
func verifyPassword(password,stored string) bool {
 if len(password)>128{return false}
 parts:=strings.Split(stored,"$")
 if len(parts)!=4 || parts[0]!="pbkdf2-sha256" || parts[1]!="600000"{return false}
 salt,err:=hex.DecodeString(parts[2]);if err!=nil || len(salt)!=16{return false}
 expected,err:=hex.DecodeString(parts[3]);if err!=nil || len(expected)!=32{return false}
 got,err:=pbkdf2.Key(sha256.New,password,salt,iterations,32)
 return err==nil && subtle.ConstantTimeCompare(got,expected)==1
}
// Register never assigns a pre-existing capture to a new account.
func(s *Store) Register(ctx context.Context,name,password string)(User,error){
 name=normalize(name)
 if !usernamePattern.MatchString(name)||!validPassword(password){return User{},ErrInvalid}
 hash,err:=passwordHash(password);if err!=nil{return User{},err}
 id,err:=randomHex(16);if err!=nil{return User{},err}
 res,err:=s.db.ExecContext(ctx,"INSERT INTO users(id,username,password_hash) VALUES(?,?,?) ON CONFLICT(username) DO NOTHING",id,name,hash)
 if err!=nil{return User{},err}; n,err:=res.RowsAffected();if err!=nil{return User{},err};if n!=1{return User{},ErrConflict}
 return User{ID:id,Username:name},nil
}
func(s *Store) Authenticate(ctx context.Context,name,password string)(User,string,error){
 name=normalize(name);if len(password)>128{return User{},"",ErrCredentials}
 var u User; var hash string
 err:=s.db.QueryRowContext(ctx,"SELECT id,username,password_hash FROM users WHERE username=?",name).Scan(&u.ID,&u.Username,&hash)
 if errors.Is(err,sql.ErrNoRows){
 // Perform equivalent KDF work to reduce account-existence timing differences.
 verifyPassword(password,"pbkdf2-sha256$600000$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000")
 return User{},"",ErrCredentials
 }
 if err!=nil{return User{},"",err}
 if !verifyPassword(password,hash){return User{},"",ErrCredentials}
 token,err:=randomHex(32);if err!=nil{return User{},"",err}
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return User{},"",err};defer tx.Rollback()
 if _,err=tx.ExecContext(ctx,"DELETE FROM sessions WHERE expires<=?",time.Now().Unix());err!=nil{return User{},"",err}
 // Bind the session to the verified password version: a concurrent change cannot resurrect an old login.
 res,err:=tx.ExecContext(ctx,"INSERT INTO sessions(token_hash,user_id,expires) SELECT ?,id,? FROM users WHERE id=? AND password_hash=?",tokenHash(token),time.Now().Add(SessionLifetime).Unix(),u.ID,hash)
 if err!=nil{return User{},"",err};n,err:=res.RowsAffected();if err!=nil{return User{},"",err};if n!=1{return User{},"",ErrCredentials}
 if err=tx.Commit();err!=nil{return User{},"",err};return u,token,nil
}
func tokenHash(token string)string{h:=sha256.Sum256([]byte(token));return hex.EncodeToString(h[:])}
func(s *Store) Session(ctx context.Context,token string)(User,error){
 if len(token)!=64{return User{},ErrSession};var u User
 err:=s.db.QueryRowContext(ctx,"SELECT u.id,u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?",tokenHash(token),time.Now().Unix()).Scan(&u.ID,&u.Username)
 if errors.Is(err,sql.ErrNoRows){return User{},ErrSession};return u,err
}
func(s *Store) Logout(ctx context.Context,token string)error{_,err:=s.db.ExecContext(ctx,"DELETE FROM sessions WHERE token_hash=?",tokenHash(token));return err}
func(s *Store) ChangePassword(ctx context.Context,id,old,new string)error{
 if !validPassword(new)||old==new{return ErrInvalid}
 var hash string
 if err:=s.db.QueryRowContext(ctx,"SELECT password_hash FROM users WHERE id=?",id).Scan(&hash);err!=nil{return err}
 if !verifyPassword(old,hash){return ErrCredentials}
 replacement,err:=passwordHash(new);if err!=nil{return err}
 tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
 res,err:=tx.ExecContext(ctx,"UPDATE users SET password_hash=? WHERE id=? AND password_hash=?",replacement,id,hash)
 if err!=nil{return err};n,err:=res.RowsAffected();if err!=nil{return err};if n!=1{return ErrCredentials}
 if _,err=tx.ExecContext(ctx,"DELETE FROM sessions WHERE user_id=?",id);err!=nil{return err}
 return tx.Commit()
}
