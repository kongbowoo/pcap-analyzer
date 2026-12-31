package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/rule"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/task"
)

// ---- 精简攻击样本：端口扫描 + SQLi，覆盖 medium/high 两级告警 ----

func buildEth(ethertype uint16, payload []byte) []byte {
	fr := make([]byte, 14+len(payload))
	copy(fr[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(fr[6:12], []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb})
	binary.BigEndian.PutUint16(fr[12:14], ethertype)
	copy(fr[14:], payload)
	return fr
}

func buildIPv4(proto byte, src, dst [4]byte, l4 []byte) []byte {
	b := make([]byte, 20+len(l4))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = proto
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	copy(b[20:], l4)
	return b
}

func buildTCPPayload(srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint32(b[4:8], 1000)
	binary.BigEndian.PutUint32(b[8:12], 2000)
	b[12] = 5 << 4
	b[13] = flags
	copy(b[20:], payload)
	return b
}

func buildPcap(frames [][]byte) []byte {
	var buf bytes.Buffer
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:6], 2)
	binary.LittleEndian.PutUint16(h[6:8], 4)
	binary.LittleEndian.PutUint32(h[16:20], 65535)
	binary.LittleEndian.PutUint32(h[20:24], 1)
	buf.Write(h)
	for i, fr := range frames {
		rh := make([]byte, 16)
		binary.LittleEndian.PutUint32(rh[0:4], uint32(1700000000+i/100))
		binary.LittleEndian.PutUint32(rh[4:8], uint32(i%100*1000))
		binary.LittleEndian.PutUint32(rh[8:12], uint32(len(fr)))
		binary.LittleEndian.PutUint32(rh[12:16], uint32(len(fr)))
		buf.Write(rh)
		buf.Write(fr)
	}
	return buf.Bytes()
}

func attackFramesForAPITest() [][]byte {
	src := [4]byte{10, 9, 9, 1}
	dst := [4]byte{10, 0, 0, 10}
	var frames [][]byte
	for p := 1000; p < 1120; p++ {
		frames = append(frames, buildEth(0x0800, buildIPv4(6, src, dst, buildTCPPayload(40000, uint16(p), 0x02, nil))))
	}
	frames = append(frames, buildEth(0x0800, buildIPv4(6, src, dst,
		buildTCPPayload(41000, 80, 0x18, []byte("GET /item.php?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1\r\nHost: shop.local\r\n\r\n")))))
	return frames
}

func setupAPI(t *testing.T) (*store.Store, *task.Manager, *http.ServeMux) {
	t.Helper()
	return setupAPIWithLimit(t, 3)
}

func setupAPIWithLimit(t *testing.T, limit int64) (*store.Store, *task.Manager, *http.ServeMux) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "uploads"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	mgr := task.NewManager(st, dir, limit)
	mgr.SetEngine(rule.NewEngine())

	srv := New(st, mgr)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", srv.handleHealth)
	registerTaskRoutes(mux, srv, func(h http.HandlerFunc) http.HandlerFunc { return h })
	return st, mgr, mux
}

func doReq(t *testing.T, mux *http.ServeMux, method, path string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// seedCompletedTask 直接写入攻击样本并跑完管线，返回 taskID。
func seedCompletedTask(t *testing.T, st *store.Store, mgr *task.Manager, id string) {
	t.Helper()
	ctx := context.Background()
	frames := attackFramesForAPITest()
	data := buildPcap(frames)
	if err := os.WriteFile(mgr.TaskPath(id), data, 0o644); err != nil {
		t.Fatalf("write upload: %v", err)
	}
	if err := st.CreateTask(ctx, store.Task{
		ID: id, Filename: "sample.pcap", SizeBytes: int64(len(data)), UploadTime: 1700000000,
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}
	mgr.RunSync(id)
}

func TestReportJSONCompleteness(t *testing.T) {
	st, mgr, mux := setupAPI(t)
	seedCompletedTask(t, st, mgr, "report-1")

	rec := doReq(t, mux, "GET", "/api/tasks/report-1/report?format=json", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var rep struct {
		Task     store.Task `json:"task"`
		Overview struct {
			PacketTotal int64 `json:"packet_total"`
			FlowCount   int64 `json:"flow_count"`
			ProtoDist   []struct {
				Name  string `json:"name"`
				Count int64  `json:"count"`
			} `json:"proto_dist"`
		} `json:"overview"`
		Alerts []struct {
			RuleName string          `json:"rule_name"`
			Category string          `json:"category"`
			Severity string          `json:"severity"`
			Entities json.RawMessage `json:"entities"`
			Evidence struct {
				PacketSeqs []int64 `json:"packet_seqs"`
			} `json:"evidence"`
			EventCount int64 `json:"event_count"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if rep.Task.ID != "report-1" || rep.Task.PacketTotal == 0 {
		t.Errorf("task meta incomplete: %+v", rep.Task)
	}
	if rep.Overview.PacketTotal == 0 || len(rep.Overview.ProtoDist) == 0 {
		t.Errorf("overview incomplete: total=%d proto=%d", rep.Overview.PacketTotal, len(rep.Overview.ProtoDist))
	}
	if len(rep.Alerts) == 0 {
		t.Fatal("alerts empty in report")
	}
	for _, a := range rep.Alerts {
		if a.RuleName == "" || a.Category == "" || a.Severity == "" {
			t.Errorf("alert missing meta: %+v", a)
		}
		if len(a.Evidence.PacketSeqs) == 0 {
			t.Errorf("alert %q evidence empty", a.RuleName)
		}
	}
}

func TestReportHTMLDownload(t *testing.T) {
	st, mgr, mux := setupAPI(t)
	seedCompletedTask(t, st, mgr, "report-2")

	rec := doReq(t, mux, "GET", "/api/tasks/report-2/report?format=html", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	if ct == "" || bytes.IndexByte([]byte(ct), 'h') < 0 || !bytes.Contains([]byte(ct), []byte("text/html")) {
		t.Errorf("content-type = %s, want text/html", ct)
	}
	body := rec.Body.String()
	for _, frag := range []string{"pcap 分析报告", "流量概览", "协议分布", "攻击告警", "Port Scan"} {
		if !bytes.Contains([]byte(body), []byte(frag)) {
			t.Errorf("report html missing fragment %q", frag)
		}
	}
	// 默认 format=json
	rec2 := doReq(t, mux, "GET", "/api/tasks/report-2/report", nil)
	var probe map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &probe); err != nil {
		t.Errorf("default format should be json: %v", err)
	}
}

func TestAlertListFilterAndDetail(t *testing.T) {
	st, mgr, mux := setupAPI(t)
	seedCompletedTask(t, st, mgr, "alerts-1")

	// 全量
	rec := doReq(t, mux, "GET", "/api/tasks/alerts-1/alerts", nil)
	var all struct {
		Total int `json:"total"`
		Items []struct {
			AlertID  int64  `json:"alert_id"`
			Severity string `json:"severity"`
			RuleName string `json:"rule_name"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &all); err != nil {
		t.Fatalf("decode alerts: %v", err)
	}
	if all.Total < 2 {
		t.Fatalf("alerts total = %d, want >= 2", all.Total)
	}

	// severity 过滤
	rec = doReq(t, mux, "GET", "/api/tasks/alerts-1/alerts?severity=high", nil)
	var highs struct {
		Items []struct{ AlertID int64 } `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &highs); err != nil {
		t.Fatal(err)
	}
	if len(highs.Items) == 0 || len(highs.Items) >= all.Total {
		t.Errorf("high filter = %d items, want 0 < n < %d", len(highs.Items), all.Total)
	}

	// 详情含证据包
	detail := all.Items[0].AlertID
	rec = doReq(t, mux, "GET", "/api/tasks/alerts-1/alerts/"+itoa(detail), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("detail status = %d", rec.Code)
	}
	var d struct {
		Alert struct {
			AlertID  int64           `json:"alert_id"`
			Entities json.RawMessage `json:"entities"`
			Evidence json.RawMessage `json:"evidence"`
		} `json:"alert"`
		Events []struct {
			Seq int64 `json:"seq"`
		} `json:"events"`
		EvidencePackets []struct {
			Seq   int64  `json:"seq"`
			Proto string `json:"proto"`
		} `json:"evidence_packets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if d.Alert.AlertID != detail {
		t.Errorf("detail alert_id = %d, want %d", d.Alert.AlertID, detail)
	}
	if len(d.Events) == 0 {
		t.Error("detail events empty")
	}
	if len(d.EvidencePackets) == 0 {
		t.Error("detail evidence_packets empty")
	}

	// 不存在的告警
	rec = doReq(t, mux, "GET", "/api/tasks/alerts-1/alerts/99999", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("missing alert status = %d, want 404", rec.Code)
	}
}

func itoa(v int64) string {
	return json.Number(intToString(v)).String()
}

func intToString(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestUploadAPIValidation(t *testing.T) {
	_, _, mux := setupAPI(t)

	// 非法格式
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "bad.txt")
	fw.Write([]byte("not a pcap"))
	mw.Close()
	req := httptest.NewRequest("POST", "/api/tasks", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid format status = %d, want 400", rec.Code)
	}
	var errResp map[string]string
	json.Unmarshal(rec.Body.Bytes(), &errResp)
	if errResp["error"] != "INVALID_FORMAT" {
		t.Errorf("error code = %s, want INVALID_FORMAT", errResp["error"])
	}

	// 缺 file 字段
	rec = doReq(t, mux, "POST", "/api/tasks", bytes.NewBufferString("--x--\r\n"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("missing file status = %d, want 400", rec.Code)
	}
}

type waitingEngine struct {
	release <-chan struct{}
}

func (e waitingEngine) Run(_ context.Context, _ string, _ *store.Store) error {
	<-e.release
	return nil
}

func TestUploadAtConcurrencyLimit(t *testing.T) {
	st, mgr, mux := setupAPIWithLimit(t, 1)
	release := make(chan struct{})
	mgr.SetEngine(waitingEngine{release: release})
	defer func() {
		if release != nil {
			close(release)
		}
	}()

	upload := func() *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		writer := multipart.NewWriter(&buf)
		file, err := writer.CreateFormFile("file", "capture.pcap")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(buildPcap(nil)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/tasks", &buf)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	first := upload()
	if first.Code != http.StatusCreated {
		t.Fatalf("first upload = %d: %s", first.Code, first.Body)
	}
	var created store.Task
	if err := json.Unmarshal(first.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if second := upload(); second.Code != http.StatusTooManyRequests {
		t.Fatalf("second upload = %d: %s", second.Code, second.Body)
	}
	if files, err := os.ReadDir(filepath.Dir(mgr.TaskPath(created.ID))); err != nil || len(files) != 1 {
		t.Fatalf("uploads after rejection = %v, err = %v", files, err)
	}

	close(release)
	release = nil
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got, err := st.GetTask(context.Background(), created.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == store.StatusCompleted {
			return
		}
		if got.Status == store.StatusFailed {
			t.Fatalf("first upload failed: %s", got.ErrorMessage)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("first upload did not finish analysis")
}

func TestTaskNotFoundAndDelete(t *testing.T) {
	st, mgr, mux := setupAPI(t)

	rec := doReq(t, mux, "GET", "/api/tasks/ghost", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("ghost task status = %d, want 404", rec.Code)
	}
	rec = doReq(t, mux, "GET", "/api/tasks/ghost/overview", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("ghost overview status = %d, want 404", rec.Code)
	}

	// 删除存在的任务
	seedCompletedTask(t, st, mgr, "del-1")
	rec = doReq(t, mux, "DELETE", "/api/tasks/del-1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, mux, "GET", "/api/tasks/del-1", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("after delete status = %d, want 404", rec.Code)
	}
}

func TestUploadRejectedWhileDraining(t *testing.T) {
	st, mgr, mux := setupAPI(t)
	mgr.StopAccepting()
	rec := doReq(t, mux, "POST", "/api/tasks", nil)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "SHUTTING_DOWN") {
		t.Fatalf("response = %d %s", rec.Code, rec.Body.String())
	}
	if count, err := st.CountRunningTasks(context.Background()); count != 0 || err != nil {
		t.Fatalf("active slots = %d, %v", count, err)
	}
}

func TestDeleteActiveTaskRejected(t *testing.T) {
	st, mgr, mux := setupAPI(t)
	ctx := context.Background()
	id := "active-delete"
	if err := os.WriteFile(mgr.TaskPath(id), []byte("capture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTask(ctx, store.Task{ID: id}); err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, mux, "DELETE", "/api/tasks/"+id, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "TASK_ACTIVE") {
		t.Fatalf("response = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(mgr.TaskPath(id)); err != nil {
		t.Fatal(err)
	}
	if got, err := st.GetTask(ctx, id); err != nil || got.Status != store.StatusQueued {
		t.Fatalf("task changed: %+v, %v", got, err)
	}
	if err := st.FailTask(ctx, id, "test failure"); err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, mux, "DELETE", "/api/tasks/"+id, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed task = %d %s", rec.Code, rec.Body.String())
	}
}
