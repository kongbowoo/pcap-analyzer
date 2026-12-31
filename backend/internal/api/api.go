package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/pcap"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
	"github.com/kongbowoo/pcap-analyzer/backend/internal/task"
)

const maxUploadBytes = 500 << 20

type Server struct {
	st  *store.Store
	mgr *task.Manager
}

func New(st *store.Store, mgr *task.Manager) *Server {
	return &Server{st: st, mgr: mgr}
}

func registerTaskRoutes(mux *http.ServeMux, s *Server, wrap func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("POST /api/tasks", wrap(s.handleUpload))
	mux.HandleFunc("GET /api/tasks", wrap(s.handleListTasks))
	mux.HandleFunc("GET /api/tasks/{id}", wrap(s.handleGetTask))
	mux.HandleFunc("DELETE /api/tasks/{id}", wrap(s.handleDeleteTask))
	mux.HandleFunc("GET /api/tasks/{id}/overview", wrap(s.handleOverview))
	mux.HandleFunc("GET /api/tasks/{id}/packets", wrap(s.handleListPackets))
	mux.HandleFunc("GET /api/tasks/{id}/packets/{seq}", wrap(s.handlePacketDetail))
	mux.HandleFunc("GET /api/tasks/{id}/flows", wrap(s.handleListFlows))
	mux.HandleFunc("GET /api/tasks/{id}/alerts", wrap(s.handleListAlerts))
	mux.HandleFunc("GET /api/tasks/{id}/alerts/{aid}", wrap(s.handleAlertDetail))
	mux.HandleFunc("GET /api/tasks/{id}/report", wrap(s.handleReport))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func newTaskID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if !s.mgr.Accepting() {
		writeErr(w, http.StatusServiceUnavailable, "SHUTTING_DOWN", "服务正在重启，请稍后重新上传")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+1<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		if strings.Contains(err.Error(), "request body too large") {
			writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "文件超出 500MB 限制")
			return
		}
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "multipart 解析失败: "+err.Error())
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "缺少 file 字段")
		return
	}
	defer file.Close()

	if hdr.Size > maxUploadBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "文件超出 500MB 限制")
		return
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(file, head); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_FORMAT", "无法读取文件头")
		return
	}
	if !isPcapMagic(head) {
		writeErr(w, http.StatusBadRequest, "INVALID_FORMAT", "文件格式不受支持，需要 pcap 或 pcapng")
		return
	}

	id := newTaskID()
	path := s.mgr.TaskPath(id)
	dst, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	accepted := false
	defer func() {
		if !accepted {
			dst.Close()
			os.Remove(path)
		}
	}()
	if _, err := dst.Write(head); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	size, err := io.Copy(dst, file)
	if err != nil {
		if strings.Contains(err.Error(), "too large") || strings.Contains(err.Error(), "broken pipe") {
			writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "文件超出 500MB 限制")
			return
		}
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	if size+4 > maxUploadBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "文件超出 500MB 限制")
		return
	}

	if err := dst.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}

	t := store.Task{
		ID: id, OwnerID: ownerID(r), Filename: hdr.Filename, SizeBytes: size + 4,
		UploadTime: timeNow(), Status: store.StatusQueued, Stage: "queued",
	}
	if err := s.mgr.Submit(r.Context(), t); err != nil {
		if errors.Is(err, task.ErrShuttingDown) {
			writeErr(w, http.StatusServiceUnavailable, "SHUTTING_DOWN", "服务正在重启，请稍后重新上传")
			return
		}
		if errors.Is(err, task.ErrTaskLimit) {
			writeErr(w, http.StatusTooManyRequests, "TOO_MANY_TASKS", "并发分析任务已达上限，请稍后重试")
			return
		}
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	accepted = true
	writeJSON(w, http.StatusCreated, t)
}

func isPcapMagic(b []byte) bool {
	m := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	switch m {
	case 0xa1b2c3d4, 0xa1b23c4d, 0xd4c3b2a1, 0x4d3cb2a1, 0x0a0d0d0a:
		return true
	}
	return false
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.st.ListOwnedTasks(r.Context(), ownerID(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	if tasks == nil {
		tasks = []store.Task{}
	}
	writeJSON(w, http.StatusOK, tasks)
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	t, err := s.st.GetTask(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "TASK_NOT_FOUND", "任务不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleDeleteTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, err := s.st.GetTask(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "TASK_NOT_FOUND", "任务不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	if t.Status == store.StatusQueued || t.Status == store.StatusRunning {
		writeErr(w, http.StatusConflict, "TASK_ACTIVE", "任务仍在分析，请等待完成后再删除")
		return
	}
	if err := s.st.DeleteTask(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	os.Remove(s.mgr.TaskPath(id))
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.st.GetTask(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "TASK_NOT_FOUND", "任务不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	ov, err := s.st.GetOverview(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleListFlows(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	limit, _ := strconv.ParseInt(r.URL.Query().Get("limit"), 10, 64)
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	flows, err := s.st.ListFlows(r.Context(), id, limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	if flows == nil {
		flows = []store.FlowRow{}
	}
	writeJSON(w, http.StatusOK, flows)
}

func (s *Server) handlePacketDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	seq, err := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "无效的数据包序号")
		return
	}
	row, err := s.st.GetPacket(r.Context(), id, seq)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "PACKET_NOT_FOUND", "数据包不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}

	f, err := os.Open(s.mgr.TaskPath(id))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	defer f.Close()
	rdr, err := pcap.NewReader(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", "file header unreadable: "+err.Error())
		return
	}
	format := rdr.Format()

	data, origLen, err := pcap.ReadFrameAt(f, format, row.FileOffset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", "frame re-read failed: "+err.Error())
		return
	}
	parsed := parsePacketDTO(data, row, origLen)
	writeJSON(w, http.StatusOK, parsed)
}
