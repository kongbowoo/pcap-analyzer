package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/kongbowoo/pcap-analyzer/backend/internal/store"
)

func (s *Server) handleListPackets(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	q := r.URL.Query()
	f := store.PacketFilter{
		FlowID: parseInt64(q.Get("flow_id")),
		Keyword: q.Get("keyword"),
		IP:      q.Get("ip"),
		After:   parseInt64(q.Get("after")),
		Before:  parseInt64(q.Get("before")),
		Limit:   parseInt64(q.Get("limit")),
		Offset:  parseInt64(q.Get("offset")),
	}
	if p := q.Get("proto"); p != "" {
		v, err := strconv.ParseUint(p, 10, 8)
		if err != nil {
			switch strings.ToUpper(p) {
			case "TCP":
				f.Proto = 6
			case "UDP":
				f.Proto = 17
			case "ICMP":
				f.Proto = 1
			case "ARP":
				f.Proto = 255
			default:
				writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 proto 参数")
				return
			}
		} else {
			f.Proto = uint8(v)
		}
	}
	if pt := q.Get("port"); pt != "" {
		v, err := strconv.ParseUint(pt, 10, 16)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 port 参数")
			return
		}
		f.Port = uint16(v)
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}

	total, err := s.st.CountPackets(r.Context(), id, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	rows, err := s.st.ListPackets(r.Context(), id, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	items := make([]packetListItem, 0, len(rows))
	for _, row := range rows {
		items = append(items, toListItem(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total": total, "limit": f.Limit, "offset": f.Offset, "items": items,
	})
}

func parseInt64(s string) int64 {
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

type alertDTO struct {
	AlertID    int64           `json:"alert_id"`
	RuleName   string          `json:"rule_name"`
	Category   string          `json:"category"`
	Severity   string          `json:"severity"`
	FirstTsUs  int64           `json:"first_ts_us"`
	LastTsUs   int64           `json:"last_ts_us"`
	EventCount int64           `json:"event_count"`
	Entities   json.RawMessage `json:"entities"`
	Evidence   json.RawMessage `json:"evidence"`
}

func toAlertDTO(a store.AlertRow) alertDTO {
	dto := alertDTO{
		AlertID: a.AlertID, RuleName: a.RuleName, Category: a.Category,
		Severity: a.Severity, FirstTsUs: a.FirstTsUs, LastTsUs: a.LastTsUs,
		EventCount: a.EventCount,
	}
	dto.Entities = rawJSON(a.Entities)
	dto.Evidence = rawJSON(a.Evidence)
	return dto
}

func rawJSON(s string) json.RawMessage {
	t := strings.TrimSpace(s)
	if json.Valid([]byte(t)) {
		return json.RawMessage(t)
	}
	b, _ := json.Marshal(s)
	return b
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	alerts, err := s.st.ListAlerts(r.Context(), id, r.URL.Query().Get("category"), r.URL.Query().Get("severity"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	items := make([]alertDTO, 0, len(alerts))
	for _, a := range alerts {
		items = append(items, toAlertDTO(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total": len(items), "items": items,
	})
}

func (s *Server) handleAlertDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "无效的告警 ID")
		return
	}
	alert, err := s.st.GetAlert(r.Context(), id, aid)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "ALERT_NOT_FOUND", "告警不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	events, err := s.st.ListAlertEvents(r.Context(), id, aid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	seqs := make([]int64, 0, len(events))
	for _, e := range events {
		seqs = append(seqs, e.Seq)
	}
	pkts, err := s.st.GetPacketsBySeqs(r.Context(), id, seqs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	pktItems := make([]packetListItem, 0, len(pkts))
	for _, p := range pkts {
		pktItems = append(pktItems, toListItem(p))
	}
	eventItems := make([]map[string]any, 0, len(events))
	for _, e := range events {
		eventItems = append(eventItems, map[string]any{
			"seq": e.Seq, "ts_offset_us": e.TsOffsetUs, "detail": rawJSON(e.Detail),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"alert": toAlertDTO(alert), "events": eventItems, "evidence_packets": pktItems,
	})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}

	t, err := s.st.GetTask(r.Context(), id)
	if err != nil {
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
	alerts, err := s.st.ListAlerts(r.Context(), id, "", "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	alertItems := make([]alertDTO, 0, len(alerts))
	for _, a := range alerts {
		alertItems = append(alertItems, toAlertDTO(a))
	}

	if format == "html" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		renderReportHTML(w, t, ov, alertItems)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task": t, "overview": ov, "alerts": alertItems,
	})
}
