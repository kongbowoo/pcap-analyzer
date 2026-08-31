package proto

import (
	"bytes"
	"strconv"
	"strings"
)

// MaxBodyPreview 是 HTTPInfo.Body 保留的最大字节数。
const MaxBodyPreview = 512

type HTTPInfo struct {
	IsRequest  bool
	Method     string
	Host       string
	Path       string
	Query      string
	StatusCode int
	BodyLen    int
	ReqLen     int
	RespLen    int
	Body       []byte
}

func takeBodyPreview(payload []byte, headersEnd int) []byte {
	start := headersEnd + 4
	if start >= len(payload) {
		return nil
	}
	body := payload[start:]
	if len(body) > MaxBodyPreview {
		body = body[:MaxBodyPreview]
	}
	return body
}

var httpMethods = [][]byte{
	[]byte("OPTIONS "), []byte("GET "), []byte("HEAD "), []byte("POST "),
	[]byte("PUT "), []byte("DELETE "), []byte("TRACE "), []byte("CONNECT "), []byte("PATCH "),
}

func parseHTTPRequest(payload []byte) *HTTPInfo {
	if len(payload) < 16 {
		return nil
	}
	var method []byte
	for _, m := range httpMethods {
		if bytes.HasPrefix(payload, m) {
			method = bytes.TrimSuffix(m, []byte(" "))
			break
		}
	}
	if method == nil {
		return nil
	}
	lineEnd := bytes.Index(payload, []byte("\r\n"))
	if lineEnd < 0 {
		lineEnd = bytes.IndexByte(payload, '\n')
		if lineEnd < 0 {
			return nil
		}
	}
	line := string(payload[:lineEnd])
	sp := strings.LastIndex(line, " HTTP/")
	if sp < 0 {
		return nil
	}
	target := line[len(method)+1 : sp]

	h := &HTTPInfo{IsRequest: true, Method: string(method), ReqLen: len(payload)}
	if i := strings.IndexByte(target, '?'); i >= 0 {
		h.Path = target[:i]
		h.Query = target[i+1:]
	} else {
		h.Path = target
	}

	headersEnd := bytes.Index(payload, []byte("\r\n\r\n"))
	if headersEnd < 0 {
		headersEnd = bytes.Index(payload, []byte("\n\n"))
	}
	if headersEnd >= 0 {
		headers := payload[lineEnd:headersEnd]
		for _, hl := range bytes.Split(headers, []byte("\n")) {
			hl = bytes.TrimSpace(hl)
			if c := bytes.SplitN(hl, []byte(":"), 2); len(c) == 2 {
				name := strings.ToLower(string(bytes.TrimSpace(c[0])))
				val := string(bytes.TrimSpace(c[1]))
				if name == "host" {
					h.Host = val
				}
			}
		}
		h.BodyLen = len(payload) - headersEnd - 4
		h.Body = takeBodyPreview(payload, headersEnd)
	}
	return h
}

func parseHTTPResponse(payload []byte) *HTTPInfo {
	if len(payload) < 14 || !bytes.HasPrefix(payload, []byte("HTTP/")) {
		return nil
	}
	lineEnd := bytes.Index(payload, []byte("\r\n"))
	if lineEnd < 0 {
		lineEnd = bytes.IndexByte(payload, '\n')
		if lineEnd < 0 {
			return nil
		}
	}
	parts := strings.SplitN(string(payload[:lineEnd]), " ", 3)
	if len(parts) < 2 {
		return nil
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil
	}
	h := &HTTPInfo{StatusCode: code, RespLen: len(payload)}
	headersEnd := bytes.Index(payload, []byte("\r\n\r\n"))
	if headersEnd >= 0 {
		h.BodyLen = len(payload) - headersEnd - 4
		h.Body = takeBodyPreview(payload, headersEnd)
	}
	return h
}
