package main

// Host HTTP bridge — the only sanctioned upstream transport for plugin
// executors (request-log capture + host proxy policy). Usable from any
// goroutine, including the background claim scheduler. All CGO plumbing
// lives in main.go; this file is pure Go on top of callHost().

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// decodeHostResult unwraps a successful host callback envelope into result.
func decodeHostResult(raw []byte, into any) error {
	var env struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("decode host envelope: %w", err)
	}
	if env.Error != nil {
		return fmt.Errorf("host callback error: %s (%s)", env.Error.Message, env.Error.Code)
	}
	if into == nil || len(env.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(env.Result, into); err != nil {
		return fmt.Errorf("decode host result: %w", err)
	}
	return nil
}

// hostDo performs a blocking upstream HTTP request through the host transport.
func hostDo(_ reqContext, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	payload := struct {
		Method      string                     `json:"method"`
		URL         string                     `json:"url"`
		Headers     map[string][]string        `json:"headers,omitempty"`
		Body        []byte                     `json:"body,omitempty"`
		WireProfile *pluginapi.HTTPWireProfile `json:"wire_profile,omitempty"`
	}{
		Method:      req.Method,
		URL:         req.URL,
		Headers:     map[string][]string(req.Headers),
		Body:        req.Body,
		WireProfile: req.WireProfile,
	}
	raw, err := callHost(pluginabi.MethodHostHTTPDo, mustJSON(payload))
	if err != nil {
		return pluginapi.HTTPResponse{}, err
	}
	var resp pluginapi.HTTPResponse
	if err := decodeHostResult(raw, &resp); err != nil {
		return pluginapi.HTTPResponse{}, err
	}
	return resp, nil
}

// hostStream opens an upstream SSE stream through the host transport and
// returns a chunk pump. Chunks are pulled with host.http.stream_read.
func hostStream(req pluginapi.HTTPRequest) (*hostStreamConn, error) {
	payload := struct {
		Method      string                     `json:"method"`
		URL         string                     `json:"url"`
		Headers     map[string][]string        `json:"headers,omitempty"`
		Body        []byte                     `json:"body,omitempty"`
		WireProfile *pluginapi.HTTPWireProfile `json:"wire_profile,omitempty"`
	}{
		Method:      req.Method,
		URL:         req.URL,
		Headers:     map[string][]string(req.Headers),
		Body:        req.Body,
		WireProfile: req.WireProfile,
	}
	raw, err := callHost(pluginabi.MethodHostHTTPDoStream, mustJSON(payload))
	if err != nil {
		return nil, err
	}
	// Wire tags follow rpcHostHTTPStreamResponse (internal/pluginhost):
	// {"status_code", "headers", "stream_id"} — lowercased with underscores.
	var resp struct {
		StatusCode int                 `json:"status_code"`
		Headers    map[string][]string `json:"headers"`
		StreamID   string              `json:"stream_id"`
	}
	if err := decodeHostResult(raw, &resp); err != nil {
		return nil, err
	}
	if resp.StreamID == "" {
		return nil, fmt.Errorf("host stream bridge returned no stream id")
	}
	return &hostStreamConn{streamID: resp.StreamID, statusCode: resp.StatusCode, headers: resp.Headers}, nil
}

type hostStreamConn struct {
	streamID   string
	statusCode int
	headers    map[string][]string
	done       bool
	closed     bool
}

type hostStreamChunk struct {
	Payload []byte
	Err     error
}

// Read pulls the next raw upstream chunk (host-side 32 KiB pump granularity).
func (c *hostStreamConn) Read() (hostStreamChunk, bool) {
	if c.done {
		return hostStreamChunk{}, false
	}
	raw, err := callHost(pluginabi.MethodHostHTTPStreamRead, mustJSON(struct {
		StreamID string `json:"stream_id"`
	}{StreamID: c.streamID}))
	if err != nil {
		c.done = true
		return hostStreamChunk{Err: err}, false
	}
	var resp struct {
		Payload []byte `json:"Payload"`
		Error   string `json:"Error"`
		Done    bool   `json:"Done"`
	}
	if err := decodeHostResult(raw, &resp); err != nil {
		c.done = true
		return hostStreamChunk{Err: err}, false
	}
	if resp.Error != "" {
		c.done = true
		return hostStreamChunk{Err: errors.New(resp.Error)}, false
	}
	if resp.Done {
		c.done = true
		return hostStreamChunk{}, false
	}
	if len(resp.Payload) == 0 {
		c.done = true
		return hostStreamChunk{}, false
	}
	return hostStreamChunk{Payload: resp.Payload}, true
}

// Close releases the host stream.
func (c *hostStreamConn) Close() {
	if c == nil || c.closed {
		return
	}
	c.closed = true
	_, _ = callHost(pluginabi.MethodHostHTTPStreamClose, mustJSON(struct {
		StreamID string `json:"stream_id"`
	}{StreamID: c.streamID}))
}

// emitStreamChunk pushes one SSE frame to the host-owned executor stream.
func emitStreamChunk(streamID string, payload []byte) error {
	raw, err := callHost(pluginabi.MethodHostStreamEmit, mustJSON(struct {
		StreamID string `json:"stream_id"`
		Payload  []byte `json:"payload,omitempty"`
	}{StreamID: streamID, Payload: payload}))
	if err != nil {
		return err
	}
	return decodeHostResult(raw, nil)
}

// closeExecutorStream terminates the executor stream, optionally with error.
func closeExecutorStream(streamID string, detail *pluginabi.Error) {
	payload := struct {
		StreamID    string           `json:"stream_id"`
		Error       string           `json:"error,omitempty"`
		ErrorDetail *pluginabi.Error `json:"error_detail,omitempty"`
	}{StreamID: streamID}
	if detail != nil {
		payload.Error = detail.Message
		payload.ErrorDetail = detail
	}
	raw, err := callHost(pluginabi.MethodHostStreamClose, mustJSON(payload))
	if err != nil {
		return
	}
	_ = decodeHostResult(raw, nil)
}

func hostLog(level, message string, fields map[string]any) {
	payload := struct {
		Level   string         `json:"level"`
		Message string         `json:"message"`
		Fields  map[string]any `json:"fields,omitempty"`
	}{Level: level, Message: message, Fields: fields}
	_, _ = callHost(pluginabi.MethodHostLog, mustJSON(payload))
}

// reqContext carries a per-request cancel channel so long-poll loops can be
// aborted when the caller gives up.
type reqContext struct {
	cancel <-chan struct{}
}

func (c reqContext) canceled() bool {
	if c.cancel == nil {
		return false
	}
	select {
	case <-c.cancel:
		return true
	default:
		return false
	}
}

// directHTTP is a plain net/http client used ONLY by the background claim
// scheduler and login flows that run outside request logging. Executor
// traffic must always go through hostDo/hostStream.
var directHTTP = &http.Client{Timeout: 20 * time.Second}

func mustJSON(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return raw
}

// sseScanner splits a raw upstream byte stream into complete SSE events,
// tolerating the \r\n\r\n / \n\n / \r\r framings the zcode-api translator
// accepts. It never emits a partial frame.
type sseScanner struct {
	buf []byte
}

var (
	frameCRLF = []byte("\r\n\r\n")
	frameLF   = []byte("\n\n")
)

func (s *sseScanner) push(data []byte) [][]byte {
	s.buf = append(s.buf, data...)
	var frames [][]byte
	for {
		idx, sep := -1, 0
		iCRLF := bytes.Index(s.buf, frameCRLF)
		iLF := bytes.Index(s.buf, frameLF)
		switch {
		case iCRLF >= 0 && (iLF < 0 || iCRLF < iLF):
			idx, sep = iCRLF, len(frameCRLF)
		case iLF >= 0:
			idx, sep = iLF, len(frameLF)
		default:
			return frames
		}
		frames = append(frames, s.buf[:idx])
		s.buf = s.buf[idx+sep:]
	}
}
