package protocol

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
	"sync"
)

// Event types emitted on stdout in `copycat serve` mode (NDJSON).
const (
	EventReady             = "ready"
	EventHeaders           = "headers"
	EventTrustResult       = "trust_result"
	EventSystemProxyResult = "system_proxy_result"
	EventError             = "error"
	EventStopped           = "stopped"
)

// Command names accepted on stdin in `copycat serve` mode (NDJSON).
const (
	CmdStop               = "stop"
	CmdTrustCA            = "trust_ca"
	CmdReset              = "reset"
	CmdEnableSystemProxy  = "enable_system_proxy"
	CmdDisableSystemProxy = "disable_system_proxy"
)

// Event is a single NDJSON message written from the sidecar to the host.
type Event struct {
	Type           string          `json:"type"`
	ID             string          `json:"id,omitempty"`
	Host           string          `json:"host,omitempty"`
	Port           int             `json:"port,omitempty"`
	CertPath       string          `json:"certPath,omitempty"`
	CertTrusted    *bool           `json:"certTrusted,omitempty"`
	AlreadyTrusted *bool           `json:"alreadyTrusted,omitempty"`
	SystemProxy    *bool           `json:"systemProxy,omitempty"`
	Data           json.RawMessage `json:"data,omitempty"`
	Code           string          `json:"code,omitempty"`
	Message        string          `json:"message,omitempty"`
	Reason         string          `json:"reason,omitempty"`
}

// Command is a single NDJSON control message read from the host on stdin.
type Command struct {
	ID  string `json:"id,omitempty"`
	Cmd string `json:"cmd"`
}

// Writer safely emits NDJSON events from concurrent goroutines.
type Writer struct {
	mu  sync.Mutex
	enc *json.Encoder
}

// NewWriter creates a thread-safe NDJSON event writer.
func NewWriter(w io.Writer) *Writer {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &Writer{enc: enc}
}

// Emit writes a single event line as JSON.
func (w *Writer) Emit(ev Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.enc.Encode(ev)
}

// EmitError writes an error event with a structured code and message.
func (w *Writer) EmitError(id, code, message string) error {
	return w.Emit(Event{
		Type:    EventError,
		ID:      id,
		Code:    code,
		Message: message,
	})
}

// BoolPtr returns a pointer to b for optional JSON boolean fields.
func BoolPtr(b bool) *bool {
	return &b
}

// ReadCommands reads NDJSON commands from r until EOF or read error,
// invoking onCommand for each valid command and onInvalidLine for malformed lines.
// Returning nil indicates EOF (host closed stdin or exited).
func ReadCommands(r io.Reader, onCommand func(Command), onInvalidLine func(raw string, err error)) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var cmd Command
		if err := json.Unmarshal([]byte(line), &cmd); err != nil {
			if onInvalidLine != nil {
				onInvalidLine(line, err)
			}
			continue
		}
		if onCommand != nil {
			onCommand(cmd)
		}
	}
	return scanner.Err()
}
