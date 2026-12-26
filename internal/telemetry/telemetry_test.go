// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewLoggerJSONAndText(t *testing.T) {
	var buf bytes.Buffer
	logger, err := NewLogger(LogConfig{
		Format: "json",
		Level:  "debug",
		Daemon: "ndx-relay",
		Output: &buf,
	})
	if err != nil {
		t.Fatalf("NewLogger json: %v", err)
	}
	logger.Info("startup", slog.String("listen", ":8443"), slog.Int("mode", 1))
	line := strings.TrimSpace(buf.String())
	var entry map[string]any
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("invalid json log line %q: %v", line, err)
	}
	for _, key := range []string{"time", "level", "msg", "daemon", "listen", "mode"} {
		if _, ok := entry[key]; !ok {
			t.Fatalf("missing key %q in %v", key, entry)
		}
	}
	if entry["daemon"] != "ndx-relay" || entry["msg"] != "startup" || entry["level"] != "INFO" {
		t.Fatalf("unexpected log entry: %v", entry)
	}

	buf.Reset()
	textLogger, err := NewLogger(LogConfig{
		Format: "text",
		Level:  "warn",
		Daemon: "ndx-ipd",
		Output: &buf,
	})
	if err != nil {
		t.Fatalf("NewLogger text: %v", err)
	}
	textLogger.Info("filtered-out")
	if buf.Len() != 0 {
		t.Fatalf("info log leaked at warn level: %q", buf.String())
	}
	textLogger.Warn("raft-tick")
	if !strings.Contains(buf.String(), "daemon=ndx-ipd") || !strings.Contains(buf.String(), "msg=raft-tick") {
		t.Fatalf("unexpected text log: %q", buf.String())
	}
}

func TestNewLoggerFailClosedOnInvalidConfig(t *testing.T) {
	for _, tc := range []LogConfig{
		{Format: "", Level: "info"},
		{Format: "yaml", Level: "info"},
		{Format: "JSON", Level: "info"},
		{Format: "json", Level: ""},
		{Format: "json", Level: "trace"},
		{Format: "text", Level: "INFO"},
	} {
		if _, err := NewLogger(tc); !errors.Is(err, ErrInvalidLogConfig) {
			t.Fatalf("NewLogger(%+v) = %v, want ErrInvalidLogConfig", tc, err)
		}
	}
}

func TestAddLogFlagsDefaults(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	format, level := AddLogFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if *format != "text" || *level != "info" {
		t.Fatalf("defaults = (%q, %q), want (text, info)", *format, *level)
	}
}

func TestPrometheusEncodeDeterministicAndEscaping(t *testing.T) {
	var c Counter
	c.Add(5)
	c.Inc()
	var g Gauge
	g.Set(10)
	g.Dec()

	families := []Family{
		{
			Name: "ndx_test_drops_total",
			Help: "Dropped packets\nwith \\ backslash",
			Type: CounterType,
			Samples: []Sample{
				UintSample(c.Load(), Label{Name: "reason", Value: "rate_limit"}, Label{Name: "detail", Value: "a\"b\\c\nd"}),
				UintSample(2, Label{Name: "reason", Value: "queue_full"}, Label{Name: "detail", Value: "plain"}),
			},
		},
		{
			Name: "ndx_test_active",
			Help: "Active gauge",
			Type: GaugeType,
			Samples: []Sample{
				IntSample(g.Load()),
			},
		},
		{
			Name: "ndx_test_special",
			Help: "Special floats",
			Type: GaugeType,
			Samples: []Sample{
				FloatSample(math.Inf(1), Label{Name: "kind", Value: "pos"}),
				FloatSample(math.Inf(-1), Label{Name: "kind", Value: "neg"}),
				FloatSample(math.NaN(), Label{Name: "kind", Value: "nan"}),
			},
		},
	}

	got, err := Render(families)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	want := strings.Join([]string{
		`# HELP ndx_test_active Active gauge`,
		`# TYPE ndx_test_active gauge`,
		`ndx_test_active 9`,
		`# HELP ndx_test_drops_total Dropped packets\nwith \\ backslash`,
		`# TYPE ndx_test_drops_total counter`,
		`ndx_test_drops_total{detail="a\"b\\c\nd",reason="rate_limit"} 6`,
		`ndx_test_drops_total{detail="plain",reason="queue_full"} 2`,
		`# HELP ndx_test_special Special floats`,
		`# TYPE ndx_test_special gauge`,
		`ndx_test_special{kind="nan"} NaN`,
		`ndx_test_special{kind="neg"} -Inf`,
		`ndx_test_special{kind="pos"} +Inf`,
		``,
	}, "\n")
	if got != want {
		t.Fatalf("Render mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	rec := httptest.NewRecorder()
	WriteHTTP(rec, families)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != ContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, ContentType)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if rec.Body.String() != want {
		t.Fatalf("HTTP body mismatch")
	}
}

func TestPrometheusValidationRejectsInvalidInputs(t *testing.T) {
	badCases := [][]Family{
		{{Name: "1bad", Help: "bad", Type: GaugeType, Samples: []Sample{IntSample(1)}}},
		{{Name: "good", Help: "bad type", Type: "histogram", Samples: []Sample{IntSample(1)}}},
		{{Name: "good", Help: "bad label", Type: GaugeType, Samples: []Sample{IntSample(1, Label{Name: "1x", Value: "v"})}}},
		{{Name: "good", Help: "reserved label", Type: GaugeType, Samples: []Sample{IntSample(1, Label{Name: "__name__", Value: "v"})}}},
		{{Name: "good", Help: "dup label", Type: GaugeType, Samples: []Sample{IntSample(1, Label{Name: "a", Value: "1"}, Label{Name: "a", Value: "2"})}}},
		{{Name: "dup", Help: "one", Type: GaugeType}, {Name: "dup", Help: "two", Type: GaugeType}},
		{{Name: "dup_series", Help: "dup", Type: GaugeType, Samples: []Sample{IntSample(1), IntSample(2)}}},
	}
	for i, fam := range badCases {
		if _, err := Render(fam); err == nil {
			t.Fatalf("bad case %d unexpectedly succeeded", i)
		}
	}
}
