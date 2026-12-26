// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// ContentType is the Prometheus 0.0.4 text exposition media type.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// MetricType represents a Prometheus metric family type.
type MetricType string

const (
	CounterType MetricType = "counter"
	GaugeType   MetricType = "gauge"
)

var (
	errInvalidMetric = errors.New("invalid prometheus metric")
	metricNameRe     = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelNameRe      = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// Counter is a lock-free monotonic unsigned counter primitive.
type Counter struct {
	v atomic.Uint64
}

func (c *Counter) Inc()         { c.v.Add(1) }
func (c *Counter) Add(n uint64) { c.v.Add(n) }
func (c *Counter) Load() uint64 { return c.v.Load() }

// Gauge is a lock-free signed gauge primitive.
type Gauge struct {
	v atomic.Int64
}

func (g *Gauge) Set(v int64) { g.v.Store(v) }
func (g *Gauge) Inc()        { g.v.Add(1) }
func (g *Gauge) Dec()        { g.v.Add(-1) }
func (g *Gauge) Add(n int64) { g.v.Add(n) }
func (g *Gauge) Load() int64 { return g.v.Load() }

// Label is a single Prometheus metric label pair.
type Label struct {
	Name  string
	Value string
}

type valueKind uint8

const (
	valueFloat valueKind = iota
	valueInt
	valueUint
)

// Sample is a single labeled metric observation.
type Sample struct {
	Labels []Label
	Value  float64
	intVal int64
	uVal   uint64
	kind   valueKind
}

// FloatSample constructs a float64 metric sample.
func FloatSample(v float64, labels ...Label) Sample {
	return Sample{Labels: labels, Value: v, kind: valueFloat}
}

// IntSample constructs an exact int64 metric sample.
func IntSample(v int64, labels ...Label) Sample {
	return Sample{Labels: labels, intVal: v, kind: valueInt}
}

// UintSample constructs an exact uint64 metric sample.
func UintSample(v uint64, labels ...Label) Sample {
	return Sample{Labels: labels, uVal: v, kind: valueUint}
}

// BoolSample encodes false as 0 and true as 1.
func BoolSample(v bool, labels ...Label) Sample {
	if v {
		return IntSample(1, labels...)
	}
	return IntSample(0, labels...)
}

// Family is one Prometheus metric family with deterministic HELP/TYPE/samples.
type Family struct {
	Name    string
	Help    string
	Type    MetricType
	Samples []Sample
}

func escapeHelp(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeLabelValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '"':
			b.WriteString(`\"`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func formatLabels(labels []Label) (string, error) {
	if len(labels) == 0 {
		return "", nil
	}
	sorted := slices.Clone(labels)
	slices.SortFunc(sorted, func(a, b Label) int {
		return strings.Compare(a.Name, b.Name)
	})
	var b strings.Builder
	b.WriteByte('{')
	for i, lbl := range sorted {
		if !labelNameRe.MatchString(lbl.Name) || strings.HasPrefix(lbl.Name, "__") {
			return "", fmt.Errorf("%w: invalid label name %q", errInvalidMetric, lbl.Name)
		}
		if i > 0 {
			if sorted[i-1].Name == lbl.Name {
				return "", fmt.Errorf("%w: duplicate label name %q", errInvalidMetric, lbl.Name)
			}
			b.WriteByte(',')
		}
		b.WriteString(lbl.Name)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(lbl.Value))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String(), nil
}

func formatSampleValue(s Sample) string {
	switch s.kind {
	case valueInt:
		return strconv.FormatInt(s.intVal, 10)
	case valueUint:
		return strconv.FormatUint(s.uVal, 10)
	default:
		switch {
		case math.IsNaN(s.Value):
			return "NaN"
		case math.IsInf(s.Value, 1):
			return "+Inf"
		case math.IsInf(s.Value, -1):
			return "-Inf"
		default:
			return strconv.FormatFloat(s.Value, 'g', -1, 64)
		}
	}
}

// Encode writes families in deterministic Prometheus 0.0.4 text exposition format.
func Encode(w io.Writer, families []Family) error {
	sortedFamilies := slices.Clone(families)
	slices.SortFunc(sortedFamilies, func(a, b Family) int {
		return strings.Compare(a.Name, b.Name)
	})
	var buf bytes.Buffer
	seenNames := make(map[string]bool, len(sortedFamilies))
	for _, f := range sortedFamilies {
		if !metricNameRe.MatchString(f.Name) {
			return fmt.Errorf("%w: invalid metric name %q", errInvalidMetric, f.Name)
		}
		if seenNames[f.Name] {
			return fmt.Errorf("%w: duplicate metric family %q", errInvalidMetric, f.Name)
		}
		seenNames[f.Name] = true
		if f.Type != CounterType && f.Type != GaugeType {
			return fmt.Errorf("%w: invalid metric type %q for %s", errInvalidMetric, f.Type, f.Name)
		}
		buf.WriteString("# HELP ")
		buf.WriteString(f.Name)
		buf.WriteByte(' ')
		buf.WriteString(escapeHelp(f.Help))
		buf.WriteByte('\n')

		buf.WriteString("# TYPE ")
		buf.WriteString(f.Name)
		buf.WriteByte(' ')
		buf.WriteString(string(f.Type))
		buf.WriteByte('\n')

		type renderedSample struct {
			labels string
			value  string
		}
		rendered := make([]renderedSample, 0, len(f.Samples))
		seenSeries := make(map[string]bool, len(f.Samples))
		for _, s := range f.Samples {
			lblStr, err := formatLabels(s.Labels)
			if err != nil {
				return err
			}
			if seenSeries[lblStr] {
				return fmt.Errorf("%w: duplicate sample series %s%s", errInvalidMetric, f.Name, lblStr)
			}
			seenSeries[lblStr] = true
			rendered = append(rendered, renderedSample{labels: lblStr, value: formatSampleValue(s)})
		}
		slices.SortFunc(rendered, func(a, b renderedSample) int {
			return strings.Compare(a.labels, b.labels)
		})
		for _, r := range rendered {
			buf.WriteString(f.Name)
			buf.WriteString(r.labels)
			buf.WriteByte(' ')
			buf.WriteString(r.value)
			buf.WriteByte('\n')
		}
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// Render encodes families to a deterministic Prometheus 0.0.4 text string.
func Render(families []Family) (string, error) {
	var buf bytes.Buffer
	if err := Encode(&buf, families); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// WriteHTTP writes families as an HTTP 200 Prometheus 0.0.4 response.
func WriteHTTP(rw http.ResponseWriter, families []Family) {
	var buf bytes.Buffer
	if err := Encode(&buf, families); err != nil {
		http.Error(rw, "metrics encoding error", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", ContentType)
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(buf.Bytes())
}
