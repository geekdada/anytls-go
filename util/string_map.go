package util

import (
	"bytes"
)

type StringMap map[string]string

func (s StringMap) ToBytes() []byte {
	if len(s) == 0 {
		return nil
	}
	total := len(s) - 1 // '\n' separators
	for k, v := range s {
		total += len(k) + 1 + len(v)
	}
	out := make([]byte, 0, total)
	first := true
	for k, v := range s {
		if !first {
			out = append(out, '\n')
		}
		first = false
		out = append(out, k...)
		out = append(out, '=')
		out = append(out, v...)
	}
	return out
}

func StringMapFromBytes(b []byte) StringMap {
	m := make(StringMap)
	for len(b) > 0 {
		var line []byte
		if idx := bytes.IndexByte(b, '\n'); idx >= 0 {
			line = b[:idx]
			b = b[idx+1:]
		} else {
			line = b
			b = nil
		}
		if eq := bytes.IndexByte(line, '='); eq >= 0 {
			m[string(line[:eq])] = string(line[eq+1:])
		}
	}
	return m
}
