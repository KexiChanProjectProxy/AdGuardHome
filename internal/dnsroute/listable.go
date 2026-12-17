package dnsroute

import (
	"bytes"
	"encoding/json"
	"strings"

	yaml "go.yaml.in/yaml/v4"
)

// Listable is a list that can also be written as a single value, as in the
// sing-box configuration.
type Listable[T any] []T

// type check
var _ yaml.Unmarshaler = (*Listable[string])(nil)

// UnmarshalYAML implements the [yaml.Unmarshaler] interface for *Listable.
func (l *Listable[T]) UnmarshalYAML(value *yaml.Node) (err error) {
	if value.Kind != yaml.SequenceNode {
		var v T
		err = value.Decode(&v)
		if err != nil {
			return err
		}

		*l = Listable[T]{v}

		return nil
	}

	var list []T
	err = value.Decode(&list)
	if err != nil {
		return err
	}

	*l = list

	return nil
}

// type check
var _ json.Unmarshaler = (*Listable[string])(nil)

// UnmarshalJSON implements the [json.Unmarshaler] interface for *Listable.
func (l *Listable[T]) UnmarshalJSON(data []byte) (err error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '[' {
		var v T
		err = json.Unmarshal(data, &v)
		if err != nil {
			return err
		}

		*l = Listable[T]{v}

		return nil
	}

	var list []T
	err = json.Unmarshal(data, &list)
	if err != nil {
		return err
	}

	*l = list

	return nil
}

// hasSuffixFold returns true if s ends with suffix, ignoring the case.
func hasSuffixFold(s, suffix string) (ok bool) {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// QueryType is a DNS query type, either a name, such as AAAA, or a number.
type QueryType string

// type check
var _ json.Unmarshaler = (*QueryType)(nil)

// UnmarshalJSON implements the [json.Unmarshaler] interface for *QueryType.
// It accepts both the strings and the numbers.
func (t *QueryType) UnmarshalJSON(data []byte) (err error) {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var s string
		err = json.Unmarshal(data, &s)
		*t = QueryType(s)

		return err
	}

	var n json.Number
	err = json.Unmarshal(data, &n)
	*t = QueryType(n)

	return err
}
