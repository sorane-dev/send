// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/fxamacker/cbor/v2"
)

const MaxCBORDepth = 32

var (
	ErrCBORTrailingBytes = errors.New("cbor: trailing bytes after top-level item")
	ErrCBORInvalid       = errors.New("cbor: invalid or malformed data")
)

var (
	cborEncMode cbor.EncMode
	cborDecMode cbor.DecMode
)

func init() {
	var err error
	cborEncMode, err = cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(fmt.Sprintf("send: failed to init CBOR EncMode: %v", err))
	}

	decOpts := cbor.DecOptions{
		DupMapKey:       cbor.DupMapKeyEnforcedAPF,
		MaxNestedLevels: MaxCBORDepth,
		IndefLength:     cbor.IndefLengthForbidden,
		TagsMd:          cbor.TagsAllowed,
		DefaultMapType:  reflect.TypeOf(map[any]any(nil)),
	}
	cborDecMode, err = decOpts.DecMode()
	if err != nil {
		panic(fmt.Sprintf("send: failed to init CBOR DecMode: %v", err))
	}
}

// EncodeCBOR encodes a value using RFC 8949 Core Deterministic Encoding.
func EncodeCBOR(v any) ([]byte, error) {
	return cborEncMode.Marshal(v)
}

// DecodeCBORExact decodes a single CBOR item with strict checks:
// duplicate map keys, indefinite-length encodings, excessive nesting (>32),
// and trailing bytes are all rejected.
func DecodeCBORExact(data []byte) (any, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrCBORInvalid)
	}
	dec := cborDecMode.NewDecoder(bytes.NewReader(data))
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCBORInvalid, err)
	}
	if dec.NumBytesRead() != len(data) {
		return nil, fmt.Errorf("%w (%d remaining)", ErrCBORTrailingBytes, len(data)-dec.NumBytesRead())
	}
	return v, nil
}

// marshalJSONNoEscape marshals v to compact JSON without escaping '<', '>', '&',
// matching ECMAScript JSON.stringify output byte-for-byte.
func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	// json.Encoder.Encode appends a single '\n'; strip it.
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

func cborAsInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		if n > (1<<63 - 1) {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func cborAsBytes(v any) ([]byte, bool) {
	b, ok := v.([]byte)
	return b, ok
}

func cborAsString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func cborAsMap(v any) (map[any]any, bool) {
	m, ok := v.(map[any]any)
	return m, ok
}

func cborAsSlice(v any) ([]any, bool) {
	s, ok := v.([]any)
	return s, ok
}

func cborMapGetInt(m map[any]any, key int64) (any, bool) {
	if key >= 0 {
		if v, ok := m[uint64(key)]; ok {
			return v, true
		}
	}
	if v, ok := m[key]; ok {
		return v, true
	}
	if v, ok := m[int(key)]; ok {
		return v, true
	}
	return nil, false
}

func cborMapGetString(m map[any]any, key string) (any, bool) {
	v, ok := m[key]
	return v, ok
}
