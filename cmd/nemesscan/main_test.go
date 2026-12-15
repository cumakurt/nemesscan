package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestFinish(t *testing.T) {
	for _, tc := range []struct {
		name              string
		runErr, outputErr error
		code              int
		message           string
	}{
		{"complete", nil, nil, 0, ""},
		{"cancelled", fmt.Errorf("stop: %w", context.Canceled), nil, 130, ""},
		{"runtime error", io.ErrUnexpectedEOF, nil, 1, io.ErrUnexpectedEOF.Error()},
		{"output error", nil, io.ErrShortWrite, 1, io.ErrShortWrite.Error()},
		{"cancelled with output error", context.Canceled, io.ErrShortWrite, 1, io.ErrShortWrite.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if got := finish(&stderr, tc.runErr, tc.outputErr); got != tc.code {
				t.Fatalf("exit code %d, want %d", got, tc.code)
			}
			if tc.message == "" && stderr.Len() != 0 || !strings.Contains(stderr.String(), tc.message) {
				t.Fatalf("unexpected stderr: %q", stderr.String())
			}
		})
	}
}
