package report

import (
	"encoding/json"
	"io"

	"nemesscan/internal/scan"
)

// WriteJSONL writes one JSON object per endpoint result.
func WriteJSONL(w io.Writer, summary scan.Summary) error {
	enc := json.NewEncoder(w)
	for _, r := range summary.Results {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}
