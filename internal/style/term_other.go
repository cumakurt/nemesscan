//go:build !linux

package style

import "os"

func termCols(*os.File) int { return 0 }
