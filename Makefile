# Build nemesscan in the directory that contains this Makefile.
ROOT := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))

.PHONY: all install

all: install

install:
	cd "$(ROOT)" && go build -o nemesscan ./cmd/nemesscan
