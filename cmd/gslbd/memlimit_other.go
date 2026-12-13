//go:build !linux

package main

import "log/slog"

func setMemoryLimit(*slog.Logger) {}
