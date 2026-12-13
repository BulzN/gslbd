//go:build !windows

package main

import (
	"os"
	"syscall"
)

// sigUpgrade starts a zero-loss upgrade: listening sockets are handed to a
// new process (SIGUSR2, as in nginx and HAProxy).
var sigUpgrade os.Signal = syscall.SIGUSR2
