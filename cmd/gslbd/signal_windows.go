package main

import "os"

// noSignal never arrives. Windows has no SIGUSR2 and no descriptor
// inheritance by number, so the zero-loss socket handover is Unix only;
// on Windows an upgrade is a service restart.
type noSignal struct{}

func (noSignal) String() string { return "none" }
func (noSignal) Signal()        {}

var sigUpgrade os.Signal = noSignal{}
