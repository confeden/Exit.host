//go:build !linux

package main

import (
	"context"

	"exit.host/pilot/gateway"
)

// The supported production gateway runs under Linux cgroup v2.
func monitorResources(context.Context, *gateway.Community) {}
