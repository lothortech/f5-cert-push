//go:build windows

package main

func dataDir(flagValue string) string { return flagValue }

func handOver(path, data string) {}

func knownHostsAllowedAsRoot(path, data string) error { return nil }
