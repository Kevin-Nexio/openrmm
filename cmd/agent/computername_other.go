//go:build !darwin

package main

// computerName is a Mac's Computer Name; other OSes name a device by its
// hostname only.
func computerName() string { return "" }
