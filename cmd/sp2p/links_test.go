// SPDX-License-Identifier: MIT

package main

import (
	"flag"
	"strings"
	"testing"
)

const testLinkCode = "abc23xyz-3kTMd92mB1x0Qw7RZeYh5A"

func newLinkFlags(t *testing.T, args ...string) (*flag.FlagSet, *string) {
	t.Helper()
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	server := fs.String("server", "https://sp2p.io", "")
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return fs, server
}

func TestResolveLinkArg(t *testing.T) {
	old := serverFromBuildDefault
	defer func() { serverFromBuildDefault = old }()

	t.Run("bare code untouched", func(t *testing.T) {
		serverFromBuildDefault = false
		fs, server := newLinkFlags(t, "-server", "https://a.example")
		got, err := resolveLinkArg(fs, server, testLinkCode)
		if err != nil || got != testLinkCode || *server != "https://a.example" {
			t.Fatalf("got %q %q %v", got, *server, err)
		}
	})
	t.Run("build default yields to link", func(t *testing.T) {
		serverFromBuildDefault = true
		fs, server := newLinkFlags(t)
		got, err := resolveLinkArg(fs, server, "https://other.example:8443/r#"+testLinkCode)
		if err != nil || got != testLinkCode || *server != "https://other.example:8443" {
			t.Fatalf("got %q %q %v", got, *server, err)
		}
	})
	t.Run("explicit flag conflicts", func(t *testing.T) {
		serverFromBuildDefault = true
		fs, server := newLinkFlags(t, "-server", "https://a.example")
		_, err := resolveLinkArg(fs, server, "https://b.example/r#"+testLinkCode)
		if err == nil || !strings.Contains(err.Error(), "a.example") || !strings.Contains(err.Error(), "b.example") {
			t.Fatalf("want conflict naming both hosts, got %v", err)
		}
		if strings.Contains(err.Error(), "3kTMd92") {
			t.Fatal("error leaks the seed")
		}
	})
	t.Run("scheme mismatch shows schemes", func(t *testing.T) {
		serverFromBuildDefault = true
		fs, server := newLinkFlags(t, "-server", "http://localhost:8080")
		_, err := resolveLinkArg(fs, server, "https://localhost:8080/r#"+testLinkCode)
		if err == nil || !strings.Contains(err.Error(), "http://localhost:8080") || !strings.Contains(err.Error(), "https://localhost:8080") {
			t.Fatalf("want both origins, got %v", err)
		}
	})
	t.Run("default ports are equivalent", func(t *testing.T) {
		serverFromBuildDefault = true
		fs, server := newLinkFlags(t, "-server", "https://b.example:443")
		if _, err := resolveLinkArg(fs, server, "https://b.example/r#"+testLinkCode); err != nil {
			t.Fatal(err)
		}
		fs, server = newLinkFlags(t, "-server", "wss://b.example/ws")
		if _, err := resolveLinkArg(fs, server, "https://b.example/r#"+testLinkCode); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("explicit flag matching is fine", func(t *testing.T) {
		serverFromBuildDefault = true
		fs, server := newLinkFlags(t, "-server", "https://B.example")
		if _, err := resolveLinkArg(fs, server, "https://b.example/r#"+testLinkCode); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("env or config conflicts", func(t *testing.T) {
		serverFromBuildDefault = false
		fs, server := newLinkFlags(t)
		if _, err := resolveLinkArg(fs, server, "https://b.example/r#"+testLinkCode); err == nil {
			t.Fatal("want conflict")
		}
	})
	t.Run("invalid link", func(t *testing.T) {
		fs, server := newLinkFlags(t)
		if _, err := resolveLinkArg(fs, server, "https://b.example/x#"+testLinkCode); err == nil {
			t.Fatal("want error")
		}
	})
}
