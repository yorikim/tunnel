package main

import (
	"flag"
	"slices"
	"testing"
)

func TestParseArgsAllowsFlagsAnywhere(t *testing.T) {
	for _, args := range [][]string{
		{"3000", "--name", "x"},
		{"--name", "x", "3000"},
	} {
		fs := flag.NewFlagSet("", flag.ContinueOnError)
		name := fs.String("name", "", "")
		rest, err := parseArgs(fs, args)
		if err != nil || *name != "x" || !slices.Equal(rest, []string{"3000"}) {
			t.Errorf("%v: rest = %v, name = %q, err = %v", args, rest, *name, err)
		}
	}
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"3000":             "localhost:3000",
		":3000":            "localhost:3000",
		"192.168.0.5:80":   "192.168.0.5:80",
		"[::1]:80":         "[::1]:80",
		"":                 "",
		"host":             "",
		"70000":            "",
		"http://localhost": "",
	} {
		got, err := parseTarget(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("parseTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
