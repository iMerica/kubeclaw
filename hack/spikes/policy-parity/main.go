package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

func main() {
	var (
		inputPath   string
		caseName    string
		targetFlag  string
		formatFlag  string
		sandboxName string
		atespace    string
		namespace   string
	)
	flag.StringVar(&inputPath, "input", "", "Path to backend-neutral policy YAML file")
	flag.StringVar(&caseName, "case", "", "Optional metadata.name to select from multi-document YAML")
	flag.StringVar(&targetFlag, "target", "portable", "Compilation target: sbx, substrate, or portable")
	flag.StringVar(&formatFlag, "format", "native", "Output format: native (commands for sbx, EgressPolicy YAML for substrate) or json")
	flag.StringVar(&sandboxName, "sandbox", "kubeclaw-w0p11-parity", "Docker Sandbox name for sbx compilation")
	flag.StringVar(&atespace, "atespace", "w0-p11-parity", "Agent Substrate atespace for substrate compilation")
	flag.StringVar(&namespace, "namespace", "", "Kubernetes Secret namespace (defaults to atespace)")
	flag.Parse()

	if inputPath == "" {
		fmt.Fprintln(os.Stderr, "error: --input is required")
		os.Exit(1)
	}

	raw, err := os.ReadFile(inputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading %s: %v\n", inputPath, err)
		os.Exit(1)
	}

	docs, err := ParsePolicies(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing %s: %v\n", inputPath, err)
		os.Exit(1)
	}

	doc, err := SelectPolicy(docs, caseName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error selecting policy: %v\n", err)
		os.Exit(1)
	}

	res, err := Compile(doc, Target(targetFlag), CompileOptions{
		SandboxName: sandboxName,
		Atespace:    atespace,
		Namespace:   namespace,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile failed (%s): %v\n", targetFlag, err)
		if errors.Is(err, ErrCapability) {
			os.Exit(2)
		}
		os.Exit(1)
	}

	switch formatFlag {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding json: %v\n", err)
			os.Exit(1)
		}
	case "native":
		if err := writeNative(res, Target(targetFlag)); err != nil {
			fmt.Fprintf(os.Stderr, "error writing output: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "error: unknown format %q (expected native or json)\n", formatFlag)
		os.Exit(1)
	}
}

func writeNative(res *CompiledResult, target Target) error {
	switch target {
	case TargetSBX:
		var lines []string
		lines = append(lines, res.SBX.NetworkCommands...)
		lines = append(lines, res.SBX.SecretCommands...)
		fmt.Println(strings.Join(lines, "\n"))
		return nil
	case TargetSubstrate:
		out, err := yaml.Marshal(res.Substrate.EgressPolicy)
		if err != nil {
			return err
		}
		fmt.Print(string(out))
		return nil
	case TargetPortable:
		out, err := yaml.Marshal(res)
		if err != nil {
			return err
		}
		fmt.Print(string(out))
		return nil
	default:
		return fmt.Errorf("unsupported target %q", target)
	}
}
