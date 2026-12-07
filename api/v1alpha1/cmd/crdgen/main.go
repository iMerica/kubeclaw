// Command crdgen deterministically generates DeepCopy methods and the
// Kubernetes apiextensions.k8s.io/v1 CustomResourceDefinition manifest for
// kubeclaw.ai/v1alpha1 from Go AST and kubebuilder markers.
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type structDef struct {
	Name      string
	Doc       string
	Markers   []string
	Fields    []fieldDef
	IsRoot    bool
	PrintCols []printColumn
}

type fieldDef struct {
	GoName    string
	JSONName  string
	Inline    bool
	OmitEmpty bool
	TypeExpr  ast.Expr
	Doc       string
	Markers   []string
}

type aliasDef struct {
	Name    string
	Base    string
	Doc     string
	Markers []string
}

type printColumn struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	JSONPath string `yaml:"jsonPath"`
}

func main() {
	apiDir := "."
	crdDir := filepath.Join("..", "..", "config", "crd", "bases")
	deepcopyOut := "zz_generated.deepcopy.go"

	structs, aliases, err := parsePackage(apiDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crdgen: parse failed: %v\n", err)
		os.Exit(1)
	}

	dcBytes, err := generateDeepCopy(structs, aliases)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crdgen: deepcopy generation failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(deepcopyOut, dcBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "crdgen: write %s: %v\n", deepcopyOut, err)
		os.Exit(1)
	}

	for _, resource := range []struct{ kind, plural, short string }{{"OpenClaw", "openclaws", "oc"}, {"KubeClawWorkload", "kubeclawworkloads", "kcw"}} {
		crdOut := filepath.Join(crdDir, "kubeclaw.ai_"+resource.plural+".yaml")
		crdBytes, err := generateCRD(structs, aliases, resource.kind, resource.plural, resource.short)
		if err != nil {
			fmt.Fprintf(os.Stderr, "crdgen: crd generation failed: %v\n", err)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(crdOut), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "crdgen: mkdir %s: %v\n", filepath.Dir(crdOut), err)
			os.Exit(1)
		}
		if err := os.WriteFile(crdOut, crdBytes, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "crdgen: write %s: %v\n", crdOut, err)
			os.Exit(1)
		}
	}
}

func parsePackage(dir string) (map[string]*structDef, map[string]*aliasDef, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var goFiles []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "zz_generated.deepcopy.go" {
			continue
		}
		goFiles = append(goFiles, filepath.Join(dir, name))
	}
	sort.Strings(goFiles)

	fset := token.NewFileSet()
	structs := make(map[string]*structDef)
	aliases := make(map[string]*aliasDef)

	for _, path := range goFiles {
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return nil, nil, fmt.Errorf("parse %s: %w", path, err)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				docGroup := ts.Doc
				if docGroup == nil {
					docGroup = gd.Doc
				}
				docText, markers := splitDocAndMarkers(docGroup)
				switch t := ts.Type.(type) {
				case *ast.StructType:
					sd := &structDef{
						Name:    ts.Name.Name,
						Doc:     docText,
						Markers: markers,
					}
					for _, m := range markers {
						if m == "+kubebuilder:object:root=true" {
							sd.IsRoot = true
						}
						if strings.HasPrefix(m, "+kubebuilder:printcolumn:") {
							if col, ok := parsePrintColumn(m); ok {
								sd.PrintCols = append(sd.PrintCols, col)
							}
						}
					}
					for _, fl := range t.Fields.List {
						fDoc, fMarkers := splitDocAndMarkers(fl.Doc)
						var tagStr string
						if fl.Tag != nil {
							tagStr, _ = strconv.Unquote(fl.Tag.Value)
						}
						jsonTag := reflect.StructTag(tagStr).Get("json")
						jsonName, omitEmpty, inline := parseJSONTag(jsonTag)
						if len(fl.Names) == 0 {
							// Embedded field
							goName := exprBaseName(fl.Type)
							if jsonName == "" && !inline {
								jsonName = goName
							}
							sd.Fields = append(sd.Fields, fieldDef{
								GoName:    goName,
								JSONName:  jsonName,
								Inline:    inline,
								OmitEmpty: omitEmpty,
								TypeExpr:  fl.Type,
								Doc:       fDoc,
								Markers:   fMarkers,
							})
							continue
						}
						for _, ident := range fl.Names {
							if !ident.IsExported() {
								continue
							}
							jn := jsonName
							if jn == "" {
								jn = ident.Name
							}
							sd.Fields = append(sd.Fields, fieldDef{
								GoName:    ident.Name,
								JSONName:  jn,
								Inline:    inline,
								OmitEmpty: omitEmpty,
								TypeExpr:  fl.Type,
								Doc:       fDoc,
								Markers:   fMarkers,
							})
						}
					}
					structs[sd.Name] = sd
				case *ast.Ident:
					aliases[ts.Name.Name] = &aliasDef{
						Name:    ts.Name.Name,
						Base:    t.Name,
						Doc:     docText,
						Markers: markers,
					}
				}
			}
		}
	}
	return structs, aliases, nil
}

func splitDocAndMarkers(cg *ast.CommentGroup) (string, []string) {
	if cg == nil {
		return "", nil
	}
	var docs []string
	var markers []string
	for _, line := range strings.Split(cg.Text(), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "+") {
			markers = append(markers, trimmed)
		} else {
			docs = append(docs, trimmed)
		}
	}
	return strings.Join(docs, " "), markers
}

func parseJSONTag(tag string) (name string, omitEmpty bool, inline bool) {
	if tag == "" {
		return "", false, false
	}
	parts := strings.Split(tag, ",")
	name = parts[0]
	for _, p := range parts[1:] {
		switch p {
		case "omitempty":
			omitEmpty = true
		case "inline":
			inline = true
		}
	}
	return name, omitEmpty, inline
}

func parsePrintColumn(marker string) (printColumn, bool) {
	rest := strings.TrimPrefix(marker, "+kubebuilder:printcolumn:")
	var col printColumn
	for _, part := range strings.Split(rest, ",") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.Trim(strings.TrimSpace(kv[1]), "\"`")
		switch k {
		case "name":
			col.Name = v
		case "type":
			col.Type = v
		case "JSONPath":
			col.JSONPath = v
		}
	}
	return col, col.Name != "" && col.Type != "" && col.JSONPath != ""
}

func exprBaseName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.StarExpr:
		return exprBaseName(e.X)
	default:
		return ""
	}
}

func exprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(e.X)
	case *ast.ArrayType:
		return "[]" + exprString(e.Elt)
	case *ast.MapType:
		return "map[" + exprString(e.Key) + "]" + exprString(e.Value)
	default:
		return ""
	}
}

func isPrimitive(name string, aliases map[string]*aliasDef) bool {
	switch name {
	case "string", "bool", "int", "int32", "int64", "uint32", "uint64", "float64", "byte":
		return true
	}
	if a, ok := aliases[name]; ok {
		return isPrimitive(a.Base, aliases)
	}
	return false
}

func generateDeepCopy(structs map[string]*structDef, aliases map[string]*aliasDef) ([]byte, error) {
	names := make([]string, 0, len(structs))
	for k := range structs {
		names = append(names, k)
	}
	sort.Strings(names)

	var body bytes.Buffer
	for _, name := range names {
		sd := structs[name]
		fmt.Fprintf(&body, "// DeepCopyInto copies the receiver, writing into out. in must be non-nil.\n")
		fmt.Fprintf(&body, "func (in *%s) DeepCopyInto(out *%s) {\n", sd.Name, sd.Name)
		fmt.Fprintf(&body, "\t*out = *in\n")
		for _, fl := range sd.Fields {
			writeFieldDeepCopy(&body, fl, structs, aliases)
		}
		fmt.Fprintf(&body, "}\n\n")

		fmt.Fprintf(&body, "// DeepCopy copies the receiver, creating a new %s.\n", sd.Name)
		fmt.Fprintf(&body, "func (in *%s) DeepCopy() *%s {\n", sd.Name, sd.Name)
		fmt.Fprintf(&body, "\tif in == nil {\n\t\treturn nil\n\t}\n")
		fmt.Fprintf(&body, "\tout := new(%s)\n", sd.Name)
		fmt.Fprintf(&body, "\tin.DeepCopyInto(out)\n")
		fmt.Fprintf(&body, "\treturn out\n")
		fmt.Fprintf(&body, "}\n\n")

		if sd.IsRoot {
			fmt.Fprintf(&body, "// DeepCopyObject copies the receiver, creating a new runtime.Object.\n")
			fmt.Fprintf(&body, "func (in *%s) DeepCopyObject() runtime.Object {\n", sd.Name)
			fmt.Fprintf(&body, "\tif c := in.DeepCopy(); c != nil {\n\t\treturn c\n\t}\n")
			fmt.Fprintf(&body, "\treturn nil\n")
			fmt.Fprintf(&body, "}\n\n")
		}
	}

	var buf bytes.Buffer
	buf.WriteString("// Code generated by api/v1alpha1/cmd/crdgen. DO NOT EDIT.\n\n")
	buf.WriteString("package v1alpha1\n\n")
	buf.WriteString("import (\n")
	if bytes.Contains(body.Bytes(), []byte("resource.")) {
		buf.WriteString("\t\"k8s.io/apimachinery/pkg/api/resource\"\n")
	}
	if bytes.Contains(body.Bytes(), []byte("metav1.")) {
		buf.WriteString("\tmetav1 \"k8s.io/apimachinery/pkg/apis/meta/v1\"\n")
	}
	buf.WriteString("\t\"k8s.io/apimachinery/pkg/runtime\"\n")
	buf.WriteString(")\n\n")
	buf.Write(body.Bytes())

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format deepcopy: %w\n%s", err, buf.String())
	}
	return formatted, nil
}

func writeFieldDeepCopy(buf *bytes.Buffer, fl fieldDef, structs map[string]*structDef, aliases map[string]*aliasDef) {
	fn := fl.GoName
	switch t := fl.TypeExpr.(type) {
	case *ast.Ident:
		if _, ok := structs[t.Name]; ok {
			fmt.Fprintf(buf, "\tin.%s.DeepCopyInto(&out.%s)\n", fn, fn)
		}
	case *ast.SelectorExpr:
		full := exprString(t)
		switch full {
		case "metav1.TypeMeta":
			// value copy via *out = *in is sufficient
		case "metav1.ObjectMeta", "metav1.ListMeta", "metav1.Time", "metav1.Condition":
			fmt.Fprintf(buf, "\tin.%s.DeepCopyInto(&out.%s)\n", fn, fn)
		case "resource.Quantity":
			fmt.Fprintf(buf, "\tout.%s = in.%s.DeepCopy()\n", fn, fn)
		}
	case *ast.StarExpr:
		elemStr := exprString(t.X)
		fmt.Fprintf(buf, "\tif in.%s != nil {\n", fn)
		fmt.Fprintf(buf, "\t\tin, out := &in.%s, &out.%s\n", fn, fn)
		if isPrimitive(elemStr, aliases) {
			fmt.Fprintf(buf, "\t\t*out = new(%s)\n", elemStr)
			fmt.Fprintf(buf, "\t\t**out = **in\n")
		} else if elemStr == "resource.Quantity" {
			fmt.Fprintf(buf, "\t\tq := (*in).DeepCopy()\n")
			fmt.Fprintf(buf, "\t\t*out = &q\n")
		} else {
			fmt.Fprintf(buf, "\t\t*out = new(%s)\n", elemStr)
			fmt.Fprintf(buf, "\t\t(*in).DeepCopyInto(*out)\n")
		}
		fmt.Fprintf(buf, "\t}\n")
	case *ast.ArrayType:
		elemStr := exprString(t.Elt)
		fmt.Fprintf(buf, "\tif in.%s != nil {\n", fn)
		fmt.Fprintf(buf, "\t\tin, out := &in.%s, &out.%s\n", fn, fn)
		fmt.Fprintf(buf, "\t\t*out = make([]%s, len(*in))\n", elemStr)
		if isPrimitive(elemStr, aliases) {
			fmt.Fprintf(buf, "\t\tcopy(*out, *in)\n")
		} else {
			fmt.Fprintf(buf, "\t\tfor i := range *in {\n")
			fmt.Fprintf(buf, "\t\t\t(*in)[i].DeepCopyInto(&(*out)[i])\n")
			fmt.Fprintf(buf, "\t\t}\n")
		}
		fmt.Fprintf(buf, "\t}\n")
	case *ast.MapType:
		keyStr := exprString(t.Key)
		valStr := exprString(t.Value)
		fmt.Fprintf(buf, "\tif in.%s != nil {\n", fn)
		fmt.Fprintf(buf, "\t\tin, out := &in.%s, &out.%s\n", fn, fn)
		fmt.Fprintf(buf, "\t\t*out = make(map[%s]%s, len(*in))\n", keyStr, valStr)
		if isPrimitive(valStr, aliases) {
			fmt.Fprintf(buf, "\t\tfor key, val := range *in {\n")
			fmt.Fprintf(buf, "\t\t\t(*out)[key] = val\n")
			fmt.Fprintf(buf, "\t\t}\n")
		} else {
			fmt.Fprintf(buf, "\t\tfor key, val := range *in {\n")
			fmt.Fprintf(buf, "\t\t\tvar outVal %s\n", valStr)
			fmt.Fprintf(buf, "\t\t\tval.DeepCopyInto(&outVal)\n")
			fmt.Fprintf(buf, "\t\t\t(*out)[key] = outVal\n")
			fmt.Fprintf(buf, "\t\t}\n")
		}
		fmt.Fprintf(buf, "\t}\n")
	}
}

func generateCRD(structs map[string]*structDef, aliases map[string]*aliasDef, kind, plural, short string) ([]byte, error) {
	oc, ok := structs["OpenClaw"]
	if !ok {
		return nil, fmt.Errorf("OpenClaw struct not found")
	}

	rootSchema := buildStructSchema(oc, structs, aliases)
	rootSchema["description"] = oc.Doc

	crd := map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata": map[string]any{
			"name": plural + ".kubeclaw.ai",
		},
		"spec": map[string]any{
			"group": "kubeclaw.ai",
			"names": map[string]any{
				"categories": []string{"kubeclaw"},
				"kind":       kind,
				"listKind":   kind + "List",
				"plural":     plural,
				"shortNames": []string{short},
				"singular":   strings.ToLower(kind),
			},
			"scope": "Namespaced",
			"versions": []map[string]any{
				{
					"additionalPrinterColumns": oc.PrintCols,
					"name":                     "v1alpha1",
					"schema": map[string]any{
						"openAPIV3Schema": rootSchema,
					},
					"served":  true,
					"storage": true,
					"subresources": map[string]any{
						"status": map[string]any{},
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	buf.WriteString("# Code generated by api/v1alpha1/cmd/crdgen. DO NOT EDIT.\n")
	buf.WriteString("---\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(crd); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildStructSchema(sd *structDef, structs map[string]*structDef, aliases map[string]*aliasDef) map[string]any {
	props := make(map[string]any)
	var required []string

	for _, fl := range sd.Fields {
		if fl.JSONName == "-" {
			continue
		}
		fullType := exprString(fl.TypeExpr)
		if fl.Inline && fullType == "metav1.TypeMeta" {
			props["apiVersion"] = map[string]any{"type": "string", "description": "APIVersion defines the versioned schema of this representation of an object."}
			props["kind"] = map[string]any{"type": "string", "description": "Kind is a string value representing the REST resource this object represents."}
			continue
		}
		if fullType == "metav1.ObjectMeta" {
			props["metadata"] = map[string]any{"type": "object"}
			continue
		}

		schema := buildTypeSchema(fl.TypeExpr, structs, aliases)
		if fl.Doc != "" {
			schema["description"] = fl.Doc
		}
		isReq := applyMarkers(schema, fl.Markers)
		if isReq || (!fl.OmitEmpty && !hasMarker(fl.Markers, "+optional")) {
			required = append(required, fl.JSONName)
		}
		props[fl.JSONName] = schema
	}

	out := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		sort.Strings(required)
		out["required"] = required
	}
	return out
}

func buildTypeSchema(expr ast.Expr, structs map[string]*structDef, aliases map[string]*aliasDef) map[string]any {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return buildTypeSchema(t.X, structs, aliases)
	case *ast.Ident:
		if sd, ok := structs[t.Name]; ok {
			return buildStructSchema(sd, structs, aliases)
		}
		if ad, ok := aliases[t.Name]; ok {
			s := primitiveSchema(ad.Base)
			applyMarkers(s, ad.Markers)
			return s
		}
		return primitiveSchema(t.Name)
	case *ast.SelectorExpr:
		full := exprString(t)
		switch full {
		case "metav1.Condition":
			return conditionSchema()
		case "metav1.Time":
			return map[string]any{"type": "string", "format": "date-time"}
		case "resource.Quantity":
			return map[string]any{"x-kubernetes-int-or-string": true}
		default:
			return map[string]any{"type": "object"}
		}
	case *ast.ArrayType:
		return map[string]any{
			"type":  "array",
			"items": buildTypeSchema(t.Elt, structs, aliases),
		}
	case *ast.MapType:
		return map[string]any{
			"type":                 "object",
			"additionalProperties": buildTypeSchema(t.Value, structs, aliases),
		}
	default:
		return map[string]any{"type": "object"}
	}
}

func primitiveSchema(name string) map[string]any {
	switch name {
	case "string":
		return map[string]any{"type": "string"}
	case "bool":
		return map[string]any{"type": "boolean"}
	case "int", "int32":
		return map[string]any{"type": "integer", "format": "int32"}
	case "int64":
		return map[string]any{"type": "integer", "format": "int64"}
	case "float64":
		return map[string]any{"type": "number"}
	default:
		return map[string]any{"type": "string"}
	}
}

func conditionSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"lastTransitionTime", "message", "reason", "status", "type"},
		"properties": map[string]any{
			"lastTransitionTime": map[string]any{"type": "string", "format": "date-time"},
			"message":            map[string]any{"type": "string", "maxLength": 32768},
			"observedGeneration": map[string]any{"type": "integer", "format": "int64", "minimum": 0},
			"reason":             map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
			"status":             map[string]any{"type": "string", "enum": []string{"True", "False", "Unknown"}},
			"type":               map[string]any{"type": "string", "maxLength": 316},
		},
	}
}

func hasMarker(markers []string, prefix string) bool {
	for _, m := range markers {
		if m == prefix || strings.HasPrefix(m, prefix+"=") || strings.HasPrefix(m, prefix+":") {
			return true
		}
	}
	return false
}

func applyMarkers(schema map[string]any, markers []string) (required bool) {
	for _, m := range markers {
		switch {
		case m == "+kubebuilder:validation:Required":
			required = true
		case strings.HasPrefix(m, "+kubebuilder:validation:Enum="):
			raw := strings.TrimPrefix(m, "+kubebuilder:validation:Enum=")
			vals := strings.Split(raw, ";")
			enumVals := make([]any, 0, len(vals))
			for _, v := range vals {
				enumVals = append(enumVals, strings.Trim(v, "\""))
			}
			schema["enum"] = enumVals
		case strings.HasPrefix(m, "+kubebuilder:validation:Minimum="):
			if n, err := strconv.Atoi(strings.TrimPrefix(m, "+kubebuilder:validation:Minimum=")); err == nil {
				schema["minimum"] = n
			}
		case strings.HasPrefix(m, "+kubebuilder:validation:Maximum="):
			if n, err := strconv.Atoi(strings.TrimPrefix(m, "+kubebuilder:validation:Maximum=")); err == nil {
				schema["maximum"] = n
			}
		case strings.HasPrefix(m, "+kubebuilder:validation:MinLength="):
			if n, err := strconv.Atoi(strings.TrimPrefix(m, "+kubebuilder:validation:MinLength=")); err == nil {
				schema["minLength"] = n
			}
		case strings.HasPrefix(m, "+kubebuilder:validation:MaxLength="):
			if n, err := strconv.Atoi(strings.TrimPrefix(m, "+kubebuilder:validation:MaxLength=")); err == nil {
				schema["maxLength"] = n
			}
		case strings.HasPrefix(m, "+kubebuilder:validation:MinItems="):
			if n, err := strconv.Atoi(strings.TrimPrefix(m, "+kubebuilder:validation:MinItems=")); err == nil {
				schema["minItems"] = n
			}
		case strings.HasPrefix(m, "+kubebuilder:validation:Pattern="):
			pat := strings.TrimPrefix(m, "+kubebuilder:validation:Pattern=")
			pat = strings.Trim(pat, "\"`")
			schema["pattern"] = pat
		case strings.HasPrefix(m, "+kubebuilder:default="):
			raw := strings.Trim(strings.TrimPrefix(m, "+kubebuilder:default="), "\"")
			switch schema["type"] {
			case "boolean":
				if b, err := strconv.ParseBool(raw); err == nil {
					schema["default"] = b
				}
			case "integer":
				if n, err := strconv.Atoi(raw); err == nil {
					schema["default"] = n
				}
			default:
				schema["default"] = raw
			}
		}
	}
	return required
}
