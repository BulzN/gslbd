package config

import (
	_ "embed"
	"fmt"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
	cueerrors "cuelang.org/go/cue/errors"
	cueyaml "cuelang.org/go/encoding/yaml"
)

//go:embed schema.cue
var schemaSource string

// Each load gets its own CUE context and drops it afterwards: a context
// keeps every value it ever evaluated, and a long-lived one would pin the
// whole evaluated configuration in memory for the life of the process.
func configSchema(ctx *cue.Context) (cue.Value, error) {
	v := ctx.CompileString(schemaSource, cue.Filename("schema.cue"))
	if err := v.Err(); err != nil {
		return cue.Value{}, fmt.Errorf("embedded schema: %w", err)
	}
	return v.LookupPath(cue.ParsePath("#Config")), nil
}

// checkSchema validates data against #Config, requiring every value to be
// concrete. Errors carry file:line:column positions.
func checkSchema(ctx *cue.Context, data cue.Value) error {
	s, err := configSchema(ctx)
	if err != nil {
		return err
	}
	if err := data.Err(); err != nil {
		return fmt.Errorf("schema: %s", cueerrors.Details(err, nil))
	}
	if err := s.Unify(data).Validate(cue.Concrete(true)); err != nil {
		return fmt.Errorf("schema: %s", cueerrors.Details(err, nil))
	}
	return nil
}

// validateYAML checks a YAML document against the schema.
func validateYAML(filename string, raw []byte) error {
	f, err := cueyaml.Extract(filename, raw)
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	ctx := cuecontext.New()
	return checkSchema(ctx, ctx.BuildFile(f))
}

// cueToYAML evaluates a CUE configuration, validates it against the schema
// and exports it as YAML for the regular loader. Only the standard library
// can be imported; one file is one configuration.
func cueToYAML(filename string, src []byte) ([]byte, error) {
	ctx := cuecontext.New()
	v := ctx.CompileBytes(src, cue.Filename(filename))
	if err := checkSchema(ctx, v); err != nil {
		return nil, err
	}
	out, err := cueyaml.Encode(v)
	if err != nil {
		return nil, fmt.Errorf("export: %s", cueerrors.Details(err, nil))
	}
	return out, nil
}
