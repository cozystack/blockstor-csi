// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// redactSecrets returns a copy of a CSI request with every "secrets" field
// replaced by its key names, for logging.
func redactSecrets(req any) any {
	m, ok := req.(proto.Message)
	if !ok {
		return req
	}

	r := m.ProtoReflect()

	f := r.Descriptor().Fields().ByName("secrets")
	if f == nil || !f.IsMap() || !r.Has(f) {
		return req
	}

	c := proto.Clone(m).ProtoReflect()
	redacted := c.NewField(f).Map()

	c.Get(f).Map().Range(func(k protoreflect.MapKey, _ protoreflect.Value) bool {
		redacted.Set(k, protoreflect.ValueOfString("***"))
		return true
	})
	c.Set(f, protoreflect.ValueOfMap(redacted))

	return c.Interface()
}
