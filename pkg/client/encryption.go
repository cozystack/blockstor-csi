// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package client

import (
	"context"
	"fmt"

	lapi "github.com/LINBIT/golinstor/client"
)

// ResourceDefinitionProps returns the properties of a resource definition,
// read past any cache: the node plugin keeps the volume's encryption state
// there and must see its own last write.
func (s *Linstor) ResourceDefinitionProps(ctx context.Context, rdName string) (map[string]string, error) {
	rd, err := s.client.ResourceDefinitions.Get(ctx, rdName)
	if err != nil {
		return nil, fmt.Errorf("failed to read resource definition %s: %w", rdName, err)
	}

	if rd.Props == nil {
		return map[string]string{}, nil
	}

	return rd.Props, nil
}

// SetResourceDefinitionProps sets properties on a resource definition, leaving
// the others as they are.
func (s *Linstor) SetResourceDefinitionProps(ctx context.Context, rdName string, props map[string]string) error {
	err := s.client.ResourceDefinitions.Modify(ctx, rdName, lapi.GenericPropsModify{OverrideProps: props})
	if err != nil {
		return fmt.Errorf("failed to set properties on resource definition %s: %w", rdName, err)
	}

	return nil
}

// OtherNodesInUse reports whether a node other than node holds the resource
// open, as far as LINSTOR's (possibly cached) view tells.
func (s *Linstor) OtherNodesInUse(ctx context.Context, rdName, node string) (bool, error) {
	ress, err := s.client.Resources.GetAll(ctx, rdName)
	if err != nil {
		return false, fmt.Errorf("failed to list resources of %s: %w", rdName, err)
	}

	for i := range ress {
		r := &ress[i]
		if r.NodeName == node || r.State == nil || r.State.InUse == nil {
			continue
		}

		if *r.State.InUse {
			return true, nil
		}
	}

	return false, nil
}
