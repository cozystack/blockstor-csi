// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"context"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/piraeusdatastore/linstor-csi/pkg/volume"
)

// NodeStageVolume https://github.com/container-storage-interface/spec/blob/v1.13.0/spec.md#nodestagevolume
//
// Only tenant-key volumes are staged: LUKS is opened above the DRBD device
// and NodePublishVolume mounts the mapper. Every other volume is published
// straight from its device, as before the driver advertised STAGE_UNSTAGE.
func (d *Driver) NodeStageVolume(ctx context.Context, req *csi.NodeStageVolumeRequest) (*csi.NodeStageVolumeResponse, error) {
	if req.GetVolumeId() == "" {
		return nil, missingAttr("NodeStageVolume", req.GetVolumeId(), "VolumeId")
	}

	if req.GetStagingTargetPath() == "" {
		return nil, missingAttr("NodeStageVolume", req.GetVolumeId(), "StagingTargetPath")
	}

	if req.GetVolumeCapability() == nil {
		return nil, missingAttr("NodeStageVolume", req.GetVolumeId(), "VolumeCapability")
	}

	if req.GetVolumeContext()[VolumeContextEncryption] != volume.EncryptionTenantKey {
		return &csi.NodeStageVolumeResponse{}, nil
	}

	return d.stageTenantKey(ctx, req)
}

// NodeUnstageVolume https://github.com/container-storage-interface/spec/blob/v1.13.0/spec.md#nodeunstagevolume
//
// The request carries no volume context, so the mapper is closed whenever one
// exists; for any other volume this is a no-op. Volumes published before the
// upgrade that added staging are unstaged here too, harmlessly.
func (d *Driver) NodeUnstageVolume(ctx context.Context, req *csi.NodeUnstageVolumeRequest) (*csi.NodeUnstageVolumeResponse, error) {
	if req.GetVolumeId() == "" {
		return nil, missingAttr("NodeUnstageVolume", req.GetVolumeId(), "VolumeId")
	}

	if req.GetStagingTargetPath() == "" {
		return nil, missingAttr("NodeUnstageVolume", req.GetVolumeId(), "StagingTargetPath")
	}

	volID, err := volume.ParseVolumeId(req.GetVolumeId())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "failed to parse volume id: %v", err)
	}

	if err := d.unstageTenantKey(ctx, volID); err != nil {
		return nil, err
	}

	return &csi.NodeUnstageVolumeResponse{}, nil
}
