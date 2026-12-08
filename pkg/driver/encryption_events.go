// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/piraeusdatastore/linstor-csi/pkg/linstor"
	"github.com/piraeusdatastore/linstor-csi/pkg/volume"
)

// Event reasons on the claim of a tenant-key volume. They name the node and
// the key ID, never key material.
const (
	EventTenantKeyVolumeOpened = "TenantKeyVolumeOpened"
	EventTenantKeyVolumeClosed = "TenantKeyVolumeClosed"
)

const eventTimeout = 5 * time.Second

// tenantKeyEvent records an event on the claim the volume is bound to. It is
// best effort: without a Kubernetes client, a PV or the RBAC to write events
// the event is only logged, and staging goes on.
func (d *Driver) tenantKeyEvent(ctx context.Context, volID volume.ID, reason, message string) {
	log := d.log.WithField("volume", volID.String()).WithField("reason", reason)

	if d.encryption.kube == nil {
		log.Info(message)
		return
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), eventTimeout)
	defer cancel()

	pv, err := d.encryption.kube.CoreV1().PersistentVolumes().Get(ctx, volID.ResourceName, metav1.GetOptions{})
	if err != nil || pv.Spec.ClaimRef == nil {
		log.WithError(err).Info(message)
		return
	}

	claim := pv.Spec.ClaimRef
	now := metav1.NewTime(time.Now())
	ev := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s.%x", claim.Name, now.UnixNano()),
			Namespace: claim.Namespace,
		},
		InvolvedObject: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "PersistentVolumeClaim",
			Namespace:  claim.Namespace,
			Name:       claim.Name,
			UID:        claim.UID,
		},
		Reason:              reason,
		Message:             message,
		Type:                corev1.EventTypeNormal,
		Source:              corev1.EventSource{Component: linstor.DriverName, Host: d.nodeID},
		ReportingController: linstor.DriverName,
		ReportingInstance:   d.nodeID,
		FirstTimestamp:      now,
		LastTimestamp:       now,
		Count:               1,
	}

	if _, err := d.encryption.kube.CoreV1().Events(claim.Namespace).Create(ctx, ev, metav1.CreateOptions{}); err != nil {
		log.WithError(err).Info(message)
	}
}
