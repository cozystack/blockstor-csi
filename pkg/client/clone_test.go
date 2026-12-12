// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package client

import (
	"context"
	"errors"
	"testing"
	"time"

	lapi "github.com/LINBIT/golinstor/client"
	"github.com/LINBIT/golinstor/clonestatus"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/mock"

	"github.com/piraeusdatastore/linstor-csi/pkg/client/mocks"
	lc "github.com/piraeusdatastore/linstor-csi/pkg/linstor/highlevelclient"
	"github.com/piraeusdatastore/linstor-csi/pkg/volume"
)

func cloneClient(t *testing.T, statuses ...clonestatus.CloneStatus) *Linstor {
	t.Helper()

	rd := &mocks.ResourceDefinitionProvider{}
	rg := &mocks.ResourceGroupProvider{}

	rg.EXPECT().Get(mock.Anything, mock.Anything).Return(lapi.ResourceGroup{Name: "rg"}, nil).Maybe()
	rg.EXPECT().Modify(mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	for _, st := range statuses {
		rd.EXPECT().CloneStatus(mock.Anything, "src", "dst").Return(lapi.ResourceDefinitionCloneStatus{Status: st}, nil).Once()
	}

	return &Linstor{client: &lc.HighLevelClient{Client: &lapi.Client{ResourceDefinitions: rd, ResourceGroups: rg}}, log: logrus.WithField("test", t.Name())}
}

func TestCloneStopsWaiting(t *testing.T) {
	params, err := volume.NewParameters(map[string]string{"linstor.csi.linbit.com/resourceGroup": "rg"}, "Aux")
	if err != nil {
		t.Fatal(err)
	}

	vol := &volume.Info{ID: volume.ID{ResourceName: "dst"}}
	src := &volume.Info{ID: volume.ID{ResourceName: "src"}}

	t.Run("failed clone", func(t *testing.T) {
		cloneStatusInterval = time.Millisecond

		err := cloneClient(t, clonestatus.Cloning, clonestatus.Failed).Clone(context.Background(), vol, src, &params, nil)
		if !errors.Is(err, ErrCloneFailed) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("deadline", func(t *testing.T) {
		cloneStatusInterval = time.Hour

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()

		err := cloneClient(t, clonestatus.Cloning).Clone(ctx, vol, src, &params, nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
	})
}
