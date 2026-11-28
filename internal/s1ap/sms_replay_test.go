// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"sync/atomic"

	smsservice "github.com/vectorcore/mme/internal/sms"
)

type lostMOAnswerTransport struct {
	requests chan *smsservice.MORequest
	calls    atomic.Int32
}

func (tr *lostMOAnswerTransport) SendMobileOriginatedSMS(_ context.Context, req *smsservice.MORequest) (*smsservice.MOResult, error) {
	tr.requests <- req
	if tr.calls.Add(1) == 1 {
		return nil, context.DeadlineExceeded
	}
	return &smsservice.MOResult{}, nil
}
