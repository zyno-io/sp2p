// SPDX-License-Identifier: MIT

package appcore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Canceling on either side must reach the other side as a cancel, not as a
// dropped connection.
func TestCancelReachesThePeer(t *testing.T) {
	for _, c := range []struct {
		transport string
		parallel  int64
	}{{"tcp", 1}, {"tcp", 0}, {"webrtc", 1}, {"webrtc", 0}} {
		for _, who := range []string{"sender", "receiver"} {
			t.Run(fmt.Sprintf("%s/parallel %d/%s", c.transport, c.parallel, who), func(t *testing.T) {
				s := startServer(t)
				opts := func() *Options {
					o := s.options()
					o.transport, o.Parallel = c.transport, c.parallel
					return o
				}
				src := t.TempDir()
				// Sparse, and too large to finish before the cancel.
				f, err := os.Create(filepath.Join(src, "big.bin"))
				if err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(f.Truncate(8<<30), f.Close()); err != nil {
					t.Fatal(err)
				}
				req := NewSendRequest()
				req.AddPath(f.Name())
				srec, rrec := newRecorder(t), newRecorder(t)
				st, err := StartSend(opts(), req, srec)
				if err != nil {
					t.Fatal(err)
				}
				defer st.Cancel()
				link, err := ParseLink(srec.waitLink(t), "")
				if err != nil {
					t.Fatal(err)
				}
				rreq := outDirReq(t.TempDir())
				if p, err := fetchPreviewEventually(s, link); err == nil {
					rreq.SetApprovedPreview(p)
				}
				rt, err := StartReceive(opts(), link, rreq, rrec)
				if err != nil {
					t.Fatal(err)
				}
				defer rt.Cancel()
				deadline := time.Now().Add(30 * time.Second)
				for srec.progress.Load() == 0 || rrec.progress.Load() == 0 {
					if time.Now().After(deadline) || st.Done() || rt.Done() {
						t.Fatalf("never got going: %v / %v", srec.names(), rrec.names())
					}
					time.Sleep(time.Millisecond)
				}
				local, remote := st, rt
				if who == "receiver" {
					local, remote = rt, st
				}
				start := time.Now()
				local.Cancel()
				if code := ErrorCode(waitTransfer(t, local)); code != "cancelled" {
					t.Errorf("local code = %q", code)
				}
				err = waitTransfer(t, remote)
				if code := ErrorCode(err); code != "peer_cancelled" {
					t.Errorf("remote code = %q (%v: %s)", code, err, ErrorDetail(err))
				}
				t.Logf("both ended after %v", time.Since(start))
			})
		}
	}
}

// A failure on the receiving side is the other side's problem to the sender,
// not a disconnect or an unknown error.
func TestReceiverFailureReachesTheSender(t *testing.T) {
	s := startServer(t)
	src := t.TempDir()
	randomFile(t, src, "a.bin", 4<<20)
	req := NewSendRequest()
	req.AddPath(filepath.Join(src, "a.bin"))
	st, _, link := startSend(t, s, req)
	notADir := filepath.Join(src, "a.bin")
	rt, _ := receive(t, s, link, outDirReq(filepath.Join(notADir, "x")))
	if code := ErrorCode(waitTransfer(t, rt)); code != CodeStorage {
		t.Errorf("receiver code = %q", code)
	}
	if err := waitTransfer(t, st); ErrorCode(err) != CodePeerFailed {
		t.Errorf("sender code = %q (%s)", ErrorCode(err), ErrorDetail(err))
	}
}
