// SPDX-License-Identifier: MIT

package service

import (
	"errors"
	"fmt"

	"github.com/zyno-io/sp2p/appcore"
)

// parsedLink is what the service needs to know about a link. The code and the
// seed stay inside the appcore link.
type parsedLink interface {
	SessionID() string
	Host() string
	PostQuantum() bool
	IsDefaultServer(defaultServer string) bool
}

// handle is a running transfer (satisfied by *appcore.Transfer).
type handle interface {
	Cancel()
	AnswerRelay(allow bool)
	Approve(allow bool)
	Await() error
}

type sendParams struct {
	Paths []string
}

type receiveParams struct {
	OutputDir string
	MaxBytes  int64
	// Approved is the exact preview object the UI rendered; nil means none.
	Approved *appcore.Preview
}

// previewFetch is a cancellable preview fetch (satisfied by
// *appcore.PreviewFetch).
type previewFetch interface {
	Run() (*appcore.Preview, error)
	Cancel()
}

// core is the seam over appcore, so tests can use a deterministic fake.
type core interface {
	Parse(input, defaultServer string) (parsedLink, error)
	NewPreviewFetch(opts *appcore.Options, l parsedLink) (previewFetch, error)
	StartSend(opts *appcore.Options, p sendParams, ls appcore.Listener) (handle, error)
	StartReceive(opts *appcore.Options, l parsedLink, p receiveParams, ls appcore.Listener) (handle, error)
}

type realLink struct{ l *appcore.Link }

func (r realLink) SessionID() string { return r.l.SessionID() }
func (r realLink) Host() string      { return r.l.Host() }
func (r realLink) PostQuantum() bool { return r.l.PostQuantum() }
func (r realLink) IsDefaultServer(defaultServer string) bool {
	return r.l.IsDefaultServer(defaultServer)
}

type realCore struct{}

func (realCore) Parse(input, defaultServer string) (parsedLink, error) {
	l, err := appcore.ParseLink(input, defaultServer)
	if err != nil {
		return nil, err
	}
	return realLink{l: l}, nil
}

func (realCore) NewPreviewFetch(opts *appcore.Options, l parsedLink) (previewFetch, error) {
	rl, ok := l.(realLink)
	if !ok {
		return nil, fmt.Errorf("unexpected link type %T", l)
	}
	return appcore.NewPreviewFetch(opts, rl.l), nil
}

func (realCore) StartSend(opts *appcore.Options, p sendParams, ls appcore.Listener) (handle, error) {
	req := appcore.NewSendRequest()
	for _, path := range p.Paths {
		req.AddPath(path)
	}
	t, err := appcore.StartSend(opts, req, ls)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (realCore) StartReceive(opts *appcore.Options, l parsedLink, p receiveParams, ls appcore.Listener) (handle, error) {
	rl, ok := l.(realLink)
	if !ok {
		return nil, fmt.Errorf("unexpected link type %T", l)
	}
	req := appcore.NewReceiveRequest()
	req.OutputDir = p.OutputDir
	req.MaxBytes = p.MaxBytes
	if p.Approved != nil {
		req.SetApprovedPreview(p.Approved)
	}
	t, err := appcore.StartReceive(opts, rl.l, req, ls)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// errorCode returns the stable code for an error from appcore. Test fakes can
// return errors with a Code method instead.
func errorCode(err error) string {
	var c interface{ Code() string }
	if errors.As(err, &c) {
		return c.Code()
	}
	return appcore.ErrorCode(err)
}
