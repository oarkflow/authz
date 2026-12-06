package fabric

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
)

// HTTPDoer is the part of http.Client the http runtime needs.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// ---- process ----------------------------------------------------------------

type processRunner struct {
	spec PluginSpec
	path string
	dir  string
}

func newProcessRunner(spec PluginSpec, opts PluginOptions) (*processRunner, error) {
	path := spec.Command
	if strings.ContainsAny(path, `/\`) && !filepath.IsAbs(path) {
		p, err := confine(opts.Dir, path)
		if err != nil {
			return nil, err
		}
		path = p
	} else if !filepath.IsAbs(path) {
		p, err := exec.LookPath(path)
		if err != nil {
			return nil, err
		}
		path = p
	}
	// the program runs with the plugin directory as its working directory, so
	// a relative path must be made absolute first
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir := opts.Dir
	if dir != "" {
		if dir, err = filepath.Abs(dir); err != nil {
			return nil, err
		}
	}
	return &processRunner{spec: spec, path: abs, dir: dir}, nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
	hit bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		l.hit = true
		p = p[:max(0, l.max-l.buf.Len())]
	}
	l.buf.Write(p)
	return len(p), nil
}

func (r *processRunner) call(ctx context.Context, input []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, r.path, r.spec.Args...)
	cmd.Dir = r.dir
	cmd.Env = []string{"FABRIC_PLUGIN=1"} // nothing of the host's environment leaks in
	cmd.Stdin = bytes.NewReader(input)
	out := &limitedBuffer{max: maxPluginOutput + 1}
	errOut := &limitedBuffer{max: 512}
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("timed out after %s", r.spec.Timeout)
		}
		msg := strings.TrimSpace(errOut.buf.String())
		if msg != "" {
			return nil, fmt.Errorf("%v (stderr: %s)", err, msg)
		}
		return nil, err
	}
	if out.hit {
		return nil, fmt.Errorf("the answer is larger than 1 MiB")
	}
	return out.buf.Bytes(), nil
}

// ---- http -------------------------------------------------------------------

type httpRunner struct {
	spec   PluginSpec
	url    string
	client HTTPDoer
}

func newHTTPRunner(spec PluginSpec, opts PluginOptions) (*httpRunner, error) {
	u, err := url.Parse(spec.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("`url` must be an http or https address, got %q", spec.URL)
	}
	if len(spec.AllowHosts) == 0 {
		return nil, fmt.Errorf("an http plugin must list the hosts it may call in `allow_hosts`")
	}
	ok := false
	for _, h := range spec.AllowHosts {
		if strings.EqualFold(h, u.Host) || strings.EqualFold(h, u.Hostname()) {
			ok = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("the url's host %q is not in allow_hosts", u.Host)
	}
	client := opts.HTTP
	if client == nil {
		client = &http.Client{
			// a redirect could leave the allowed hosts
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &httpRunner{spec: spec, url: spec.URL, client: client}, nil
}

func (r *httpRunner) call(ctx context.Context, input []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(input))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Accept", "text/plain")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the service answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPluginOutput+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPluginOutput {
		return nil, fmt.Errorf("the answer is larger than 1 MiB")
	}
	return body, nil
}
