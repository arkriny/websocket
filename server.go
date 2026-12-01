// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package websocket

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Server represents a server of a WebSocket.
type Server struct {
	// Config is a WebSocket configuration for new WebSocket connection.
	Config

	// Handler handles a WebSocket connection.
	Handler

	// Handshake is an optional function in WebSocket handshake.
	// For example, you can check, or don't check Origin header.
	// Another example, you can select config.Protocol.
	Handshake func(*Config, *http.Request) error
}

// ServeHTTP implements the http.Handler interface for a WebSocket.
func (s Server) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	s.Version = ProtocolVersionHybi13
	if req.Method != http.MethodGet {
		http.Error(w, ErrBadRequestMethod.Error(), http.StatusMethodNotAllowed)
		return
	}
	// HTTP version can be safely ignored.

	if strings.ToLower(req.Header.Get("Upgrade")) != "websocket" ||
		!strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade") {
		http.Error(w, ErrNotWebSocket.Error(), http.StatusBadRequest)
		return
	}

	key := req.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, ErrChallengeResponse.Error(), http.StatusBadRequest)
		return
	}
	version := req.Header.Get("Sec-WebSocket-Version")
	switch version {
	case "13":
		s.Version = ProtocolVersionHybi13
	default:
		w.Header().Set("Sec-WebSocket-Version", SupportedProtocolVersion)
		http.Error(w, ErrBadWebSocketVersion.Error(), http.StatusBadRequest)
		return
	}
	var scheme string
	if req.TLS != nil {
		scheme = "wss"
	} else {
		scheme = "ws"
	}
	var err error
	s.Location, err = url.ParseRequestURI(scheme + "://" + req.Host + req.URL.RequestURI())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	protocol := strings.TrimSpace(req.Header.Get("Sec-WebSocket-Protocol"))
	if protocol != "" {
		for p := range strings.SplitSeq(protocol, ",") {
			s.Protocol = append(s.Protocol, strings.TrimSpace(p))
		}
	}
	accept := getNonceAccept([]byte(key))

	if s.Handshake != nil {
		err = s.Handshake(&s.Config, req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}

	if len(s.Protocol) > 0 {
		if len(s.Protocol) != 1 {
			// You need choose a Protocol in Handshake func in Server.
			http.Error(w, ErrBadWebSocketProtocol.Error(), http.StatusBadRequest)
			return
		}
	}

	h := w.Header()
	h["Upgrade"] = []string{"websocket"}
	h["Connection"] = []string{"Upgrade"}
	h["Sec-WebSocket-Accept"] = []string{string(accept)}
	if len(s.Protocol) > 0 {
		h["Sec-WebSocket-Protocol"] = []string{s.Protocol[0]}
	}
	// TODO(ukai): send Sec-WebSocket-Extensions.
	for k, values := range s.Header {
		if _, skip := handshakeHeader[k]; !skip {
			h[k] = append(h[k], values...)
		}
	}
	w.WriteHeader(http.StatusSwitchingProtocols)

	rwc, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		panic("Hijack failed: " + err.Error())
	}
	// The server should abort the WebSocket connection if it finds
	// the client did not send a handshake that matches with protocol
	// specification.
	defer rwc.Close()

	conn := newConn(&s.Config, buf, rwc, req)
	s.Handler(conn)
}

// Handler is a simple interface to a WebSocket browser client.
// It checks if Origin header is valid URL by default.
// You might want to verify websocket.Conn.Config().Origin in the func.
// If you use Server instead of Handler, you could call websocket.Origin and
// check the origin in your Handshake func. So, if you want to accept
// non-browser clients, which do not send an Origin header, set a
// Server.Handshake that does not check the origin.
type Handler func(*Conn)

func checkOrigin(config *Config, req *http.Request) (err error) {
	config.Origin, err = Origin(config, req)
	if err == nil && config.Origin == nil {
		return fmt.Errorf("null origin")
	}
	return err
}

// ServeHTTP implements the http.Handler interface for a WebSocket.
func (h Handler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	s := Server{Handler: h, Handshake: checkOrigin}
	s.ServeHTTP(w, req)
}
