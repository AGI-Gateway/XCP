package main

// HTTP/3, for agents (XCP_QUIC_PORT). A call that arrives by QUIC goes through the same
// handlers as one that arrives by TCP: the same mandates, budgets, retry keys and journal.
// What differs is how it gets here, and that is what this file is strict about.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// quicIdle ends a connection on which nothing is asked, as over TCP. A variable for the tests.
var quicIdle = 75 * time.Second

var errFull = errors.New("no room")

type quicDoor struct {
	udp   net.PacketConn
	trans *quic.Transport
	list  *quic.Listener
	http  *http3.Server
	busy  sync.WaitGroup
}

func listenQUIC(addr string, cert tls.Certificate, pool *x509.CertPool, h http.Handler) (*quicDoor, error) {
	d := &quicDoor{}
	var e error
	if d.udp, e = net.ListenPacket("udp", addr); e != nil {
		return nil, e
	}
	sec := func(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }
	d.trans = &quic.Transport{
		Conn: d.udp,
		// Anyone can write any sender on a UDP packet. Nothing is remembered about an address,
		// and no key exchange is paid for, until it has answered (RFC 9000, 8.1.2). This also
		// makes the limit for each address mean something. It costs one round trip, the first
		// time only: a client that comes back has a token.
		VerifySourceAddress: func(net.Addr) bool { return true },
		ConnContext: func(ctx context.Context, i *quic.ClientInfo) (context.Context, error) {
			from := addressOf(i.RemoteAddr.String())
			if !room.take(from) {
				return nil, errFull
			}
			context.AfterFunc(ctx, func() { room.give(from) })
			return ctx, nil
		},
	}
	// Listen, and not ListenEarly: a connection is ours only once its handshake is finished and
	// its certificate checked. There is no early data. It can be recorded and sent again, and a
	// call must not be. Without session tickets a client cannot even try, and shows that it
	// holds its key each time.
	d.list, e = d.trans.Listen(http3.ConfigureTLSConfig(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		CurvePreferences: agreements(), SessionTicketsDisabled: true,
	}), &quic.Config{
		Versions:             []quic.Version{quic.Version1, quic.Version2},
		Allow0RTT:            false,
		HandshakeIdleTimeout: sec(conf.HeaderTimeout),
		MaxIdleTimeout:       quicIdle,
		KeepAlivePeriod:      quicIdle / 4, // or a long call would lose its connection
		MaxIncomingStreams:   100,          // the least RFC 9114 recommends
	})
	if e != nil {
		d.udp.Close()
		return nil, e
	}
	d.http = &http3.Server{
		MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: sec(conf.HeaderTimeout), IdleTimeout: quicIdle,
		ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, &connInfo{})
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			d.busy.Add(1)
			defer d.busy.Done()
			// Over TCP each call in progress needs a connection of its own. Here a hundred fit
			// in one, so each counts as one, or the limits would be a hundred times looser.
			from := addressOf(r.RemoteAddr)
			if !room.take(from) {
				w.Header().Set("Retry-After", "1")
				sendJSON(w, 503, []byte(`{"error":"XCP: too many connections; the call was not made"}`))
				return
			}
			defer room.give(from)
			c := http.NewResponseController(w)
			c.SetReadDeadline(time.Now().Add(sec(conf.BodyTimeout)))
			c.SetWriteDeadline(time.Now().Add(sec(conf.BodyTimeout) + 6*time.Minute))
			h.ServeHTTP(w, r)
		}),
	}
	go d.http.ServeListener(d.list)
	return d, nil
}

// stop lets calls in progress finish. Clients are told to go, and those that hang up are not
// waited for.
func (d *quicDoor) stop(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	told, idle := make(chan struct{}), make(chan struct{})
	go func() { d.http.Shutdown(ctx); close(told) }()
	go func() {
		time.Sleep(200 * time.Millisecond) // for what was already on its way
		d.busy.Wait()
		// An answer that has been written has not arrived yet, and may have to be sent again.
		// With TCP the kernel sees to that after we are gone. Here it is us.
		time.Sleep(2 * time.Second)
		close(idle)
	}()
	select {
	case <-told:
	case <-idle:
	case <-ctx.Done():
	}
	cancel()
	<-told
	d.trans.Close()
	d.udp.Close()
}
