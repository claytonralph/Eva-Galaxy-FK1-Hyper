package channel_test

import (
	"log"
	"net"
	"time"

	"vtmlabs.local/evachannel/channel"
)

// Example shows a responder and an initiator over FK-1 v0.3. Identity material
// (protected key, storage key, public pins) comes from eva-signerd provisioning.
func Example() {
	var server, client channel.FK1Endpoint // fill: signer executable, key paths, own and peer pins
	server.Profile, client.Profile = channel.P1, channel.P1

	// Responder: one Server per pinned peer identity; a fresh signer per session.
	srv := channel.NewServer(channel.ServerConfig{})
	ln, err := net.Listen("tcp", "127.0.0.1:7443")
	if err != nil {
		log.Fatal(err)
	}
	go server.Serve(ln, srv)
	go func() {
		ch := srv.Accept()
		for {
			m, err := ch.Recv()
			if err != nil {
				return
			}
			_ = m // in order, exactly once while both processes live
		}
	}()

	// Initiator: owns replacement; delivery proven by end-to-end ACKs only.
	cfg := channel.Config{ID: channel.NewChannelID(), Dial: client.Dialer("tcp", ln.Addr().String())}
	channel.P1.Apply(&cfg)
	ch, err := channel.Dial(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ch.Send([]byte("hello"))
	if err := ch.Flush(30 * time.Second); err != nil { // waits for the peer's ACK
		log.Print(err)
	}
	ch.Close()
}

// ExampleConfig_durable shows at-least-once delivery across process crashes:
// a durable Store on both sides and explicit commits after processing.
func ExampleConfig_durable() {
	st, err := channel.OpenFileStore("/var/lib/app/channel-42")
	if err != nil {
		log.Fatal(err)
	}
	cfg := channel.Config{ID: channel.ChannelID{42}, Store: st, ManualCommit: true}
	_ = cfg // set Dial, then channel.Dial(cfg): resumes unACKed messages after a crash
	// Receiver side: m, _ := ch.RecvContext(ctx); process(m); ch.Commit(m.Seq)
}
