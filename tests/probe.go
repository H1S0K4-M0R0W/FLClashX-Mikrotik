package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	if len(os.Args) == 3 && os.Args[2] == "sniff" {
		tcp, e := net.Dial("tcp4", os.Args[1]+":80")
		must(e)
		defer tcp.Close()
		_, e = io.WriteString(tcp, "GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n")
		must(e)
		raw, e := net.Dial("tcp4", os.Args[1]+":443")
		must(e)
		defer raw.Close()
		go tls.Client(raw, &tls.Config{ServerName: "gemini.google.com"}).Handshake()
		udp, e := net.Dial("udp4", os.Args[1]+":443")
		must(e)
		defer udp.Close()
		initial, e := os.ReadFile("/tmp/initial")
		must(e)
		_, e = udp.Write(initial)
		must(e)
		time.Sleep(12 * time.Second)
		return
	}
	if len(os.Args) == 1 {
		for _, port := range []string{":80", ":443"} {
			l, e := net.Listen("tcp4", port)
			must(e)
			go func() {
				for {
					conn, e := l.Accept()
					must(e)
					go func() {
						defer conn.Close()
						conn.SetReadDeadline(time.Now().Add(15 * time.Second))
						io.Copy(io.Discard, conn)
					}()
				}
			}()
		}
		udp, e := net.ListenPacket("udp4", ":443")
		must(e)
		go func() {
			for {
				_, _, e := udp.ReadFrom(make([]byte, 2048))
				must(e)
			}
		}()
		l, e := net.Listen("tcp4", ":18081")
		must(e)
		u, e := net.ListenPacket("udp4", ":18081")
		must(e)
		go func() {
			for {
				c, e := l.Accept()
				must(e)
				go func() {
					defer c.Close()
					c.SetDeadline(time.Now().Add(5 * time.Second))
					b := make([]byte, 4)
					if _, e := io.ReadFull(c, b); e == nil {
						fmt.Fprintf(c, "%s %s", c.RemoteAddr(), b)
					}
				}()
			}
		}()
		for {
			b := make([]byte, 4)
			_, addr, e := u.ReadFrom(b)
			must(e)
			u.WriteTo([]byte(fmt.Sprintf("%s %s", addr, b)), addr)
		}
	}
	for _, proto := range []string{"tcp4", "udp4"} {
		c, e := net.DialTimeout(proto, os.Args[1]+":18081", 4*time.Second)
		must(e)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		_, e = c.Write([]byte("ping"))
		must(e)
		b := make([]byte, 128)
		n, e := c.Read(b)
		must(e)
		c.Close()
		s := string(b[:n])
		if !strings.HasPrefix(s, os.Args[2]+":") || !strings.HasSuffix(s, " ping") {
			panic("unexpected path")
		}
		fmt.Println(proto, "echo via gateway OK")
	}
}
