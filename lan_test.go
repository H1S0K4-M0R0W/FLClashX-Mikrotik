package main

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestLANOverrides(t *testing.T) {
	t.Setenv("MIHOMO_BIND_ADDRESS", "172.30.0.2")
	t.Setenv("MIHOMO_ALLOW_LAN", "true")
	t.Setenv("MIHOMO_LAN_ALLOWED_IPS", "192.168.88.0/24, 10.1.1.7/32")
	b, e := render(Profile{Raw: "rules: ['MATCH,DIRECT']\nallow-lan: false\nbind-address: 0.0.0.0\nlan-allowed-ips: ['0.0.0.0/0']"}, true)
	if e != nil {
		t.Fatal(e)
	}
	m, e := parse(string(b))
	if e != nil || m["allow-lan"] != true || m["bind-address"] != "172.30.0.2" {
		t.Fatal("binding")
	}
	ips := m["lan-allowed-ips"].([]any)
	if len(ips) != 2 || ips[0] != "192.168.88.0/24" || ips[1] != "10.1.1.7/32" {
		t.Fatal(ips)
	}
	for key, values := range map[string][]string{"MIHOMO_BIND_ADDRESS": {"bad", "127.0.0.1:99", "224.0.0.1"}, "MIHOMO_ALLOW_LAN": {"yes", ""}, "MIHOMO_LAN_ALLOWED_IPS": {"", "::/0", "0.0.0.0/0", "10.0.0.1/8", "10.0.0.0/8,"}} {
		for _, v := range values {
			t.Run(key+v, func(t *testing.T) {
				t.Setenv(key, v)
				if validateEnv() == nil {
					t.Fatal("accepted invalid setting")
				}
			})
		}
	}
}
func TestLANListener(t *testing.T) {
	native(t)
	t.Setenv("MIHOMO_BIND_ADDRESS", "127.0.0.2")
	t.Setenv("MIHOMO_LAN_ALLOWED_IPS", "127.0.0.1/32")
	p := Profile{Name: "local", Raw: "rules: ['MATCH,DIRECT']"}
	for _, allow := range []string{"true", "false"} {
		t.Setenv("MIHOMO_ALLOW_LAN", allow)
		if e := update(p, false); e != nil {
			t.Fatal(e)
		}
		for _, host := range []string{"127.0.0.1", "127.0.0.2"} {
			c, e := net.DialTimeout("tcp", host+":27890", time.Second)
			expected := (allow == "true") == (host == "127.0.0.2")
			if (e == nil) != expected {
				t.Fatalf("allow=%s host=%s err=%v", allow, host, e)
			}
			if e == nil {
				c.SetDeadline(time.Now().Add(time.Second))
				c.Write([]byte{5, 1, 0})
				var b [2]byte
				_, e = io.ReadFull(c, b[:])
				c.Close()
				if e != nil || b != [2]byte{5, 0} {
					t.Fatal("SOCKS5 handshake", e)
				}
			}
		}
	}
}

func TestLANClientFilter(t *testing.T) {
	native(t)
	t.Setenv("MIHOMO_BIND_ADDRESS", "127.0.0.1")
	t.Setenv("MIHOMO_ALLOW_LAN", "true")
	t.Setenv("MIHOMO_LAN_ALLOWED_IPS", "127.0.0.1/32")
	if err := update(Profile{Name: "filter", Raw: "rules: ['MATCH,DIRECT']"}, false); err != nil {
		t.Fatal(err)
	}
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.3")}, Timeout: time.Second}
	c, err := d.Dial("tcp", "127.0.0.1:27890")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{5, 1, 0})
	var b [2]byte
	if _, err = io.ReadFull(c, b[:]); err == nil && b == [2]byte{5, 0} {
		t.Fatal("unauthorized SOCKS5 handshake")
	}
}
