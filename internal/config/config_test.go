package config

import "testing"

func TestProductionListener(t *testing.T) {
	check := func(addr, dir, clients string) error {
		return Config{Deployment: Deployment{Stage: Production}, Listen: addr, MTLS: dir, Clients: clients}.CheckListener()
	}
	if check("127.0.0.1:8080", "", "") == nil || check("0.0.0.0:8080", "", "limits") == nil {
		t.Fatal("missing production configuration")
	}
	if check("127.0.0.1:8080", "", "limits") != nil || check("10.0.0.8:8080", "tls", "limits") != nil {
		t.Fatal("valid listener")
	}
	public := Config{Deployment: Deployment{Stage: Production}, Listen: "0.0.0.0:8443", TLS: "tls", Clients: "limits"}
	if err := public.CheckListener(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUO_TLS", "one")
	t.Setenv("KUO_MTLS", "other")
	if _, err := FromEnv(); err == nil {
		t.Fatal("two kinds of certificate for one listener")
	}
}

func TestDeployment(t *testing.T) {
	for _, bad := range [][2]string{
		{"dev", "other"}, {Production, ""}, {Production, SampleLog},
		{Staging, "https://example.org/log"}, {Staging, "example.org/../log"}, {Staging, "example.org log"},
	} {
		if d, err := NewDeployment(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %+v", d)
		}
	}
	if d, err := NewDeployment("", ""); err != nil || d != (Deployment{Staging, SampleLog}) {
		t.Error("staging defaults", d, err)
	}
	if _, err := NewDeployment(Production, "releases.example.org/v1"); err != nil {
		t.Error(err)
	}
}

func TestLocalURL(t *testing.T) {
	for want, c := range map[string]Config{
		"http://127.0.0.1:8080": {Listen: "0.0.0.0:8080"},
		"http://127.0.0.1:9000": {Listen: "127.0.0.1:9000"},
		"http://127.0.0.1:8081": {Listen: "10.1.0.4:8443", MTLS: "certificates"},
		"http://127.0.0.1:8082": {Listen: "0.0.0.0:8443", TLS: "certificates", MonitorListen: "127.0.0.1:8082"},
		"http://127.0.0.1:8091": {Listen: "127.0.0.1:8090", Monitor: true, MonitorListen: "127.0.0.1:8091"},
	} {
		if got, err := c.LocalURL(); err != nil || got != want {
			t.Errorf("%+v gave %s, want %s", c, got, want)
		}
	}
}

func TestMonitorListener(t *testing.T) {
	for addr, valid := range map[string]bool{"": true, "127.0.0.1:8091": true, "[::1]:8091": true, "0.0.0.0:8091": false, "10.1.0.4:8091": false, "8091": false, "127.0.0.1:0": false} {
		t.Setenv("KUO_MONITOR_LISTEN", addr)
		if _, err := FromEnv(); (err == nil) != valid {
			t.Error(addr, err)
		}
	}
}
