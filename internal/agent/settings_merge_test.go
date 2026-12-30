package agent

import "testing"

func TestSettingsMerge(t *testing.T) {
	saved := Settings{Server: "https://a", ServerFingerprint: "fa", Insecure: true, Hostname: "box",
		ExitNode: "gw", AdvertiseRoutes: "10.0.0.0/8", MetricsListen: ":9100", AdvertiseExit: true, ExitNodeRequired: true, NoDNS: true, MTU: 1380}

	// Nothing given: everything remembered.
	if got := saved.Merge(Settings{}); got != saved {
		t.Fatalf("empty merge %+v", got)
	}
	// Given values win; the pin stays with the same server.
	got := saved.Merge(Settings{Server: "https://a", Hostname: "new", MTU: 1280})
	if got.Hostname != "new" || got.MTU != 1280 || got.ServerFingerprint != "fa" || !got.Insecure || got.ExitNode != "gw" {
		t.Fatalf("same server %+v", got)
	}
	// A different server takes neither the old pin nor the insecure flag.
	got = saved.Merge(Settings{Server: "https://b"})
	if got.Server != "https://b" || got.ServerFingerprint != "" || got.Insecure {
		t.Fatalf("new server %+v", got)
	}
	if got = saved.Merge(Settings{Server: "https://b", ServerFingerprint: "fb"}); got.ServerFingerprint != "fb" {
		t.Fatalf("new server's pin %+v", got)
	}
	// Off and none clear remembered values, in any case.
	got = saved.Merge(Settings{ExitNode: "OFF", MetricsListen: Off, AdvertiseRoutes: "None"})
	if got.ExitNode != "" || got.MetricsListen != "" || got.AdvertiseRoutes != "" {
		t.Fatalf("cleared %+v", got)
	}
	// Negatable settings are the remembered ones; callers apply flags.
	if got = saved.Merge(Settings{}); !got.AdvertiseExit || !got.ExitNodeRequired || !got.NoDNS {
		t.Fatalf("bools %+v", got)
	}
}
