package fingerprint

import (
	"net/http"
	"strings"
	"testing"
)

func TestAssess(t *testing.T) {
	tests := []struct {
		name      string
		header    func(http.Header)
		verdict   string
		iis       bool
		framework bool
		core      bool
	}{
		{
			name: "iis and aspnet framework",
			header: func(h http.Header) {
				h.Set("Server", "Microsoft-IIS/10.0")
				h.Set("X-AspNet-Version", "4.0.30319")
				h.Set("X-Powered-By", "ASP.NET")
			},
			verdict:   VerdictCandidate,
			iis:       true,
			framework: true,
		},
		{
			name: "iis version header is case insensitive",
			header: func(h http.Header) {
				h.Set("Server", "microsoft-iis/8.5")
			},
			verdict: VerdictIISOnly,
			iis:     true,
		},
		{
			name: "http.sys is not iis",
			header: func(h http.Header) {
				h.Set("Server", "Microsoft-HTTPAPI/2.0")
			},
			verdict: VerdictNotIIS,
		},
		{
			name: "nginx",
			header: func(h http.Header) {
				h.Set("Server", "nginx/1.27.0")
			},
			verdict: VerdictNotIIS,
		},
		{
			name: "aspnet core on iis",
			header: func(h http.Header) {
				h.Set("Server", "Microsoft-IIS/10.0")
				h.Set("X-Powered-By", "ASP.NET Core")
			},
			verdict: VerdictIISOnly,
			iis:     true,
			core:    true,
		},
		{
			name: "aspnet core without iis",
			header: func(h http.Header) {
				h.Set("Server", "Kestrel")
				h.Set("X-Powered-By", "ASP.NET Core")
			},
			verdict: VerdictNotIIS,
			core:    true,
		},
		{
			name: "framework headers without a server banner",
			header: func(h http.Header) {
				h.Set("X-AspNet-Version", "4.0.30319")
			},
			verdict:   VerdictCandidate,
			iis:       true,
			framework: true,
		},
		{
			name: "mvc and session cookie",
			header: func(h http.Header) {
				h.Set("Server", "Microsoft-IIS/10.0")
				h.Set("X-AspNetMvc-Version", "5.2")
				h.Add("Set-Cookie", "ASP.NET_SessionId=abc; path=/")
				h.Add("Set-Cookie", ".ASPXAUTH=token; path=/")
			},
			verdict:   VerdictCandidate,
			iis:       true,
			framework: true,
		},
		{
			name: "powered-by list still counts framework",
			header: func(h http.Header) {
				h.Set("Server", "Microsoft-IIS/10.0")
				h.Set("X-Powered-By", "ASP.NET, ARR/3.0")
			},
			verdict:   VerdictCandidate,
			iis:       true,
			framework: true,
		},
		{
			name:    "empty",
			header:  func(http.Header) {},
			verdict: VerdictNotIIS,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			tt.header(h)
			got := Assess(h)
			if got.Verdict != tt.verdict || got.IIS != tt.iis || got.ASPNETFramework != tt.framework || got.ASPNETCore != tt.core {
				t.Fatalf("got verdict=%s iis=%v framework=%v core=%v (%s)", got.Verdict, got.IIS, got.ASPNETFramework, got.ASPNETCore, got.Label())
			}
			if got.Verdict == VerdictCandidate && got.ASPNETVersion == "4.0.30319" && got.Label() == "" {
				t.Fatal("expected a stack label")
			}
		})
	}
}

func TestExposureCVEs(t *testing.T) {
	framework := http.Header{}
	framework.Set("Server", "Microsoft-IIS/10.0")
	framework.Set("X-AspNet-Version", "4.0.30319")
	got := Assess(framework)
	if strings.Join(got.Exposures, ",") != CVEFramework+","+CVEIISPath {
		t.Fatalf("framework exposures: %v", got.Exposures)
	}

	iis := http.Header{}
	iis.Set("Server", "Microsoft-IIS/10.0")
	got = Assess(iis)
	if got.Verdict != VerdictIISOnly || strings.Join(got.Exposures, ",") != CVEIISPath {
		t.Fatalf("iis only: verdict=%s exposures=%v", got.Verdict, got.Exposures)
	}
	if !strings.Contains(got.Detail, "not confirmed") || !strings.Contains(got.Detail, CVEIISPath) {
		t.Fatalf("iis detail: %s", got.Detail)
	}

	coreOnIIS := http.Header{}
	coreOnIIS.Set("Server", "Microsoft-IIS/10.0")
	coreOnIIS.Set("X-Powered-By", "ASP.NET Core")
	got = Assess(coreOnIIS)
	if strings.Join(got.Exposures, ",") != CVEIISPath {
		t.Fatalf("core on iis: %v", got.Exposures)
	}

	httpAPI := http.Header{}
	httpAPI.Set("Server", "Microsoft-HTTPAPI/2.0")
	got = Assess(httpAPI)
	if len(got.Exposures) != 0 {
		t.Fatalf("http.sys exposures: %v", got.Exposures)
	}

	kestrel := http.Header{}
	kestrel.Set("Server", "Kestrel")
	kestrel.Set("X-Powered-By", "ASP.NET Core")
	got = Assess(kestrel)
	if len(got.Exposures) != 0 {
		t.Fatalf("kestrel exposures: %v", got.Exposures)
	}
}

func TestDetailForAssumeConfirmed(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "Microsoft-IIS/10.0")
	h.Set("X-AspNet-Version", "4.0.30319")
	got := Assess(h)
	if got.DetailFor(false) != got.Detail {
		t.Fatal("DetailFor(false) must return the normal detail")
	}
	assumed := got.DetailFor(true)
	if strings.Contains(assumed, "not confirmed") {
		t.Fatalf("assumed detail still says the host is not confirmed: %s", assumed)
	}
	if !strings.Contains(assumed, "--assume-confirmed") {
		t.Fatalf("assumed detail does not name the switch: %s", assumed)
	}
	if !strings.Contains(assumed, "X-AspNet-Version identifies the CLR family") {
		t.Fatalf("assumed detail lost the header caveat: %s", assumed)
	}

	iis := http.Header{}
	iis.Set("Server", "Microsoft-IIS/10.0")
	only := Assess(iis)
	onlyAssumed := only.DetailFor(true)
	if strings.Contains(onlyAssumed, "not confirmed") || !strings.Contains(onlyAssumed, "--assume-confirmed") {
		t.Fatalf("iis-only assumed detail: %s", onlyAssumed)
	}

	plain := Assess(http.Header{})
	if plain.DetailFor(true) != plain.Detail {
		t.Fatal("a response without an exposure has no assumption wording")
	}
}

func TestCandidateDetailDoesNotClaimAConfirmedHit(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "Microsoft-IIS/10.0")
	h.Set("X-AspNet-Version", "4.0.30319")
	got := Assess(h)
	if got.Verdict != VerdictCandidate {
		t.Fatal(got.Verdict)
	}
	if !strings.Contains(got.Detail, "not confirmed") {
		t.Fatalf("detail should say the finding is not confirmed: %s", got.Detail)
	}
}
