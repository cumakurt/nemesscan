// Package fingerprint classifies a normal HTTP response.
// It looks only at headers from GET /. It does not build or send an exploit request.
package fingerprint

import (
	"net/http"
	"regexp"
	"strings"
)

const (
	// VerdictCandidate means the response shows Microsoft IIS together with
	// ASP.NET Framework. That is the affected product stack. It is not proof
	// that the security update is missing.
	VerdictCandidate = "exposure_candidate"

	// VerdictIISOnly means Microsoft IIS was seen and ASP.NET Framework was not.
	VerdictIISOnly = "iis_without_aspnet"

	// VerdictNotIIS means the HTTP response did not identify Microsoft IIS.
	VerdictNotIIS = "not_iis"
)

// iisServer matches the IIS Server header and not the generic http.sys banner.
var iisServer = regexp.MustCompile(`(?i)Microsoft-IIS(?:/([0-9][0-9.]*))?`)

// Assessment is the header classification for one HTTP response.
type Assessment struct {
	IIS             bool
	IISVersion      string
	ASPNETFramework bool
	ASPNETCore      bool
	ASPNETVersion   string
	Server          string
	Markers         []string
	Verdict         string
	Detail          string
}

// Label is a short product string for the text report.
func (a Assessment) Label() string {
	switch {
	case a.IIS && a.ASPNETFramework:
		label := "Microsoft IIS"
		if a.IISVersion != "" {
			label += "/" + a.IISVersion
		}
		label += " + ASP.NET Framework"
		if a.ASPNETVersion != "" {
			label += " " + a.ASPNETVersion
		}
		return label
	case a.IIS && a.ASPNETCore:
		label := "Microsoft IIS"
		if a.IISVersion != "" {
			label += "/" + a.IISVersion
		}
		return label + " + ASP.NET Core"
	case a.IIS:
		label := "Microsoft IIS"
		if a.IISVersion != "" {
			label += "/" + a.IISVersion
		}
		return label
	case a.Server != "":
		return a.Server
	default:
		return "unidentified HTTP service"
	}
}

// Assess classifies response headers.
// X-AspNet-Version identifies the CLR family, not a security patch level,
// so a matching stack is never reported as a confirmed finding.
func Assess(h http.Header) Assessment {
	if h == nil {
		h = http.Header{}
	}

	var a Assessment
	serverVals := h.Values("Server")
	a.Server = strings.Join(serverVals, ", ")
	serverIsIIS := false
	for _, v := range serverVals {
		m := iisServer.FindStringSubmatch(v)
		if m == nil {
			continue
		}
		serverIsIIS = true
		a.IIS = true
		if a.IISVersion == "" && len(m) > 1 {
			a.IISVersion = m[1]
		}
		a.Markers = append(a.Markers, "Server="+strings.TrimSpace(v))
	}

	if v := strings.TrimSpace(h.Get("X-AspNet-Version")); v != "" {
		a.ASPNETFramework = true
		a.ASPNETVersion = v
		a.Markers = append(a.Markers, "X-AspNet-Version="+v)
	}
	if v := strings.TrimSpace(h.Get("X-AspNetMvc-Version")); v != "" {
		a.ASPNETFramework = true
		a.Markers = append(a.Markers, "X-AspNetMvc-Version="+v)
	}
	for _, v := range h.Values("X-Powered-By") {
		framework, core := poweredBy(v)
		if framework || core {
			a.Markers = append(a.Markers, "X-Powered-By="+strings.TrimSpace(v))
		}
		if framework {
			a.ASPNETFramework = true
		}
		if core {
			a.ASPNETCore = true
		}
	}

	dummy := http.Response{Header: h}
	for _, c := range dummy.Cookies() {
		switch strings.ToLower(c.Name) {
		case "asp.net_sessionid", ".aspxauth":
			a.ASPNETFramework = true
			a.Markers = append(a.Markers, "Cookie="+c.Name)
		}
	}

	// Those ASP.NET Framework headers are produced by IIS hosting.
	// A stripped Server header does not hide that stack.
	if a.ASPNETFramework {
		a.IIS = true
	}

	switch {
	case a.ASPNETFramework:
		a.Verdict = VerdictCandidate
		a.Detail = candidateDetail
	case serverIsIIS && a.ASPNETCore:
		a.Verdict = VerdictIISOnly
		a.Detail = iisCoreDetail
	case a.IIS:
		a.Verdict = VerdictIISOnly
		a.Detail = iisOnlyDetail
	case a.ASPNETCore:
		a.Verdict = VerdictNotIIS
		a.Detail = coreOnlyDetail
	default:
		a.Verdict = VerdictNotIIS
		a.Detail = notIISDetail
	}
	return a
}

func poweredBy(value string) (framework bool, core bool) {
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		switch {
		case strings.EqualFold(part, "ASP.NET"):
			framework = true
		case strings.EqualFold(part, "ASP.NET Core"):
			core = true
		}
	}
	return framework, core
}

const candidateDetail = "Microsoft IIS and ASP.NET Framework markers were seen. " +
	"CVE-2026-142748 is an unauthenticated remote code execution issue in that product stack when the security update is missing. " +
	"This scanner does not send an exploit request, so the host is not confirmed vulnerable. " +
	"X-AspNet-Version identifies the CLR family, not the patch level. " +
	"Compare the installed .NET Framework updates on the host with the vendor fix; the reference notes treat updates after 2026-12-08 as the fix."

const iisOnlyDetail = "Microsoft IIS was identified, but ASP.NET Framework markers were not seen. " +
	"CVE-2026-142748 applies to IIS hosting ASP.NET Framework. " +
	"Missing markers can also mean the headers were removed. " +
	"This scanner does not probe further, so the finding is not confirmed."

const iisCoreDetail = "Microsoft IIS was identified together with ASP.NET Core markers, not ASP.NET Framework. " +
	"CVE-2026-142748 targets ASP.NET Framework on IIS. " +
	"Framework markers were not seen, so the finding is not confirmed."

const notIISDetail = "An HTTP service responded, and Microsoft IIS was not identified. " +
	"CVE-2026-142748 is not indicated by this response."

const coreOnlyDetail = "ASP.NET Core markers were seen without Microsoft IIS. " +
	"CVE-2026-142748 targets ASP.NET Framework on IIS and is not indicated by this response."
