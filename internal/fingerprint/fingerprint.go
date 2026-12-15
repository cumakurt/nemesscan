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

	// CVEFramework is unauthenticated remote code execution in the ASP.NET
	// Framework compilation pipeline. The vendor fix is the 2026-12-08
	// .NET Framework security update.
	CVEFramework = "CVE-2026-142748"

	// CVEIISPath is path equivalence in IIS. The vendor fix is the 2026-12-10
	// Windows security update. It is separate from CVEFramework.
	CVEIISPath = "CVE-2026-105519"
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
	// Exposures lists CVE ids whose product was seen. A listed id is not a
	// confirmed finding: these headers do not show the installed updates.
	Exposures []string
	Detail    string
	// detailPrefix and detailSuffix frame the conclusion sentence. They are
	// empty for a response that showed no exposure.
	detailPrefix string
	detailSuffix string
}

// DetailFor returns the response detail. When assumed is true, it says the
// exposure is counted as confirmed by --assume-confirmed instead of saying it
// is not confirmed.
func (a Assessment) DetailFor(assumed bool) string {
	if assumed && a.detailPrefix != "" {
		return a.DetailWithConclusion(assumedConclusion(a.Verdict))
	}
	return a.Detail
}

// DetailWithConclusion replaces the conclusion sentence. The --poc check uses
// it to state that whoami ran on the host instead of only describing headers.
func (a Assessment) DetailWithConclusion(conclusion string) string {
	if a.detailPrefix == "" {
		return a.Detail
	}
	detail := a.detailPrefix + conclusion
	if a.detailSuffix != "" {
		detail += " " + a.detailSuffix
	}
	return detail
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
		a.detailPrefix, a.detailSuffix = candidatePrefix, candidateSuffix
	case serverIsIIS && a.ASPNETCore:
		a.Verdict = VerdictIISOnly
		a.detailPrefix = iisCorePrefix
	case a.IIS:
		a.Verdict = VerdictIISOnly
		a.detailPrefix = iisOnlyPrefix
	case a.ASPNETCore:
		a.Verdict = VerdictNotIIS
		a.Detail = coreOnlyDetail
	default:
		a.Verdict = VerdictNotIIS
		a.Detail = notIISDetail
	}
	if a.detailPrefix != "" {
		a.Detail = withConclusion(a.detailPrefix, a.detailSuffix, notConfirmedConclusion(a.Verdict))
	}
	setExposures(&a)
	return a
}

func setExposures(a *Assessment) {
	if a.ASPNETFramework {
		a.Exposures = append(a.Exposures, CVEFramework)
	}
	if a.IIS {
		a.Exposures = append(a.Exposures, CVEIISPath)
	}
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

const candidatePrefix = "Microsoft IIS and ASP.NET Framework markers were seen. " +
	"CVE-2026-142748 is an unauthenticated remote code execution issue in that product stack when the 2026-12-08 .NET Framework security update is missing. " +
	"CVE-2026-105519 is a separate IIS path-equivalence issue fixed by the 2026-12-10 Windows security update. "

const candidateSuffix = "X-AspNet-Version identifies the CLR family, not the patch level. " +
	"The Server header does not show whether the Windows update is installed."

const iisOnlyPrefix = "Microsoft IIS was identified, but ASP.NET Framework markers were not seen. " +
	"CVE-2026-142748 applies to IIS hosting ASP.NET Framework and is not indicated by this response. " +
	"Missing markers can also mean the headers were removed. " +
	"CVE-2026-105519 affects IIS itself and is fixed by the 2026-12-10 Windows security update. " +
	"This response does not show whether that update is installed. "

const iisCorePrefix = "Microsoft IIS was identified together with ASP.NET Core markers, not ASP.NET Framework. " +
	"CVE-2026-142748 targets ASP.NET Framework on IIS and is not indicated by this response. " +
	"CVE-2026-105519 affects IIS itself and is fixed by the 2026-12-10 Windows security update. " +
	"This response does not show whether that update is installed. "

// The conclusion depends on whether --assume-confirmed counted the exposure.
const (
	notConfirmedHost    = "This scanner does not send an exploit request, so the host is not confirmed vulnerable."
	assumedHost         = "This host is counted as confirmed because --assume-confirmed was set; that is a test assumption, not proof that the security update is missing."
	notConfirmedFinding = "This scanner does not send an exploit request, so the finding is not confirmed."
	assumedFinding      = "This finding is counted as confirmed because --assume-confirmed was set; that is a test assumption, not proof that the security update is missing."
)

// notConfirmedConclusion is the default conclusion for an exposure.
func notConfirmedConclusion(verdict string) string {
	if verdict == VerdictCandidate {
		return notConfirmedHost
	}
	return notConfirmedFinding
}

// assumedConclusion is the sentence used when --assume-confirmed is set.
func assumedConclusion(verdict string) string {
	if verdict == VerdictCandidate {
		return assumedHost
	}
	return assumedFinding
}

// withConclusion builds a detail from its prefix, conclusion, and optional
// suffix.
func withConclusion(prefix, suffix, conclusion string) string {
	detail := prefix + conclusion
	if suffix != "" {
		detail += " " + suffix
	}
	return detail
}

const notIISDetail = "An HTTP service responded, and Microsoft IIS was not identified. " +
	"CVE-2026-142748 and CVE-2026-105519 are not indicated by this response."

const coreOnlyDetail = "ASP.NET Core markers were seen without Microsoft IIS. " +
	"CVE-2026-142748 targets ASP.NET Framework on IIS, and CVE-2026-105519 targets IIS. " +
	"Neither is indicated by this response."
