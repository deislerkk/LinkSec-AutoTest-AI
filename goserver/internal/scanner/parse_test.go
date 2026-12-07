package scanner

import (
	"strings"
	"testing"

	"linksec/goserver/internal/model"
)

const nmapPortXML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap 10.0.0.5 -oX - -T4">
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
      <port protocol="tcp" portid="8080">
        <service name="http" product="nginx" version="1.24"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="closed"/>
        <service name="mysql"/>
      </port>
    </ports>
  </host>
</nmaprun>`

const nmapVulnXML = `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostscript>
      <script id="smb-vuln-ms17-010" output="VULNERABLE: Remote Code Execution"/>
    </hostscript>
    <ports>
      <port protocol="tcp" portid="443">
        <script id="ssl-heartbleed" output="NOT VULNERABLE"/>
      </port>
    </ports>
  </host>
</nmaprun>`

func TestParseGrepableHosts(t *testing.T) {
	out := strings.Join([]string{
		"# Nmap 7.94 scan initiated",
		"Host: 10.0.0.5 (web.lab)	Status: Up",
		"Host: 10.0.0.6 ()	Status: Up",
		"Host: 10.0.0.7 (down.lab)	Status: Down",
	}, "\n")
	hosts := parseGrepableHosts(out)
	if len(hosts) != 2 {
		t.Fatalf("hosts = %v, want 2 up hosts", hosts)
	}
	if hosts[0].IP != "10.0.0.5" || hosts[0].Hostname != "web.lab" {
		t.Fatalf("host[0] = %+v", hosts[0])
	}
	// 没有反查主机名时用 IP 兜底。
	if hosts[1].Hostname != "10.0.0.6" {
		t.Fatalf("host[1].Hostname = %q, want IP fallback", hosts[1].Hostname)
	}
}

func TestParseNmapXML(t *testing.T) {
	hosts, err := parseNmapXML([]byte(nmapPortXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 {
		t.Fatalf("hosts = %v, want 1", hosts)
	}
	// closed 端口被丢掉：-p- 扫描的 closed 端点上万条，不能进扫描记录。
	if hosts[0].IP != "10.0.0.5" || len(hosts[0].Ports) != 2 {
		t.Fatalf("host = %+v, want only open ports", hosts[0])
	}
	ssh := hosts[0].Ports[0]
	if ssh.Port != 22 || ssh.Proto != "tcp" || ssh.Service != "ssh" || ssh.Version != "OpenSSH 8.9p1" {
		t.Fatalf("ssh port = %+v", ssh)
	}
}

func TestParseNmapXMLRejectsOtherRoot(t *testing.T) {
	// 真实 nmap 根元素是 nmaprun；其它根元素应报错而不是静默产生空结果。
	if _, err := parseNmapXML([]byte(`<nmap></nmap>`)); err == nil {
		t.Fatal("expected error for non-nmaprun root")
	}
}

func TestMergeHostsKeepsDiscoveryHostname(t *testing.T) {
	existing := []model.Host{{IP: "10.0.0.5", Hostname: "web.lab"}}
	found := []model.Host{{IP: "10.0.0.5", Hostname: "10.0.0.5", Ports: []model.Port{{Port: 22}}}}
	merged := mergeHosts(existing, found)
	if len(merged) != 1 {
		t.Fatalf("merged = %v, want 1 host", merged)
	}
	if merged[0].Hostname != "web.lab" || len(merged[0].Ports) != 1 {
		t.Fatalf("merged[0] = %+v", merged[0])
	}
}

func TestParseNmapVulnXML(t *testing.T) {
	findings, err := parseNmapVulnXML([]byte(nmapVulnXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %v, want 1 (NOT VULNERABLE must be filtered)", findings)
	}
	f := findings[0]
	if f.Host != "10.0.0.5" || f.Key != "smb-vuln-ms17-010" || f.Source != "nmap-nse" {
		t.Fatalf("finding = %+v", f)
	}
	if f.Severity != "high" || f.CVSS != 8.0 {
		t.Fatalf("severity = %s cvss = %v", f.Severity, f.CVSS)
	}
}

func TestParseNuclei(t *testing.T) {
	out := strings.Join([]string{
		"[CVE-2021-44228] [http] [critical] http://10.0.0.5:8080/",
		"",
		"no bracket here",
	}, "\n")
	findings := parseNuclei(out, "10.0.0.5")
	if len(findings) != 1 {
		t.Fatalf("findings = %v, want 1", findings)
	}
	if findings[0].Key != "nuclei-CVE-2021-44228" || findings[0].Host != "10.0.0.5" {
		t.Fatalf("finding = %+v", findings[0])
	}
}

func TestParseNikto(t *testing.T) {
	out := strings.Join([]string{
		"- Nikto v2.5.0",
		"+ /admin/: XSS injection point",
		"+ Server: nginx",
		"not a finding",
	}, "\n")
	findings := parseNikto(out, "http://10.0.0.5:8080")
	if len(findings) != 2 {
		t.Fatalf("findings = %v, want 2", findings)
	}
	if findings[0].Severity != "high" || findings[1].Severity != "medium" {
		t.Fatalf("severities = %s/%s", findings[0].Severity, findings[1].Severity)
	}
}

func TestParseHydra(t *testing.T) {
	user, pass, ok := parseHydra("[22][ssh] host: 10.0.0.5   login: root   password: toor")
	if !ok || user != "root" || pass != "toor" {
		t.Fatalf("hydra = %q/%q ok=%v", user, pass, ok)
	}
	if _, _, ok := parseHydra("0 valid passwords found"); ok {
		t.Fatal("expected no credential")
	}
}

func TestWebTargets(t *testing.T) {
	hosts := []model.Host{{IP: "10.0.0.5", Ports: []model.Port{
		{Port: 8080, Service: "http"},
		{Port: 443},
		{Port: 8443, Service: "https"},
		{Port: 22, Service: "ssh"},
	}}}
	got := webTargets(hosts)
	want := []string{"http://10.0.0.5:8080", "https://10.0.0.5:443", "https://10.0.0.5:8443"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("webTargets = %v, want %v", got, want)
	}
}

func TestResolveStatus(t *testing.T) {
	cases := []struct {
		name string
		in   StatusInput
		want string
	}{
		{"tool stage ran clean", StatusInput{ToolStages: 5, ToolsUsed: 3}, "completed"},
		{"no tool stage at all", StatusInput{ToolStages: 0, ToolsUsed: 0, Warnings: 4}, "completed_with_warnings"},
		{"tool stage but no tool executed", StatusInput{ToolStages: 5, ToolsUsed: 0}, "failed"},
		{"warnings dominate", StatusInput{ToolStages: 5, ToolsUsed: 2, Warnings: 3}, "completed_with_warnings"},
		{"failed beats warnings", StatusInput{ToolStages: 5, ToolsUsed: 0, Warnings: 3}, "failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveStatus(tc.in); got != tc.want {
				t.Fatalf("ResolveStatus(%+v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRiskScore(t *testing.T) {
	cases := []struct {
		name  string
		vulns []model.Vuln
		want  float64
	}{
		{"none", nil, 0},
		{"single", []model.Vuln{{CVSS: 8}}, 8},
		{"max and average", []model.Vuln{{CVSS: 8}, {CVSS: 5}}, 7.4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := riskScore(tc.vulns); got != tc.want {
				t.Fatalf("riskScore = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestServicesByHost(t *testing.T) {
	hosts := []model.Host{
		{IP: "10.0.0.5", Ports: []model.Port{{Port: 22, Service: "ssh"}}},
		{IP: "10.0.0.6", Ports: []model.Port{{Port: 22, Service: "ssh"}, {Port: 80}}},
	}
	svc := servicesByHost(hosts)
	if strings.Join(svc["ssh"], ",") != "10.0.0.5,10.0.0.6" {
		t.Fatalf("ssh hosts = %v", svc["ssh"])
	}
	if strings.Join(svc["unknown"], ",") != "10.0.0.6" {
		t.Fatalf("unknown hosts = %v", svc["unknown"])
	}
}
