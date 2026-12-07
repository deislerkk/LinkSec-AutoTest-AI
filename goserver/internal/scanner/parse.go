package scanner

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"

	"linksec/goserver/internal/model"
)

// Finding 是解析器产出的漏洞候选：纯值，未入库、无副作用。
// 解析函数只做「文本 → findings」，入库、分配 ID、关联扫描由漏洞登记负责。
type Finding struct {
	Host        string
	Key         string // CVE、模板 ID 或脚本 ID
	Name        string
	Source      string // nmap-nse / nuclei / nikto / hydra / ftp-anon
	CVSS        float64
	Severity    string
	Description string
	Remediation string
}

var grepableHost = regexp.MustCompile(`Host:\s+(\S+)\s+\(([^)]*)\)\s+Status:\s+Up`)

// parseGrepableHosts 解析 nmap -oG 输出中的在线主机。
func parseGrepableHosts(out string) []model.Host {
	var hosts []model.Host
	for _, line := range strings.Split(out, "\n") {
		m := grepableHost.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		hostname := m[2]
		if hostname == "" {
			hostname = m[1]
		}
		hosts = append(hosts, model.Host{IP: m[1], Hostname: hostname, Ports: []model.Port{}})
	}
	return hosts
}

// nmapXML 精简解析结构。
type nmapXML struct {
	// nmap 的 XML 根元素是 <nmaprun>（不是 <nmap>）。
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Addresses []nmapAddr `xml:"address"`
	Ports     []nmapPort `xml:"ports>port"`
}

type nmapAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapPort struct {
	PortID  int           `xml:"portid,attr"`
	Proto   string        `xml:"protocol,attr"`
	State   []nmapState   `xml:"state"`
	Service []nmapService `xml:"service"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

// open 只保留真正开放的端口。-p- 扫描会产出上万条 closed 端口，
// 全部塞进扫描记录会让 JSON 与持久化体积失控。
func (p nmapPort) open() bool {
	if len(p.State) == 0 {
		return true // 精简 fixture：没有 state 时按开放处理
	}
	for _, st := range p.State {
		if st.State == "open" || st.State == "open|filtered" {
			return true
		}
	}
	return false
}

type nmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
}

// parseNmapXML 把 nmap -oX 输出解析成主机与端口。
func parseNmapXML(data []byte) ([]model.Host, error) {
	var doc nmapXML
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("scanner: 解析 nmap XML: %w", err)
	}
	hosts := make([]model.Host, 0, len(doc.Hosts))
	for _, h := range doc.Hosts {
		ip := hostIP(h.Addresses)
		if ip == "" {
			continue
		}
		ports := make([]model.Port, 0, len(h.Ports))
		for _, p := range h.Ports {
			if !p.open() {
				continue
			}
			svc, ver := "", ""
			if len(p.Service) > 0 {
				svc = p.Service[0].Name
				ver = strings.TrimSpace(p.Service[0].Product + " " + p.Service[0].Version)
			}
			ports = append(ports, model.Port{Port: p.PortID, Proto: p.Proto, Service: svc, Version: ver})
		}
		hosts = append(hosts, model.Host{IP: ip, Hostname: ip, Ports: ports})
	}
	return hosts, nil
}

// mergeHosts 把新解析出的端口合并进已有主机（发现阶段的主机名因此保留）。
func mergeHosts(existing, found []model.Host) []model.Host {
	out := make([]model.Host, len(existing), len(existing)+len(found))
	copy(out, existing)
	for _, h := range found {
		merged := false
		for i := range out {
			if out[i].IP == h.IP {
				out[i].Ports = h.Ports
				merged = true
				break
			}
		}
		if !merged {
			out = append(out, h)
		}
	}
	return out
}

func hostIP(addrs []nmapAddr) string {
	for _, a := range addrs {
		if a.AddrType == "ipv4" || a.AddrType == "" {
			return a.Addr
		}
	}
	return ""
}

// parseNmapVulnXML 从 NSE 输出里挑出 vulnerable 的主机脚本与端口脚本。
func parseNmapVulnXML(data []byte) ([]Finding, error) {
	var doc struct {
		Hosts []struct {
			Addresses []nmapAddr `xml:"address"`
			Scripts   []struct {
				ID     string `xml:"id,attr"`
				Output string `xml:"output,attr"`
			} `xml:"hostscript>script"`
			Ports []struct {
				PortID  int `xml:"portid,attr"`
				Scripts []struct {
					ID     string `xml:"id,attr"`
					Output string `xml:"output,attr"`
				} `xml:"script"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("scanner: 解析 NSE XML: %w", err)
	}
	var findings []Finding
	for _, h := range doc.Hosts {
		ip := hostIP(h.Addresses)
		if ip == "" {
			continue
		}
		check := func(id, out string) {
			low := strings.ToLower(out)
			// 「NOT VULNERABLE」里也含 vulnerable，必须先排除。
			if strings.Contains(low, "not vulnerable") {
				return
			}
			if !strings.Contains(low, "vulnerable") {
				return
			}
			findings = append(findings, Finding{
				Host: ip, Key: id, Name: "NSE: " + id, Source: "nmap-nse",
				CVSS: 8.0, Severity: "high", Description: trunc(out, 300),
				Remediation: "应用对应 CVE 补丁并复测",
			})
		}
		for _, sc := range h.Scripts {
			check(sc.ID, sc.Output)
		}
		for _, p := range h.Ports {
			for _, sc := range p.Scripts {
				check(sc.ID, sc.Output)
			}
		}
	}
	return findings, nil
}

// parseNuclei 解析 nuclei -silent 的逐行结果。
// 一行形如：[CVE-2021-44228] [http] [critical] http://host/path
func parseNuclei(out, target string) []Finding {
	var findings []Finding
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "]", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimPrefix(parts[0], "[")
		findings = append(findings, Finding{
			Host: target, Key: "nuclei-" + name, Name: name, Source: "nuclei",
			CVSS: 7.0, Severity: "high", Description: line,
			Remediation: "参考 nuclei 模板建议修复",
		})
	}
	return findings
}

// parseNikto 解析 nikto 输出：以「+ 」开头的条目视为发现。
func parseNikto(out, url string) []Finding {
	var findings []Finding
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "+ ") {
			continue
		}
		low := strings.ToLower(line)
		sev := "medium"
		if strings.Contains(low, "xss") || strings.Contains(low, "injection") {
			sev = "high"
		}
		findings = append(findings, Finding{
			Host: url, Key: "nikto-" + sev, Name: trunc(line, 100), Source: "nikto",
			CVSS: 5.5, Severity: sev, Description: line,
			Remediation: "参考 Nikto 文档修复",
		})
	}
	return findings
}

var hydraCred = regexp.MustCompile(`login:\s+(\S+)\s+password:\s+(\S+)`)

// parseHydra 解析 hydra 命中的账号口令。
func parseHydra(out string) (user, pass string, ok bool) {
	m := hydraCred.FindStringSubmatch(out)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// servicesByHost 把主机端口按服务名归组（阶段决策的输入）。
func servicesByHost(hosts []model.Host) map[string][]string {
	svc := map[string][]string{}
	for _, h := range hosts {
		for _, p := range h.Ports {
			name := p.Service
			if name == "" {
				name = "unknown"
			}
			svc[name] = append(svc[name], h.IP)
		}
	}
	return svc
}

// webTargets 从端口指纹里挑出可扫描的 HTTP(S) URL。
// 服务名优先决定 scheme；只有端口没有服务名时按端口推断，避免 "://host:port"。
func webTargets(hosts []model.Host) []string {
	var targets []string
	for _, h := range hosts {
		for _, p := range h.Ports {
			if p.Service != "http" && p.Service != "https" &&
				p.Port != 80 && p.Port != 443 && p.Port != 8080 && p.Port != 8443 {
				continue
			}
			scheme := p.Service
			if scheme != "http" && scheme != "https" {
				scheme = "http"
				if p.Port == 443 || p.Port == 8443 {
					scheme = "https"
				}
			}
			targets = append(targets, fmt.Sprintf("%s://%s:%d", scheme, h.IP, p.Port))
		}
	}
	return targets
}
